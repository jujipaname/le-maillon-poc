"""Circuit breaker mémoire du banc Gemma 4.

Surveille la RSS de la simulation (WSL), la mémoire disponible de l'hôte et,
si activée, la RSS de Gemma côté Windows hôte (via PowerShell, lecture seule).
Au déclenchement : plus aucun appel LLM, arrêt propre du testbed, rapport
partiel avec la raison ``MEMORY_GUARD``. N'arrête jamais SSH, le serveur P0 ou
la V3, et ne lance jamais Gemma.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from typing import Callable

GB = 1024**3

DEFAULT_SIM_RAM_LIMIT_GB = 4.0
MAX_SIM_RAM_LIMIT_GB = 8.0
DEFAULT_GEMMA_RAM_LIMIT_GB = 21.5
DEFAULT_HOST_FREE_RESERVE_GB = 2.0
DEFAULT_INTERVAL_S = 1.0

_GEMMA_PROCESS_NAMES = ("llama", "ollama", "lmstudio", "gemma")


def _parse_env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} doit être un nombre flottant") from exc


@dataclass(frozen=True)
class MemoryGuardConfig:
    """Bornes de mémoire configurables par variables d'environnement."""

    sim_limit_gb: float = DEFAULT_SIM_RAM_LIMIT_GB
    gemma_limit_gb: float = DEFAULT_GEMMA_RAM_LIMIT_GB
    host_reserve_gb: float = DEFAULT_HOST_FREE_RESERVE_GB
    interval_s: float = DEFAULT_INTERVAL_S
    gemma_pid: int | None = None
    monitor_gemma: bool = False

    def __post_init__(self) -> None:
        if not 0 < self.sim_limit_gb <= MAX_SIM_RAM_LIMIT_GB:
            raise ValueError(
                "SIM_RAM_LIMIT_GB doit être compris entre 0 (exclu) et "
                f"{MAX_SIM_RAM_LIMIT_GB:g} Go"
            )
        if self.gemma_limit_gb <= 0:
            raise ValueError("GEMMA_RAM_LIMIT_GB doit être strictement positif")
        if self.host_reserve_gb < 0:
            raise ValueError("HOST_FREE_RESERVE_GB doit être positif ou nul")
        if self.interval_s <= 0:
            raise ValueError("l'intervalle de surveillance doit être positif")

    @classmethod
    def from_env(cls) -> "MemoryGuardConfig":
        gemma_pid_raw = os.environ.get("GEMMA_PID", "").strip()
        gemma_pid: int | None = None
        if gemma_pid_raw:
            try:
                gemma_pid = int(gemma_pid_raw)
            except ValueError as exc:
                raise ValueError("GEMMA_PID doit être un entier") from exc
        monitor_raw = os.environ.get("GEMMA_MONITOR", "").strip().lower()
        monitor_gemma = gemma_pid is not None or monitor_raw in (
            "1",
            "true",
            "yes",
            "on",
        )
        return cls(
            sim_limit_gb=_parse_env_float(
                "SIM_RAM_LIMIT_GB", DEFAULT_SIM_RAM_LIMIT_GB
            ),
            gemma_limit_gb=_parse_env_float(
                "GEMMA_RAM_LIMIT_GB", DEFAULT_GEMMA_RAM_LIMIT_GB
            ),
            host_reserve_gb=_parse_env_float(
                "HOST_FREE_RESERVE_GB", DEFAULT_HOST_FREE_RESERVE_GB
            ),
            interval_s=_parse_env_float("MEMORY_POLL_INTERVAL_S", DEFAULT_INTERVAL_S),
            gemma_pid=gemma_pid,
            monitor_gemma=monitor_gemma,
        )


def _sim_rss_bytes() -> int | None:
    try:
        import psutil
    except ImportError:  # pragma: no cover - dépend de l'environnement
        return None
    try:
        return int(psutil.Process().memory_info().rss)
    except Exception:  # noqa: BLE001 - métrique best effort
        return None


def _host_available_bytes() -> int | None:
    try:
        import psutil
    except ImportError:  # pragma: no cover - dépend de l'environnement
        return None
    try:
        return int(psutil.virtual_memory().available)
    except Exception:  # noqa: BLE001 - métrique best effort
        return None


def _windows_gemma_rss_bytes(config: MemoryGuardConfig) -> int | None:
    """RSS de Gemma mesurée côté Windows hôte via PowerShell (lecture seule)."""
    if not config.monitor_gemma:
        return None
    if config.gemma_pid is not None:
        query = f"(Get-Process -Id {config.gemma_pid} -ErrorAction Stop).WorkingSet64"
    else:
        pattern = "|".join(_GEMMA_PROCESS_NAMES)
        query = (
            "Get-Process | Where-Object { $_.ProcessName -match "
            f"'{pattern}' }} | Select-Object -First 1 -ExpandProperty WorkingSet64"
        )
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", query],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except Exception:  # noqa: BLE001 - métrique best effort
        return None
    if result.returncode != 0:
        return None
    raw = result.stdout.strip()
    if not raw:
        return None
    try:
        value = int(float(raw))
    except ValueError:
        return None
    return value if value > 0 else None


class MemoryGuard:
    """Sonde mémoire avec échantillonneurs injectables pour les tests."""

    def __init__(
        self,
        config: MemoryGuardConfig | None = None,
        *,
        sim_rss_bytes_sampler: Callable[[], int | None] | None = None,
        gemma_rss_bytes_sampler: Callable[[], int | None] | None = None,
        host_available_bytes_sampler: Callable[[], int | None] | None = None,
    ) -> None:
        self.config = config or MemoryGuardConfig.from_env()
        self._sim_sampler = sim_rss_bytes_sampler or _sim_rss_bytes
        self._host_sampler = host_available_bytes_sampler or _host_available_bytes
        if gemma_rss_bytes_sampler is not None:
            self._gemma_sampler: Callable[[], int | None] = gemma_rss_bytes_sampler
        else:
            self._gemma_sampler = (
                lambda: _windows_gemma_rss_bytes(self.config)
            )

    @property
    def monitor_interval_s(self) -> float:
        return self.config.interval_s

    def sample(self) -> dict:
        sim_rss = self._sim_sampler()
        gemma_rss = self._gemma_sampler()
        host_available = self._host_sampler()
        return {
            "label": "memory",
            "limits": {
                "sim_limit_gb": self.config.sim_limit_gb,
                "max_sim_limit_gb": MAX_SIM_RAM_LIMIT_GB,
                "gemma_limit_gb": self.config.gemma_limit_gb,
                "host_reserve_gb": self.config.host_reserve_gb,
            },
            "wsl": {
                "scope": "simulation_et_hote_wsl2",
                "rss_bytes": sim_rss,
                "limit_gb": self.config.sim_limit_gb,
                "host_available_bytes": host_available,
                "host_reserve_gb": self.config.host_reserve_gb,
            },
            "windows_host": {
                "scope": "gemma_cote_windows_hote",
                "rss_bytes": gemma_rss,
                "limit_gb": self.config.gemma_limit_gb,
                "available": self.config.monitor_gemma,
                "pid": self.config.gemma_pid,
                "process_names": list(_GEMMA_PROCESS_NAMES),
            },
        }

    def breach_reason(self) -> str | None:
        """Retourne la raison du déclenchement, ou ``None`` si tout va bien."""
        sample = self.sample()
        sim_rss = sample["wsl"]["rss_bytes"]
        if sim_rss is not None and sim_rss > self.config.sim_limit_gb * GB:
            return (
                f"MEMORY_GUARD: SIM_RAM_LIMIT_GB dépassée "
                f"({sim_rss / GB:.2f} Go > {self.config.sim_limit_gb:g} Go)"
            )
        gemma_rss = sample["windows_host"]["rss_bytes"]
        if gemma_rss is not None and gemma_rss > self.config.gemma_limit_gb * GB:
            return (
                f"MEMORY_GUARD: GEMMA_RAM_LIMIT_GB dépassée "
                f"({gemma_rss / GB:.2f} Go > {self.config.gemma_limit_gb:g} Go)"
            )
        host_available = sample["wsl"]["host_available_bytes"]
        if (
            host_available is not None
            and host_available < self.config.host_reserve_gb * GB
        ):
            return (
                f"MEMORY_GUARD: HOST_FREE_RESERVE_GB sous la réserve "
                f"({host_available / GB:.2f} Go disponibles < "
                f"{self.config.host_reserve_gb:g} Go)"
            )
        return None


def memory_snapshot() -> dict:
    """Instantané mémoire étiqueté ``wsl`` / ``windows_host`` pour les états."""
    return MemoryGuard(MemoryGuardConfig.from_env()).sample()


__all__ = [
    "DEFAULT_GEMMA_RAM_LIMIT_GB",
    "DEFAULT_HOST_FREE_RESERVE_GB",
    "DEFAULT_INTERVAL_S",
    "DEFAULT_SIM_RAM_LIMIT_GB",
    "MAX_SIM_RAM_LIMIT_GB",
    "MemoryGuard",
    "MemoryGuardConfig",
    "memory_snapshot",
]
