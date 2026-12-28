"""Circuit breaker mémoire du banc Gemma 4.

Surveille la RSS de la simulation (WSL), la mémoire disponible de l'hôte et,
si activée, la RSS de Gemma côté Windows hôte (via PowerShell, lecture seule).
Au déclenchement : plus aucun appel LLM, arrêt propre du testbed, rapport
partiel avec la raison ``MEMORY_GUARD``. N'arrête jamais SSH, le serveur P0 ou
la V3, et ne lance jamais Gemma.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from typing import Any, Callable

GB = 1024**3

DEFAULT_SIM_RAM_LIMIT_GB = 4.0
MAX_SIM_RAM_LIMIT_GB = 8.0
DEFAULT_GEMMA_RAM_LIMIT_GB = 21.5
DEFAULT_HOST_FREE_RESERVE_GB = 2.0
DEFAULT_INTERVAL_S = 1.0
DEFAULT_POWERSHELL_EXE = "powershell.exe"
DEFAULT_GEMMA_PROCESS_PATTERN = "llama|ollama|lmstudio|gemma"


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
    powershell_exe: str = DEFAULT_POWERSHELL_EXE
    process_pattern: str = DEFAULT_GEMMA_PROCESS_PATTERN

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
        if not self.powershell_exe.strip():
            raise ValueError("POWERSHELL_EXE ne peut pas être vide")
        if not self.process_pattern.strip():
            raise ValueError("GEMMA_PROCESS_PATTERN ne peut pas être vide")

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
            powershell_exe=(
                os.environ.get("POWERSHELL_EXE", "").strip()
                or DEFAULT_POWERSHELL_EXE
            ),
            process_pattern=(
                os.environ.get("GEMMA_PROCESS_PATTERN", "").strip()
                or DEFAULT_GEMMA_PROCESS_PATTERN
            ),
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


def _windows_memory_sample(
    config: MemoryGuardConfig, run: Callable[..., Any] = subprocess.run
) -> dict[str, Any] | None:
    """Mesure Gemma côté Windows hôte en un seul appel PowerShell.

    Retourne la **somme** du Working Set des processus correspondant au motif
    (ou du PID fourni) et la **mémoire libre Windows**
    (``Win32_OperatingSystem.FreePhysicalMemory``). Lecture seule : ne lance
    et n'arrête jamais Gemma. Tout échec (returncode != 0, sortie vide, JSON
    invalide, timeout, PowerShell indisponible) renvoie ``None``.
    """
    if not config.monitor_gemma:
        return None
    if config.gemma_pid is not None:
        process_part = f"$procs = Get-Process -Id {config.gemma_pid}; "
    else:
        process_part = (
            "$procs = Get-Process | Where-Object { "
            f"$_.ProcessName -match '{config.process_pattern}' }}; "
        )
    query = (
        "$ErrorActionPreference = 'SilentlyContinue'; "
        + process_part
        + "$rss = ($procs | Measure-Object -Property WorkingSet64 -Sum).Sum; "
        "$free = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory; "
        "[pscustomobject]@{ rss_bytes = [int64]$rss; "
        "free_bytes = [int64]($free * 1024) } | ConvertTo-Json -Compress"
    )
    try:
        result = run(
            [config.powershell_exe, "-NoProfile", "-Command", query],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except Exception:  # noqa: BLE001 - métrique best effort
        return None
    if getattr(result, "returncode", 1) != 0:
        return None
    raw = (getattr(result, "stdout", "") or "").strip()
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    return {
        "rss_bytes": data.get("rss_bytes"),
        "free_bytes": data.get("free_bytes"),
    }


class MemoryGuard:
    """Sonde mémoire avec échantillonneurs injectables pour les tests."""

    def __init__(
        self,
        config: MemoryGuardConfig | None = None,
        *,
        sim_rss_bytes_sampler: Callable[[], int | None] | None = None,
        gemma_rss_bytes_sampler: Callable[[], int | None] | None = None,
        host_available_bytes_sampler: Callable[[], int | None] | None = None,
        windows_memory_sampler: Callable[[], dict[str, Any] | None] | None = None,
    ) -> None:
        self.config = config or MemoryGuardConfig.from_env()
        self._sim_sampler = sim_rss_bytes_sampler or _sim_rss_bytes
        self._host_sampler = host_available_bytes_sampler or _host_available_bytes
        if windows_memory_sampler is not None:
            # Voie de test/pilote : échantillon Windows injecté complet.
            self._windows_sampler: Callable[[], dict[str, Any] | None] = (
                windows_memory_sampler
            )
            self._gemma_sampler: Callable[[], int | None] | None = None
        elif gemma_rss_bytes_sampler is not None:
            # Voie de test simple : seule la RSS Gemma est injectée.
            self._windows_sampler = None
            self._gemma_sampler = gemma_rss_bytes_sampler
        else:
            # Voie réelle : un seul appel PowerShell (somme RSS + libre Windows).
            self._windows_sampler = lambda: _windows_memory_sample(self.config)
            self._gemma_sampler = None

    @property
    def monitor_interval_s(self) -> float:
        return self.config.interval_s

    def sample(self) -> dict:
        sim_rss = self._sim_sampler()
        host_available = self._host_sampler()
        gemma_rss: int | None = None
        windows_free: int | None = None
        if self._windows_sampler is not None:
            windows_data = self._windows_sampler() or {}
            gemma_rss = windows_data.get("rss_bytes")
            windows_free = windows_data.get("free_bytes")
        else:
            gemma_rss = self._gemma_sampler()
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
                "free_bytes": windows_free,
                "limit_gb": self.config.gemma_limit_gb,
                "available": self.config.monitor_gemma,
                "pid": self.config.gemma_pid,
                "process_pattern": self.config.process_pattern,
                "powershell_exe": self.config.powershell_exe,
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
        windows_free = sample["windows_host"]["free_bytes"]
        if (
            windows_free is not None
            and windows_free < self.config.host_reserve_gb * GB
        ):
            return (
                f"MEMORY_GUARD: HOST_WINDOWS_FREE sous la réserve "
                f"({windows_free / GB:.2f} Go libres < "
                f"{self.config.host_reserve_gb:g} Go)"
            )
        host_available = sample["wsl"]["host_available_bytes"]
        if (
            host_available is not None
            and host_available < self.config.host_reserve_gb * GB
        ):
            return (
                f"MEMORY_GUARD: HOST_WSL_FREE sous la réserve "
                f"({host_available / GB:.2f} Go disponibles < "
                f"{self.config.host_reserve_gb:g} Go)"
            )
        return None


def memory_snapshot() -> dict:
    """Instantané mémoire étiqueté ``wsl`` / ``windows_host`` pour les états."""
    return MemoryGuard(MemoryGuardConfig.from_env()).sample()


__all__ = [
    "DEFAULT_GEMMA_PROCESS_PATTERN",
    "DEFAULT_GEMMA_RAM_LIMIT_GB",
    "DEFAULT_HOST_FREE_RESERVE_GB",
    "DEFAULT_INTERVAL_S",
    "DEFAULT_POWERSHELL_EXE",
    "DEFAULT_SIM_RAM_LIMIT_GB",
    "MAX_SIM_RAM_LIMIT_GB",
    "MemoryGuard",
    "MemoryGuardConfig",
    "_windows_memory_sample",
    "memory_snapshot",
]
