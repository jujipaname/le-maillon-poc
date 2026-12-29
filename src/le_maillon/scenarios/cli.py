"""CLI locale des scénarios P0 : exécution hors réseau, JSON exploitable.

Usage :
    python -m le_maillon.scenarios.cli <scenario> [--node-count N]
        [--crypto-backend simulated] [--seed S] [--var-root CHEMIN]
        [--out CHEMIN]

La CLI n'ouvre aucun port, ne contacte aucun service et n'installe rien : elle
exécute le scénario sur un simulateur local jetable (``var_root``) et écrit le
résultat JSON complet sur stdout (et dans ``--out`` si fourni). Code de sortie
``0`` si le scénario est ``completed``, ``1`` sinon.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import uuid
import warnings
from pathlib import Path
from typing import Any

from le_maillon.config import NetworkConfig, SimulatorConfig
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.scenarios.registry import PUBLIC_SCENARIO_NAMES, register_scenarios
from le_maillon.util.clock import SimulatedClock

_START_MS = 1_700_000_000_000

_PRESETS: dict[str, dict[str, Any]] = {
    "supply_chain_loop": {
        "economy": {
            "lock_duration_days": 30,
            "monthly_reconversion_quota_pct": 50,
            "exit_fee_pct": 3,
        },
        "node_count": 4,
    },
    "validator_rotation": {"economy": {}, "node_count": 7},
    "energy_microgrid": {"economy": {}, "node_count": 4},
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m le_maillon.scenarios.cli",
        description=(
            "Exécute un scénario P0 en local (registre, API et CLI partagés) "
            "et imprime son résultat JSON métriques."
        ),
    )
    parser.add_argument("scenario")
    parser.add_argument("--node-count", type=int, default=None)
    parser.add_argument("--crypto-backend", default="simulated")
    parser.add_argument("--seed", type=int, default=16)
    parser.add_argument("--var-root", default="var/p0-scenarios-cli")
    parser.add_argument("--out", default=None)
    return parser


def build_config(name: str, args: argparse.Namespace) -> SimulatorConfig:
    preset = _PRESETS.get(name, {"economy": {}, "node_count": 4})
    node_count = (
        args.node_count if args.node_count is not None else preset["node_count"]
    )
    payload = {
        "economy": preset["economy"],
        "network": NetworkConfig(),
        "node_count": node_count,
        "seed": args.seed,
        "crypto_backend": args.crypto_backend,
        "run_id": uuid.uuid4().hex,
    }
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return SimulatorConfig(**payload)


async def _run_scenario(name: str, config: SimulatorConfig, var_root: str) -> dict[str, Any]:
    simulator = NetworkSimulator(
        var_root=var_root,
        config=config,
        clock=SimulatedClock(start_ms=_START_MS),
    )
    try:
        await register_scenarios(simulator)
        result = await simulator.run_scenario(name, config)
        return {
            "scenario": name,
            "status": result.status,
            "scenario_id": result.scenario_id,
            "result": result.result,
            "error": result.error,
        }
    finally:
        await simulator.close()


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.scenario not in PUBLIC_SCENARIO_NAMES:
        print(
            json.dumps(
                {
                    "error": "scénario inconnu",
                    "message": args.scenario,
                    "scenarios": list(PUBLIC_SCENARIO_NAMES),
                },
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        return 1
    config = build_config(args.scenario, args)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            payload = asyncio.run(
                _run_scenario(args.scenario, config, args.var_root)
            )
        except Exception as exc:  # noqa: BLE001 - l'erreur part en JSON sur stderr
            print(
                json.dumps(
                    {"error": "scenario_failed", "message": str(exc)},
                    ensure_ascii=False,
                ),
                file=sys.stderr,
            )
            return 1
    rendered = json.dumps(payload, ensure_ascii=False, indent=2)
    print(rendered)
    if args.out is not None:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    return 0 if payload["status"] == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
