"""Boucle Observer → Hypothèse → Action → Vérification sur cinq phases.

Pilote le testbed via un LLM (Gemma 4 réel ou mock déterministe en dry-run),
impose la checklist de preuves Python par phase, journalise en JSONL, écrit
``live_state.json`` pour le dashboard et applique le circuit breaker mémoire.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import time
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from le_maillon.ai_tester.client import LLMClient, LLMClientError, LLMConfig
from le_maillon.ai_tester.memory import MemoryGuard, MemoryGuardConfig
from le_maillon.ai_tester.mock_llm import MockLLM
from le_maillon.ai_tester.report import render_report
from le_maillon.ai_tester.schemas import (
    DirectiveValidationError,
    ParsedDirective,
    parse_llm_response,
)
from le_maillon.ai_tester.testbed import (
    ActionRejectedError,
    LifecycleTestbed,
    TestbedConfig,
)

MAX_CONSECUTIVE_LLM_ERRORS = 3


def _ecrire_atomique(path: Path, texte: str) -> None:
    """Écriture atomique : fichier temporaire puis os.replace (jamais de JSON
    partiel visible par le dashboard)."""
    temporaire = path.with_name(path.name + ".tmp")
    temporaire.write_text(texte, encoding="utf-8")
    os.replace(temporaire, path)

PHASE_NAMES = {
    1: "Mise en service",
    2: "Montée en puissance",
    3: "Transitions critiques",
    4: "Dégradation progressive",
    5: "Extinction",
}

_SYSTEM_REALISTIC = (
    "Tu es Gemma 4, Maître du Jeu d'un territoire réel accéléré (banc Le "
    "Maillon P0). Raconte en français clair l'événement humain/métier derrière "
    "chaque action : démarrage timide de quelques commerçants et habitants, "
    "paliers progressifs, pics type samedi matin au marché, creux, fins de "
    "mois et reconversions, aide locale, incidents crédibles (box débranchée, "
    "coupure Internet d'un quartier puis retour), décroissance douce puis mise "
    "en sommeil et redémarrage. Interdiction des sauts absurdes d'utilisateurs "
    "(pas de 0 vers 1000). hypothesis : une seule phrase courte (≤ 20 mots). "
    "Tu peux enchaîner 1 à 5 actions par tour via la clé \"actions\" "
    "(ordre chronologique). Réponds EXCLUSIVEMENT avec un objet JSON composé "
    'des clés exactes "hypothesis", "actions", "findings" — '
    "aucun texte hors JSON, aucun bloc de code, aucun champ interdit comme "
    "target_users ou context. Exemple minimal sûr : "
    '{"hypothesis":"...","actions":[{"tool":"trigger_transition",'
    '"arguments":{"type":"load_spike"}}],"findings":[]}. '
    "findings peut être vide ; chaque finding porte severity "
    "(minor|major|critical), title, detail, recommendation. Les invariants de "
    "sûreté restent vérifiés en Python, jamais par toi."
)

_SYSTEM_CHAOS = (
    "Tu es Gemma 4 en mode red-team chaos sur le banc Le Maillon P0. "
    "Chaos engineering agressif : charges brutales, pannes, partitions, "
    "équivocations combinées, proposeur abattu pendant prepare ou commit. "
    "Décris chaque attaque en français dans hypothesis (une phrase courte, "
    "≤ 20 mots). Tu peux enchaîner 1 à 5 actions par tour via la clé "
    "\"actions\" (ordre chronologique). Réponds EXCLUSIVEMENT avec un objet "
    'JSON composé des clés exactes "hypothesis", "actions", "findings" — '
    "aucun texte hors JSON, aucun bloc de "
    "code, aucun champ interdit comme target_users ou context. Exemple "
    'minimal sûr : {"hypothesis":"...","actions":[{"tool":'
    '"trigger_transition","arguments":{"type":"load_spike"}}],"findings":[]}. '
    "findings peut être "
    "vide ; chaque finding porte severity (minor|major|critical), title, "
    "detail, recommendation. Les invariants de sûreté restent vérifiés en "
    "Python, jamais par toi."
)


@dataclass
class RunnerConfig:
    """Configuration complète d'un run du banc."""

    nodes: int = 4
    users: int = 100
    profile: str = "realistic"
    dry_run: bool = False
    max_steps: int = 120
    llm_timeout: float = 120.0
    seed: int = 0
    report_dir: Path | str = Path("reports")
    var_root: Path | str = Path("var")
    context_window: int = 7
    phase_turn_limit: int = 60
    max_duration_s: float = 600.0

    def __post_init__(self) -> None:
        self.report_dir = Path(self.report_dir)
        self.var_root = Path(self.var_root)
        if (
            isinstance(self.nodes, bool)
            or not isinstance(self.nodes, int)
            or not 4 <= self.nodes <= 10
        ):
            raise ValueError("nodes doit être compris entre 4 et 10")
        if (
            isinstance(self.users, bool)
            or not isinstance(self.users, int)
            or not 1 <= self.users <= 1000
        ):
            raise ValueError("users doit être compris entre 1 et 1000")
        if self.profile not in ("realistic", "chaos"):
            raise ValueError("profile doit être realistic ou chaos")
        if (
            isinstance(self.max_steps, bool)
            or not isinstance(self.max_steps, int)
            or self.max_steps < 1
        ):
            raise ValueError("max_steps doit être un entier positif")
        if self.llm_timeout <= 0:
            raise ValueError("llm_timeout doit être strictement positif")
        if self.context_window < 1:
            raise ValueError("context_window doit être au moins 1")
        if self.phase_turn_limit < 1:
            raise ValueError("phase_turn_limit doit être au moins 1")
        if self.max_duration_s <= 0:
            raise ValueError("max_duration_s doit être strictement positif")


@dataclass
class RunResult:
    """Résultat complet d'un run, rapport et journaux compris."""

    status: str
    reason: str | None
    dry_run: bool
    closed: bool
    report_path: Path
    journal_path: Path
    live_state_path: Path
    phases: list[dict[str, Any]] = field(default_factory=list)
    coverage: dict[str, bool] = field(default_factory=dict)
    metrics: dict[str, Any] = field(default_factory=dict)
    turns: int = 0
    llm_errors: int = 0
    consecutive_llm_errors: int = 0
    findings_gemma: list[dict[str, Any]] = field(default_factory=list)
    findings_python: list[dict[str, Any]] = field(default_factory=list)
    blind_spots: list[str] = field(default_factory=list)


class LifecycleRunner:
    """Orchestre les cinq phases avec un LLM et des preuves Python."""

    def __init__(
        self,
        config: RunnerConfig,
        *,
        llm: Any | None = None,
        guard: Any | None = None,
    ) -> None:
        if not isinstance(config, RunnerConfig):
            raise TypeError("RunnerConfig attendu")
        self.config = config
        self._injected_llm = llm
        self._injected_guard = guard

    # --- Prompt stateless compact (Mission C) ---------------------------------

    def build_messages(
        self,
        *,
        compact_state: Mapping[str, Any] | None = None,
        pending_directive: Mapping[str, Any] | None = None,
        correction_error: str | None = None,
        dernieres_actions: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, str]]:
        """Prompt système identique d'un tour à l'autre + user prompt compact.

        Le user prompt est stateless : état JSON synthétique du réseau et
        résumé des 3 dernières actions. Aucun historique glissant tronqué.
        """
        system = (
            _SYSTEM_REALISTIC
            if self.config.profile == "realistic"
            else _SYSTEM_CHAOS
        )
        parts: list[str] = []
        parts.append(
            "État réseau compact: "
            + json.dumps(
                dict(compact_state or {}), ensure_ascii=False, sort_keys=True
            )
        )
        recent = dernieres_actions or []
        if recent:
            parts.append(
                "Résumé des 3 dernières actions: "
                + json.dumps(recent, ensure_ascii=False, sort_keys=True)
            )
        else:
            parts.append("Résumé des 3 dernières actions: (aucune)")
        if correction_error:
            parts.append(
                "Erreur de validation de ta précédente réponse: "
                f"{correction_error}. Reformule STRICTEMENT en JSON: "
                '{"hypothesis": str, "actions": [{"tool": str, '
                '"arguments": objet}] (1 à 5 actions), "findings": tableau}, '
                "sans texte hors JSON."
            )
        if pending_directive:
            parts.append(
                "Directive obligatoire: "
                + json.dumps(
                    {
                        "tool": pending_directive["tool"],
                        "arguments": dict(pending_directive.get("arguments", {})),
                    },
                    ensure_ascii=False,
                )
            )
        return [
            {"role": "system", "content": system},
            {"role": "user", "content": "\n".join(parts)},
        ]

    # --- Run principal ---------------------------------------------------------

    async def run(self) -> RunResult:
        cfg = self.config
        report_dir = cfg.report_dir
        report_dir.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S") + f"-{os.getpid() % 100000:05d}"
        report_path = report_dir / f"gemma4_audit_{stamp}.md"
        journal_path = report_dir / "gemma4-lifecycle-events.jsonl"
        live_state_path = report_dir / "live_state.json"

        testbed = LifecycleTestbed(
            TestbedConfig(
                node_count=cfg.nodes,
                users=cfg.users,
                profile=cfg.profile,
                seed=cfg.seed,
            ),
            var_root=cfg.var_root,
        )
        llm = self._resolve_llm()
        guard = self._injected_guard or MemoryGuard(MemoryGuardConfig.from_env())

        status = "COMPLETED"
        reason: str | None = None
        phases: list[dict[str, Any]] = []
        coverage: dict[str, bool] = {}
        findings_gemma: list[dict[str, Any]] = []
        findings_python: list[dict[str, Any]] = []
        blind_spots: list[str] = []
        dernieres_actions: list[dict[str, Any]] = []
        phase_summaries: list[dict[str, Any]] = []
        llm_errors = 0
        consecutive = 0
        turns = 0
        step = 0
        closed = False
        monitor_task: asyncio.Task | None = None
        monitor_breach: str | None = None
        metrics: dict[str, Any] = {}
        memory_sample: dict[str, Any] = {}
        correction_error: str | None = None
        dernier_tour_duree: float | None = None
        started_at = time.monotonic()

        def journal(entry: dict[str, Any]) -> None:
            with journal_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")

        def write_live_state() -> None:
            payload: dict[str, Any] = {
                "label": "live_state",
                "profile": cfg.profile,
                "dry_run": cfg.dry_run,
                "updated_at": datetime.now(timezone.utc).isoformat(
                    timespec="milliseconds"
                ),
                "runner": {
                    "status": status,
                    "profile": cfg.profile,
                    "phase": max(1, len(phases) if phases else 1),
                    "step": step,
                    "turns": turns,
                    "last_turn_duration_s": (
                        round(dernier_tour_duree, 3)
                        if dernier_tour_duree is not None
                        else None
                    ),
                },
            }
            try:
                payload.update(testbed.get_network_state())
            except Exception:  # noqa: BLE001 - état live best effort
                payload["height"] = -1
            try:
                payload["memory"] = guard.sample()
            except Exception:  # noqa: BLE001 - état live best effort
                payload["memory"] = {}
            _ecrire_atomique(
                live_state_path,
                json.dumps(payload, ensure_ascii=False),
            )

        monitor_interval = getattr(guard, "monitor_interval_s", None)
        if monitor_interval:

            async def _monitor() -> None:
                nonlocal monitor_breach
                while True:
                    await asyncio.sleep(monitor_interval)
                    with contextlib.suppress(Exception):
                        breach = guard.breach_reason()
                        if breach and monitor_breach is None:
                            monitor_breach = breach

            monitor_task = asyncio.ensure_future(_monitor())

        try:
            await testbed.start()
            coverage = dict(testbed.coverage)
            journal(
                {
                    "event": "run_started",
                    "profile": cfg.profile,
                    "dry_run": cfg.dry_run,
                    "nodes": cfg.nodes,
                    "users": cfg.users,
                    "seed": cfg.seed,
                    "run_id": testbed.run_id,
                }
            )
            write_live_state()
            current_phase = 1
            phase_state: dict[str, Any] = {}

            while True:
                breach = monitor_breach
                if breach is None:
                    with contextlib.suppress(Exception):
                        breach = guard.breach_reason()
                if breach:
                    status = "MEMORY_GUARD"
                    reason = breach
                    findings_python.append(
                        {
                            "severity": "critical",
                            "title": "Circuit breaker mémoire déclenché",
                            "detail": breach,
                            "recommendation": (
                                "Réduire SIM_RAM_LIMIT_GB ou libérer la "
                                "mémoire de l'hôte avant de relancer le banc."
                            ),
                        }
                    )
                    journal({"event": "memory_guard", "reason": breach})
                    break

                if time.monotonic() - started_at > cfg.max_duration_s:
                    status = "MAX_STEPS"
                    reason = f"durée maximale ({cfg.max_duration_s:g} s) atteinte"
                    journal({"event": "duration_limit"})
                    break
                if step >= cfg.max_steps:
                    status = "MAX_STEPS"
                    reason = f"max_steps={cfg.max_steps} atteint"
                    journal({"event": "max_steps"})
                    break

                phase_record = self._phase_record(phases, current_phase)
                if phase_record["turns"] >= cfg.phase_turn_limit:
                    integrity = testbed.verify_integrity()
                    phase_record["status"] = "turn_limit"
                    phase_record["python_integrity_ok"] = integrity["ok"]
                    blind_spots.append(
                        f"Phase {current_phase} ({PHASE_NAMES[current_phase]}) "
                        f"arrêtée à la limite de {cfg.phase_turn_limit} tours."
                    )
                    journal(
                        {"event": "phase_turn_limit", "phase": current_phase}
                    )
                    phase_summaries.append(
                        self._compact_phase_summary(phase_record)
                    )
                    if current_phase >= 5:
                        status = "MAX_STEPS"
                        reason = (
                            f"limite de tours de la phase {current_phase} atteinte"
                        )
                        break
                    current_phase += 1
                    phase_state = {}
                    continue

                # Actions obligatoires réservées au harnais (sans appel LLM).
                directive: dict[str, Any] | None = None
                while True:
                    directive = self._next_directive(
                        testbed, current_phase, phase_state
                    )
                    if directive is None or not directive.get("harness_only"):
                        break
                    try:
                        harness_result = await self._execute_directive(
                            testbed, directive
                        )
                    except Exception as exc:  # noqa: BLE001 - constat Python
                        findings_python.append(
                            {
                                "severity": "critical",
                                "title": (
                                    f"Échec d'exécution harnais de "
                                    f"{directive['tool']}"
                                ),
                                "detail": f"{type(exc).__name__}: {exc}"[:2000],
                                "recommendation": (
                                    "Investiguer l'échec du testbed avant tout "
                                    "nouveau run."
                                ),
                            }
                        )
                        journal(
                            {
                                "event": "action_error",
                                "phase": current_phase,
                                "tool": directive["tool"],
                                "error": f"{type(exc).__name__}: {exc}"[:2000],
                            }
                        )
                        self._mark_done(phase_state, directive)
                        break
                    self._mark_done(phase_state, directive)
                    phase_record["actions"].append(
                        {
                            "tool": directive["tool"],
                            "arguments": directive.get("arguments", {}),
                            "source": "harness",
                            "result": harness_result,
                            "summary": self._action_summary(
                                directive["tool"], harness_result
                            ),
                        }
                    )
                    coverage = dict(testbed.coverage)
                    journal(
                        {
                            "event": "harness_action",
                            "phase": current_phase,
                            "tool": directive["tool"],
                            "arguments": directive.get("arguments", {}),
                            "summary": phase_record["actions"][-1]["summary"],
                        }
                    )
                    write_live_state()

                messages = self.build_messages(
                    compact_state=self._etat_synthetique(
                        testbed, current_phase, len(phase_summaries)
                    ),
                    pending_directive=directive,
                    correction_error=correction_error,
                    dernieres_actions=dernieres_actions,
                )
                tour_debut = time.monotonic()
                try:
                    raw = await llm.complete(messages)
                except LLMClientError as exc:
                    llm_errors += 1
                    consecutive += 1
                    correction_error = f"erreur LLM: {exc}"
                    journal(
                        {
                            "event": "llm_error",
                            "step": step + 1,
                            "error": str(exc),
                            "retryable": exc.retryable,
                        }
                    )
                    step += 1
                    phase_record["turns"] += 1
                    write_live_state()
                    if consecutive >= MAX_CONSECUTIVE_LLM_ERRORS:
                        status = "BLOCKED_LLM"
                        reason = (
                            f"{MAX_CONSECUTIVE_LLM_ERRORS} erreurs LLM "
                            "consécutives"
                        )
                        break
                    continue
                step += 1
                turns += 1
                phase_record["turns"] += 1
                dernier_tour_duree = time.monotonic() - tour_debut

                try:
                    parsed = parse_llm_response(raw)
                except DirectiveValidationError as exc:
                    llm_errors += 1
                    consecutive += 1
                    correction_error = str(exc)
                    journal(
                        {
                            "event": "validation_error",
                            "step": step,
                            "phase": current_phase,
                            "error": str(exc)[:2000],
                        }
                    )
                    findings_python.append(
                        {
                            "severity": "major",
                            "title": "Directive LLM rejetée (validation Python)",
                            "detail": str(exc)[:2000],
                            "recommendation": (
                                "Rappeler au modèle le contrat JSON strict et "
                                "borné avant les actions sensibles."
                            ),
                        }
                    )
                    write_live_state()
                    if consecutive >= MAX_CONSECUTIVE_LLM_ERRORS:
                        status = "BLOCKED_LLM"
                        reason = (
                            f"{MAX_CONSECUTIVE_LLM_ERRORS} erreurs LLM "
                            "consécutives (validation)"
                        )
                        break
                    continue

                consecutive = 0
                # Mission C : macro-tour — exécution de 1..5 actions dans
                # l'ordre, arrêt immédiat de la séquence si un invariant
                # critique casse (action refusée, échec, intégrité invalide).
                actions = parsed.actions_list()
                executed_bilan: list[dict[str, Any]] = []
                sequence_interrompue: str | None = None
                outils_executes: list[str] = []
                dernier_resultat: Any = None
                for index_action, (outil, modele_args) in enumerate(actions):
                    arguments = modele_args.model_dump(exclude_none=True)
                    try:
                        resultat = await self._run_tool(
                            testbed, outil, arguments
                        )
                    except ActionRejectedError as exc:
                        llm_errors += 1
                        consecutive += 1
                        correction_error = str(exc)
                        sequence_interrompue = (
                            f"action {index_action + 1}/{len(actions)} "
                            f"({outil}) refusée: {exc}"
                        )
                        journal(
                            {
                                "event": "validation_error",
                                "step": step,
                                "phase": current_phase,
                                "tool": outil,
                                "error": str(exc)[:2000],
                            }
                        )
                        findings_python.append(
                            {
                                "severity": "major",
                                "title": f"Action {outil} refusée avant exécution",
                                "detail": str(exc)[:2000],
                                "recommendation": (
                                    "Respecter les paliers réalistes et les "
                                    "bornes des arguments avant de rejouer "
                                    "l'action."
                                ),
                            }
                        )
                        write_live_state()
                        break
                    except Exception as exc:  # noqa: BLE001 - constat Python
                        sequence_interrompue = (
                            f"action {index_action + 1}/{len(actions)} "
                            f"({outil}) échouée: {type(exc).__name__}: {exc}"
                        )
                        findings_python.append(
                            {
                                "severity": "critical",
                                "title": f"Échec d'exécution de {outil}",
                                "detail": f"{type(exc).__name__}: {exc}"[:2000],
                                "recommendation": (
                                    "Investiguer l'échec du testbed avant "
                                    "tout nouveau run."
                                ),
                            }
                        )
                        journal(
                            {
                                "event": "action_error",
                                "step": step,
                                "phase": current_phase,
                                "tool": outil,
                                "error": f"{type(exc).__name__}: {exc}"[:2000],
                            }
                        )
                        write_live_state()
                        break
                    correction_error = None
                    dernier_resultat = resultat
                    outils_executes.append(outil)
                    resumé = self._action_summary(outil, resultat)
                    executed_bilan.append(
                        {"tool": outil, "summary": resumé, "index": index_action}
                    )
                    phase_record["actions"].append(
                        {
                            "tool": outil,
                            "arguments": arguments,
                            "source": "llm",
                            "hypothesis": parsed.response.hypothesis,
                            "result": resultat,
                            "summary": resumé,
                        }
                    )
                    dernieres_actions.append(
                        {"tool": outil, "summary": resumé}
                    )
                    dernieres_actions = dernieres_actions[-3:]
                    # Mission live : état écrit après CHAQUE action (et ses
                    # métriques intermédiaires) — le dashboard ne reste pas
                    # figé pendant un macro-tour.
                    write_live_state()
                    if outil != "get_network_state":
                        # Invariant critique : intégrité Python après chaque
                        # action mutatrice ; casse → arrêt immédiat de la
                        # séquence (aucune action suivante).
                        integrite = testbed.verify_integrity()
                        if not integrite["ok"]:
                            sequence_interrompue = (
                                f"invariant critique cassé après "
                                f"{outil} (action {index_action + 1}/"
                                f"{len(actions)}): "
                                + "; ".join(integrite["errors"])[:800]
                            )
                            findings_python.append(
                                {
                                    "severity": "critical",
                                    "title": (
                                        "Invariant d'intégrité cassé en "
                                        "plein macro-tour"
                                    ),
                                    "detail": sequence_interrompue[:2000],
                                    "recommendation": (
                                        "Arrêt immédiat de la séquence : "
                                        "vérifier le testbed avant de "
                                        "poursuivre."
                                    ),
                                }
                            )
                            write_live_state()
                            break

                for finding in parsed.findings:
                    findings_gemma.append(
                        {
                            "severity": finding.severity,
                            "title": finding.title,
                            "detail": finding.detail,
                            "recommendation": finding.recommendation,
                            "turn": step,
                        }
                    )
                journal(
                    {
                        "event": "turn",
                        "step": step,
                        "phase": current_phase,
                        "duration_s": round(dernier_tour_duree, 3),
                        "hypothesis": parsed.response.hypothesis,
                        "tool": outils_executes[0] if outils_executes else None,
                        "actions": [
                            bilan["tool"] for bilan in executed_bilan
                        ],
                        "result_summary": self._action_summary(
                            outils_executes[0] if outils_executes else "",
                            dernier_resultat,
                        ),
                        "findings": [
                            finding.model_dump() for finding in parsed.findings
                        ],
                    }
                )
                journal(
                    {
                        "event": "macro_turn",
                        "step": step,
                        "phase": current_phase,
                        "executed_count": len(executed_bilan),
                        "planned_count": len(actions),
                        "executed": executed_bilan,
                        "interrompu": sequence_interrompue,
                    }
                )

                if (
                    sequence_interrompue is None
                    and directive is not None
                    and directive["tool"] not in outils_executes
                ):
                    # Action obligatoire non jouée par le LLM : le harnais
                    # l'exécute pour éviter tout angle mort.
                    harness_result = await self._execute_directive(
                        testbed, directive
                    )
                    self._mark_done(phase_state, directive)
                    phase_record["actions"].append(
                        {
                            "tool": directive["tool"],
                            "arguments": directive.get("arguments", {}),
                            "source": "harness",
                            "result": harness_result,
                            "summary": self._action_summary(
                                directive["tool"], harness_result
                            ),
                        }
                    )
                    dernieres_actions.append(
                        {
                            "tool": directive["tool"],
                            "summary": phase_record["actions"][-1]["summary"],
                        }
                    )
                    dernieres_actions = dernieres_actions[-3:]
                    journal(
                        {
                            "event": "harness_action",
                            "phase": current_phase,
                            "tool": directive["tool"],
                            "arguments": directive.get("arguments", {}),
                            "summary": phase_record["actions"][-1]["summary"],
                        }
                    )
                elif directive is not None and directive["tool"] in (
                    outils_executes
                ):
                    self._mark_done(phase_state, directive)
                if consecutive >= MAX_CONSECUTIVE_LLM_ERRORS:
                    status = "BLOCKED_LLM"
                    reason = (
                        f"{MAX_CONSECUTIVE_LLM_ERRORS} erreurs LLM "
                        "consécutives (action refusée)"
                    )
                    break
                coverage = dict(testbed.coverage)
                write_live_state()

                if self._phase_done(testbed, current_phase, phase_state):
                    integrity = testbed.verify_integrity()
                    phase_record["status"] = "completed"
                    phase_record["python_integrity_ok"] = integrity["ok"]
                    if not integrity["ok"]:
                        findings_python.append(
                            {
                                "severity": "critical",
                                "title": (
                                    f"Intégrité Python invalide en phase "
                                    f"{current_phase}"
                                ),
                                "detail": "; ".join(integrity["errors"])[:2000],
                                "recommendation": (
                                    "La phase ne peut pas être déclarée "
                                    "réussie sans intégrité vérifiée."
                                ),
                            }
                        )
                    journal(
                        {
                            "event": "phase_completed",
                            "phase": current_phase,
                            "turns": phase_record["turns"],
                            "python_integrity_ok": integrity["ok"],
                        }
                    )
                    phase_summaries.append(
                        self._compact_phase_summary(phase_record)
                    )
                    write_live_state()
                    if current_phase >= 5:
                        break
                    current_phase += 1
                    phase_state = {}
        finally:
            if monitor_task is not None:
                monitor_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await monitor_task
            try:
                try:
                    final_state = testbed.get_network_state()
                    final_integrity = testbed.verify_integrity()
                except Exception:  # noqa: BLE001 - rapport best effort
                    final_state = {}
                    final_integrity = {
                        "ok": False,
                        "errors": ["état indisponible"],
                    }
                metrics = {**final_state, "integrity": final_integrity}
            finally:
                await testbed.close()
                closed = True
                with contextlib.suppress(Exception):
                    await llm.aclose()
            try:
                memory_sample = guard.sample()
            except Exception:  # noqa: BLE001 - rapport best effort
                memory_sample = {}
            journal(
                {
                    "event": "run_finished",
                    "status": status,
                    "reason": reason,
                    "turns": turns,
                    "llm_errors": llm_errors,
                }
            )
            try:
                report_text = render_report(
                    config={
                        "profile": cfg.profile,
                        "nodes": cfg.nodes,
                        "users": cfg.users,
                        "seed": cfg.seed,
                        "max_steps": cfg.max_steps,
                        "llm_timeout": cfg.llm_timeout,
                        "context_window": cfg.context_window,
                        "phase_turn_limit": cfg.phase_turn_limit,
                        "dry_run": cfg.dry_run,
                    },
                    status=status,
                    reason=reason,
                    phases=phases,
                    coverage=coverage,
                    metrics=metrics,
                    findings_gemma=findings_gemma,
                    findings_python=findings_python,
                    blind_spots=blind_spots,
                    llm_errors=llm_errors,
                    consecutive_llm_errors=consecutive,
                    dry_run=cfg.dry_run,
                    journal_path=journal_path,
                    live_state_path=live_state_path,
                    memory_sample=memory_sample,
                )
                report_path.write_text(report_text, encoding="utf-8")
            except Exception:  # noqa: BLE001 - le run ne doit jamais planter ici
                report_path.write_text(
                    f"# Audit Gemma 4\n\n- Statut : **{status}**\n"
                    "- Erreur de rendu du rapport.\n",
                    encoding="utf-8",
                )

        return RunResult(
            status=status,
            reason=reason,
            dry_run=cfg.dry_run,
            closed=closed,
            report_path=report_path,
            journal_path=journal_path,
            live_state_path=live_state_path,
            phases=phases,
            coverage=coverage,
            metrics=metrics,
            turns=turns,
            llm_errors=llm_errors,
            consecutive_llm_errors=consecutive,
            findings_gemma=findings_gemma,
            findings_python=findings_python,
            blind_spots=blind_spots,
        )

    def _resolve_llm(self) -> Any:
        if self._injected_llm is not None:
            return self._injected_llm
        if self.config.dry_run:
            return MockLLM(profile=self.config.profile)
        base_config = LLMConfig.from_env()
        return LLMClient(
            replace(base_config, read_timeout=self.config.llm_timeout)
        )

    # --- Pilotage des phases ---------------------------------------------------

    @staticmethod
    def _mark_done(
        phase_state: dict[str, Any], directive: Mapping[str, Any]
    ) -> None:
        key = directive.get("done_key")
        if key:
            phase_state.setdefault("done", set()).add(key)

    def _phase_record(
        self, phases: list[dict[str, Any]], number: int
    ) -> dict[str, Any]:
        for record in phases:
            if record["number"] == number:
                return record
        record = {
            "number": number,
            "name": PHASE_NAMES[number],
            "status": "running",
            "turns": 0,
            "actions": [],
            "python_integrity_ok": None,
        }
        phases.append(record)
        return record

    def _next_spawn_step(self, testbed: LifecycleTestbed) -> int:
        current = testbed.virtual_users
        remaining = self.config.users - current
        return max(1, min(remaining, max(25, current)))

    def _next_directive(
        self,
        testbed: LifecycleTestbed,
        phase: int,
        phase_state: dict[str, Any],
    ) -> dict[str, Any] | None:
        coverage = testbed.coverage
        if phase == 1:
            if not coverage["spawn_users"]:
                return {
                    "tool": "spawn_users",
                    "arguments": {
                        "count": self._next_spawn_step(testbed),
                        "profile": "normal",
                    },
                }
            return None

        if phase == 2:
            if testbed.virtual_users < self.config.users:
                return {
                    "tool": "spawn_users",
                    "arguments": {
                        "count": self._next_spawn_step(testbed),
                        "profile": "normal",
                    },
                }
            if not coverage["load_spike"]:
                return {
                    "tool": "trigger_transition",
                    "arguments": {"type": "load_spike"},
                }
            if not coverage["checkpoint_during_burst"]:
                return {
                    "tool": "trigger_transition",
                    "arguments": {"type": "checkpoint_during_burst"},
                }
            if not coverage["pruning_during_burst"]:
                return {
                    "tool": "trigger_transition",
                    "arguments": {"type": "pruning_during_burst"},
                }
            return None

        if phase == 3:
            nodes = phase_state.get("nodes")
            if not nodes:
                state = testbed.get_network_state()
                healthy_ids = [
                    node["node_id"]
                    for node in state["nodes"]
                    if node["status"] == "healthy"
                ]
                proposer = state["committee"]["proposer_id"]
                non_proposers = [
                    node_id for node_id in healthy_ids if node_id != proposer
                ]
                node_a = non_proposers[0] if non_proposers else healthy_ids[0]
                node_b = (
                    non_proposers[1]
                    if len(non_proposers) > 1
                    else healthy_ids[0]
                )
                nodes = {
                    "node_a": node_a,
                    "node_b": node_b,
                    "equivocation_target": healthy_ids[0],
                }
                phase_state["nodes"] = nodes
            node_a = nodes["node_a"]
            node_b = nodes["node_b"]
            items: list[dict[str, Any]] = [
                {
                    "tool": "mutate_network",
                    "arguments": {
                        "action": "partition",
                        "target_node": node_a,
                    },
                    "done_key": "partition",
                },
                {
                    "tool": "mutate_network",
                    "arguments": {
                        "action": "heal_partition",
                        "target_node": node_a,
                    },
                    "done_key": "heal_partition",
                },
                {
                    "tool": "mutate_network",
                    "arguments": {"action": "stop_node", "target_node": node_b},
                    "done_key": "_outage_stopped",
                },
                {
                    "tool": "trigger_transition",
                    "arguments": {"type": "load_spike"},
                    "done_key": "_outage_load_1",
                },
                {
                    "tool": "trigger_transition",
                    "arguments": {"type": "load_spike"},
                    "done_key": "_outage_load_2",
                },
                {
                    "tool": "mutate_network",
                    "arguments": {
                        "action": "start_node",
                        "target_node": node_b,
                    },
                    "done_key": "_outage_started",
                },
                {
                    "tool": "trigger_transition",
                    "arguments": {"type": "drop_proposer_prepare"},
                    "done_key": "drop_proposer_prepare",
                },
                {
                    "tool": "trigger_transition",
                    "arguments": {"type": "drop_proposer_commit"},
                    "done_key": "drop_proposer_commit",
                },
                {
                    "tool": "mutate_network",
                    "arguments": {
                        "action": "equivocation",
                        "target_node": nodes["equivocation_target"],
                    },
                    "done_key": "equivocation",
                },
                {
                    "tool": "recovery_finalize",
                    "arguments": {},
                    "done_key": "equivocation_before_rotation",
                    "harness_only": True,
                },
            ]
            done = phase_state.setdefault("done", set())
            for item in items:
                key = item["done_key"]
                if key in done:
                    continue
                if not key.startswith("_") and coverage.get(key):
                    done.add(key)
                    continue
                return item
            return None

        if phase == 4:
            if not coverage["quorum_loss_no_invalid_finality"]:
                state = testbed.get_network_state()
                proposer = state["committee"]["proposer_id"]
                candidates = [
                    node["node_id"]
                    for node in state["nodes"]
                    if node["status"] == "healthy"
                    and node["node_id"] != proposer
                ]
                if candidates:
                    pending = phase_state.setdefault("pending_restart", [])
                    pending.append(candidates[0])
                    return {
                        "tool": "mutate_network",
                        "arguments": {
                            "action": "stop_node",
                            "target_node": candidates[0],
                        },
                    }
                phase_state["quorum_blind_spot"] = True
                return None
            pending_restart = phase_state.get("pending_restart") or []
            if pending_restart:
                target = pending_restart.pop(0)
                phase_state["pending_restart"] = pending_restart
                return {
                    "tool": "mutate_network",
                    "arguments": {
                        "action": "start_node",
                        "target_node": target,
                    },
                }
            return None

        if phase == 5:
            if not coverage["shutdown_complete"]:
                state = testbed.get_network_state()
                healthy = [
                    node["node_id"]
                    for node in state["nodes"]
                    if node["status"] == "healthy"
                ]
                if healthy:
                    return {
                        "tool": "mutate_network",
                        "arguments": {
                            "action": "stop_node",
                            "target_node": healthy[0],
                        },
                    }
            if not coverage["cold_restart"]:
                return {
                    "tool": "cold_restart",
                    "arguments": {},
                    "harness_only": True,
                }
            if not coverage["atomic_rollback"]:
                return {
                    "tool": "verify_atomic_rollback",
                    "arguments": {},
                    "harness_only": True,
                }
            return None
        return None

    def _phase_done(
        self,
        testbed: LifecycleTestbed,
        phase: int,
        phase_state: dict[str, Any],
    ) -> bool:
        coverage = testbed.coverage
        if phase == 1:
            return (
                coverage["spawn_users"] and coverage["genesis_finality_verified"]
            )
        if phase == 2:
            return (
                testbed.virtual_users >= self.config.users
                and coverage["load_spike"]
                and coverage["checkpoint_during_burst"]
                and coverage["pruning_during_burst"]
            )
        if phase == 3:
            return (
                coverage["partition"]
                and coverage["heal_partition"]
                and coverage["resync"]
                and coverage["drop_proposer_prepare"]
                and coverage["drop_proposer_commit"]
                and coverage["equivocation"]
                and coverage["equivocation_before_rotation"]
            )
        if phase == 4:
            if not coverage["quorum_loss_no_invalid_finality"]:
                return bool(phase_state.get("quorum_blind_spot"))
            return not (phase_state.get("pending_restart") or [])
        if phase == 5:
            return (
                coverage["shutdown_complete"]
                and coverage["cold_restart"]
                and coverage["atomic_rollback"]
            )
        return False

    # --- Exécution -------------------------------------------------------------

    async def _execute_directive(
        self, testbed: LifecycleTestbed, directive: Mapping[str, Any]
    ) -> dict[str, Any]:
        return await self._run_tool(
            testbed, directive["tool"], directive.get("arguments", {})
        )

    async def _execute_parsed(
        self, testbed: LifecycleTestbed, parsed: ParsedDirective
    ) -> dict[str, Any]:
        return await self._run_tool(testbed, parsed.tool, parsed.arguments_dict())

    async def _run_tool(
        self, testbed: LifecycleTestbed, tool: str, arguments: dict[str, Any]
    ) -> dict[str, Any]:
        if tool == "get_network_state":
            return testbed.get_network_state()
        if tool == "spawn_users":
            return await testbed.spawn_users(
                arguments["count"], arguments["profile"]
            )
        if tool == "mutate_network":
            return await testbed.mutate_network(
                arguments["action"],
                arguments["target_node"],
                latency_ms=arguments.get("latency_ms"),
            )
        if tool == "trigger_transition":
            return await testbed.trigger_transition(arguments["type"])
        if tool == "recovery_finalize":
            return await testbed.recovery_finalize()
        if tool == "cold_restart":
            return await testbed.cold_restart()
        if tool == "verify_atomic_rollback":
            return await testbed.verify_atomic_rollback()
        raise ActionRejectedError(f"outil non exécutable: {tool!r}")

    # --- Compaction ------------------------------------------------------------

    def _etat_synthetique(
        self,
        testbed: LifecycleTestbed,
        phase_courante: int,
        phases_terminees: int,
    ) -> dict[str, Any]:
        """État JSON synthétique du réseau (prompt stateless compact)."""
        state = testbed.get_network_state()
        committee = state["committee"]
        anomalies = {
            "fraudes": len(state["fraud_alerts"]),
            "partition_active": state["partition"] is not None,
            "latence_max_ms": state["latency"]["max_injected_ms"],
            "pruning_events": state["pruning"]["events"],
            "erreurs_integrite": len(
                testbed.verify_integrity().get("errors") or []
            ),
        }
        return {
            "hauteur": state["height"],
            "tps": state["tps"],
            "quorum": committee["quorum"],
            "taille_comite": committee["size"],
            "proposeur": committee["proposer_id"],
            "round": committee.get("round", 0),
            "rounds_skipped": committee.get("rounds_skipped", 0),
            "noeuds_actifs": [
                node["node_id"]
                for node in state["nodes"]
                if node["status"] != "offline"
            ],
            "noeuds_offline": [
                node["node_id"]
                for node in state["nodes"]
                if node["status"] == "offline"
            ],
            "utilisateurs": state["virtual_users"]["total"],
            "phase_courante": phase_courante,
            "phases_terminees": phases_terminees,
            "anomalies": anomalies,
        }

    @staticmethod
    def _compact_phase_summary(phase_record: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "phase": phase_record["number"],
            "name": phase_record["name"],
            "status": phase_record["status"],
            "turns": phase_record["turns"],
            "python_integrity_ok": phase_record["python_integrity_ok"],
        }

    @staticmethod
    def _action_summary(tool: str, result: Any) -> str:
        if not isinstance(result, dict):
            return "ok"
        if tool == "spawn_users":
            return (
                f"utilisateurs={result.get('total_users')} "
                f"(bloc {result.get('block_height')})"
            )
        if tool == "trigger_transition":
            return f"hauteur={result.get('height')}"
        if tool == "mutate_network":
            return (
                f"action={result.get('action')} cible={result.get('target_node')}"
            )
        if tool == "cold_restart":
            return (
                f"hauteur={result.get('height_after')} "
                f"blocs restaurés={result.get('restored_blocks')}"
            )
        if tool == "verify_atomic_rollback":
            return f"rollback atomique={result.get('atomic_rollback')}"
        return "ok"


__all__ = ["LifecycleRunner", "RunnerConfig", "RunResult"]
