"""Rapport Markdown d'audit du banc Gemma 4 « cycle de vie & chaos »."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Sequence

_SEVERITY_LABELS = {"critical": "Critique", "major": "Majeur", "minor": "Mineur"}
_PHASE_NAMES = {
    1: "Mise en service",
    2: "Montée en puissance",
    3: "Transitions critiques",
    4: "Dégradation progressive",
    5: "Extinction",
}


def _format_bytes(value: Any) -> str:
    if not isinstance(value, (int, float)) or value is None:
        return "n/d"
    size = float(value)
    for unit in ("o", "Kio", "Mio", "Gio"):
        if size < 1024 or unit == "Gio":
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} Gio"


def _finding_lines(findings: Sequence[Mapping[str, Any]]) -> list[str]:
    lines: list[str] = []
    for finding in findings:
        severity = str(finding.get("severity", "minor"))
        label = _SEVERITY_LABELS.get(severity, severity)
        lines.append(
            f"- **[{label}]** {finding.get('title', '')} — "
            f"{finding.get('detail', '')}"
        )
        recommendation = finding.get("recommendation")
        if recommendation:
            lines.append(f"  - Recommandation : {recommendation}")
    return lines


def _phase_sections(phases: Sequence[Mapping[str, Any]]) -> list[str]:
    lines: list[str] = []
    for phase in phases:
        number = phase.get("number")
        name = _PHASE_NAMES.get(number, f"Phase {number}")
        status = phase.get("status", "n/d")
        integrity = phase.get("python_integrity_ok")
        integrity_label = (
            "OK"
            if integrity is True
            else ("ÉCHEC" if integrity is False else "n/d")
        )
        lines.append(f"### Phase {number} — {name}")
        lines.append("")
        lines.append(
            f"- Statut : {status} — tours : {phase.get('turns', 0)} — "
            f"intégrité Python : {integrity_label}"
        )
        actions = phase.get("actions") or []
        for action in actions:
            source = action.get("source", "llm")
            arguments = action.get("arguments") or {}
            lines.append(
                f"  - [{source}] `{action.get('tool', '?')}` "
                f"{json_compact(arguments)} → {action.get('summary', '')}"
            )
        lines.append("")
    return lines


def json_compact(value: Any) -> str:
    import json

    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        return "{}"


def render_report(
    *,
    config: Mapping[str, Any],
    status: str,
    reason: str | None,
    phases: Sequence[Mapping[str, Any]],
    coverage: Mapping[str, bool],
    metrics: Mapping[str, Any],
    findings_gemma: Sequence[Mapping[str, Any]],
    findings_python: Sequence[Mapping[str, Any]],
    blind_spots: Sequence[str],
    llm_errors: int,
    consecutive_llm_errors: int,
    dry_run: bool,
    journal_path: Path | None,
    live_state_path: Path | None,
    memory_sample: Mapping[str, Any] | None,
) -> str:
    """Construit le rapport Markdown complet d'un run du banc."""
    lines: list[str] = []
    lines.append("# Audit Gemma 4 — banc cycle de vie & chaos")
    lines.append("")
    lines.append(f"- Statut : **{status}**")
    if reason:
        lines.append(f"- Raison d'arrêt : {reason}")
    lines.append(f"- Profil : {config.get('profile', 'n/d')}")
    lines.append(
        f"- Mode : {'dry-run (mock LLM déterministe)' if dry_run else 'LLM réel'}"
    )
    lines.append(
        f"- Config : nœuds={config.get('nodes')} / "
        f"utilisateurs={config.get('users')} / seed={config.get('seed')} / "
        f"max_steps={config.get('max_steps')} / "
        f"llm_timeout={config.get('llm_timeout')} s / "
        f"contexte glissant={config.get('context_window')} tours"
    )
    lines.append(
        f"- Erreurs LLM : {llm_errors} (consécutives finales : "
        f"{consecutive_llm_errors})"
    )
    if journal_path is not None:
        lines.append(f"- Journal JSONL : `{journal_path}`")
    if live_state_path is not None:
        lines.append(f"- État live dashboard : `{live_state_path}`")
    lines.append("")

    lines.append("## Chronologie des cinq phases")
    lines.append("")
    lines.extend(_phase_sections(phases))
    if not phases:
        lines.append("- Aucune phase terminée.")
        lines.append("")

    lines.append("## Métriques clés")
    lines.append("")
    height = metrics.get("height")
    lines.append(f"- Hauteur : {height}")
    lines.append(f"- TPS : {metrics.get('tps', 'n/d')}")
    latency = metrics.get("latency") or {}
    lines.append(
        f"- latence injectée maximale : {latency.get('max_injected_ms', 'n/d')} ms"
    )
    virtual_users = metrics.get("virtual_users") or {}
    lines.append(
        f"- Utilisateurs virtuels : {virtual_users.get('total', 'n/d')} "
        f"(commerçants : {virtual_users.get('merchants', 'n/d')})"
    )
    committee = metrics.get("committee") or {}
    lines.append(
        f"- Comité : hauteur {committee.get('height', 'n/d')} / "
        f"taille {committee.get('size', 'n/d')} / "
        f"proposeur {committee.get('proposer_id', 'n/d')} / "
        f"quorum {committee.get('quorum', 'n/d')}"
    )
    blocks_proposed = committee.get("blocks_proposed") or {}
    if blocks_proposed:
        repartition = ", ".join(
            f"{validateur}={count}"
            for validateur, count in sorted(blocks_proposed.items())
        )
        lines.append(
            f"- Rotation round-robin : round courant {committee.get('round', 'n/d')} / "
            f"rounds_skipped {committee.get('rounds_skipped', 0)} / "
            f"blocks_proposed : {repartition}"
        )
    fraud = metrics.get("fraud_alerts") or []
    lines.append(f"- Alertes FRAUD_DETECTED : {len(fraud)}")
    storage = metrics.get("storage") or {}
    lines.append(
        f"- stockage actif : {_format_bytes(storage.get('active_bytes'))} / "
        f"archive : {_format_bytes(storage.get('archive_bytes'))} / "
        f"disque : {_format_bytes(storage.get('disk_bytes'))}"
    )
    pruning = metrics.get("pruning") or {}
    lines.append(
        f"- pruning (purges) : {pruning.get('events', 0)} événement(s), "
        f"dernier : {json_compact(pruning.get('last'))}"
    )
    checkpoints = metrics.get("checkpoints") or []
    lines.append(f"- Checkpoints : {len(checkpoints)}")
    host = metrics.get("host") or {}
    lines.append(
        f"- CPU/RAM hôte WSL2 (hôte, pas par nœud) : "
        f"CPU {host.get('cpu_percent', 'n/d')} % / "
        f"RAM utilisée {_format_bytes(host.get('ram_used_bytes'))} / "
        f"RAM disponible {_format_bytes(host.get('ram_available_bytes'))}"
    )
    if memory_sample:
        wsl = memory_sample.get("wsl") or {}
        windows = memory_sample.get("windows_host") or {}
        limits = memory_sample.get("limits") or {}
        lines.append(
            f"- Mémoire simulation (wsl) : RSS "
            f"{_format_bytes(wsl.get('rss_bytes'))} — limite "
            f"{limits.get('sim_limit_gb', 'n/d')} Go — disponible hôte "
            f"{_format_bytes(wsl.get('host_available_bytes'))} — réserve "
            f"{limits.get('host_reserve_gb', 'n/d')} Go"
        )
        gemma_rss = windows.get("rss_bytes")
        gemma_label = (
            _format_bytes(gemma_rss) if gemma_rss is not None else "non surveillée"
        )
        lines.append(
            f"- Mémoire Gemma (windows_host, via PowerShell) : {gemma_label} — "
            f"limite {limits.get('gemma_limit_gb', 'n/d')} Go"
        )
    lines.append("")

    integrity = metrics.get("integrity") or {}
    lines.append("## Intégrité Python finale")
    lines.append("")
    lines.append(
        f"- Vérification Python : {'OK' if integrity.get('ok') else 'ÉCHEC'} — "
        f"blocs : {integrity.get('block_count', 'n/d')} — "
        f"nœuds vérifiés : {integrity.get('nodes_checked', 'n/d')}"
    )
    if integrity.get("offline_pending_resync"):
        lines.append(
            "- Nœud(s) hors ligne non comparés aux pairs actifs — "
            "resynchronisation obligatoire depuis l'archive à leur retour : "
            + ", ".join(integrity.get("offline_nodes") or [])
        )
    for error in integrity.get("errors") or []:
        lines.append(f"  - {error}")
    lines.append("")

    lines.append("## Findings Gemma")
    lines.append("")
    gemma_lines = _finding_lines(findings_gemma)
    lines.extend(gemma_lines if gemma_lines else ["- Aucun finding remonté par le LLM."])
    lines.append("")

    lines.append("## Findings Python")
    lines.append("")
    python_lines = _finding_lines(findings_python)
    lines.extend(python_lines if python_lines else ["- Aucun écart détecté en Python."])
    lines.append("")

    lines.append("## Angles morts")
    lines.append("")
    lines.extend(
        (f"- {spot}" for spot in blind_spots) if blind_spots else ["- Aucun angle mort identifié."]
    )
    lines.append("")

    lines.append("## Synthèse classée")
    lines.append("")
    buckets: dict[str, list[str]] = {"Critique": [], "Majeur": [], "Mineur": []}
    for finding in list(findings_gemma) + list(findings_python):
        severity = str(finding.get("severity", "minor"))
        label = _SEVERITY_LABELS.get(severity, severity)
        buckets.setdefault(label, []).append(
            f"- {finding.get('title', '')} — {finding.get('detail', '')}"
        )
    if not findings_gemma and not findings_python:
        buckets["Mineur"].append(
            "- Aucun constat Critique/Majeur/Mineur remonté sur ce run."
        )
    for label in ("Critique", "Majeur", "Mineur"):
        lines.append(f"### {label}")
        lines.append("")
        entries = buckets.get(label) or []
        lines.extend(entries if entries else ["- Rien à signaler."])
        lines.append("")

    lines.append("## Recommandations P1")
    lines.append("")
    recommendations = [
        finding.get("recommendation")
        for finding in list(findings_gemma) + list(findings_python)
        if finding.get("recommendation")
    ]
    if recommendations:
        lines.extend(f"- {item}" for item in recommendations)
    else:
        lines.append(
            "- Conserver le banc en dry-run pour les régressions ; "
            "prochain palier : brancher le Gemma réel avec les garde-fous mémoire."
        )
        lines.append(
            "- Surveiller la latence et les files au-delà de 500 utilisateurs "
            "virtuels ; documenter le changement de vue du proposeur."
        )
    lines.append("")
    return "\n".join(lines)


__all__ = ["render_report"]
