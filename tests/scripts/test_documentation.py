from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def read_document(relative: str) -> str:
    path = ROOT / relative
    assert path.is_file(), f"Document requis absent : {relative}"
    return path.read_text(encoding="utf-8")


def assert_content(relative: str, required: tuple[str, ...]) -> None:
    content = read_document(relative)
    missing = [snippet for snippet in required if snippet not in content]
    assert not missing, f"{relative}: contenu requis absent: {missing}"


def test_readme_documents_real_operations_and_safety_limits():
    assert_content(
        "README.md",
        (
            "## Prérequis et sécurité",
            ">=3.11",
            ".venv existant",
            "aucune installation implicite",
            "réseau local de confiance, sans authentification",
            "validation explicite de Flo",
            "python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'",
            "## Démarrage et vérification",
            "tmux new -s le-maillon-p0",
            "scripts/dev.sh",
            "scripts/verify.sh",
            "HOST=0.0.0.0",
            "http://<IP-LAN-V3>:8000",
            "p0BaseUrl",
            "ws://<IP-LAN-V3>:8000/ws/telemetry",
            "Ouvrez `Le maillon.html` sur le MacBook",
            "## Parcours live approuvé",
            "reset → first_payment → transaction manuelle",
            "resets explicites et journalisés",
            "load_test",
            "load_ramp",
            "network_partition",
            "reset_events",
            "## Limites et exploitation",
            "fallback simulé visible",
            "mesures hôte, non par nœud",
            "anciens runs conservés",
            "nettoyage seulement sur validation",
            "## Dépannage",
            "Ne modifiez jamais le firewall",
        ),
    )


def test_api_documents_script_reproduction_resets_dependency_and_exit_codes():
    assert_content(
        "docs/API_P0.md",
        (
            "scripts/dev.sh",
            "scripts/verify.sh",
            "websockets==17.4",
            "autorisation explicite de Flo",
            "cinq `reset_events`",
            "codes de sortie `0/1`",
        ),
    )


def test_p1_porting_documents_canonical_vectors_state_machines_and_storage():
    assert_content(
        "docs/P1_PORTING.md",
        (
            "P1 hors implémentation",
            "## Formats canoniques et entiers",
            "0x01",
            "big-endian",
            "u8",
            "u32",
            "u64",
            "i64",
            "entiers à six décimales",
            "1 MDS = 1_000_000",
            "## Séparateurs de domaine",
            "le-maillon:empty:v1",
            "le-maillon:vote-signing:v1",
            "le-maillon:block-proposal:v1",
            "le-maillon:state-account:v1",
            "0x00",
            "0x01",
            "## Vecteurs BLAKE3, Merkle et ML-DSA-65",
            "BLAKE3",
            "32 octets",
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
            "d12304c9b0f107f25a2f5bb8dc6c0b602e93532d066628398ee2078ac22e4ac0",
            "Merkle",
            "promue",
            "ML-DSA-65",
            "1952",
            "4032",
            "3309",
            "## Hash sans cercle",
            "hash sans cercle",
            "## Machines prepare/commit/checkpoint",
            "prepare",
            "commit",
            "checkpoint",
            "floor(2*n/3) + 1",
            "## Schéma archive, fenêtre active et pruning",
            "LMB1",
            "blocks.bin",
            "index.db",
            "node.db",
            "archive",
            "active",
            "pruning",
            "## Interfaces Rust/Rattle à remplacer",
            "Rust",
            "Rattle",
            "SignatureBackend",
            "ConsensusEngine",
            "ActiveNodeStorage",
            "ArchiveStorage",
        ),
    )


def test_version_remains_v0_1_0():
    assert (ROOT / "VERSION").read_text(encoding="utf-8").strip() == "V0.1.0"
