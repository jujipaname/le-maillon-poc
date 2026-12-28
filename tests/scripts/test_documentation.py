from dataclasses import dataclass
from pathlib import Path
import re

import blake3
import pytest


ROOT = Path(__file__).resolve().parents[2]


def read_document(relative: str) -> str:
    path = ROOT / relative
    assert path.is_file(), f"Document requis absent : {relative}"
    return path.read_text(encoding="utf-8")


def assert_content(relative: str, required: tuple[str, ...]) -> None:
    content = read_document(relative)
    missing = [snippet for snippet in required if snippet not in content]
    assert not missing, f"{relative}: contenu requis absent: {missing}"


@dataclass(frozen=True)
class MarkdownTable:
    headers: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]

    def row(self, key: str) -> tuple[str, ...]:
        matches = [row for row in self.rows if row[0] == key]
        assert len(matches) == 1, f"Ligne de table introuvable ou dupliquée : {key}"
        return matches[0]


@dataclass(frozen=True)
class BashBlock:
    section: str
    commands: tuple[str, ...]


def extract_section(document: str, title: str) -> str:
    lines = document.splitlines()
    matches = []
    for index, line in enumerate(lines):
        heading = re.match(r"^(#{1,6})\s+(.+?)\s*$", line)
        if heading and heading.group(2) == title:
            matches.append((index, len(heading.group(1))))
    assert len(matches) == 1, f"Section absente ou dupliquée : {title}"
    start, level = matches[0]
    end = len(lines)
    for index in range(start + 1, len(lines)):
        heading = re.match(r"^(#{1,6})\s+", lines[index])
        if heading and len(heading.group(1)) <= level:
            end = index
            break
    return "\n".join(lines[start + 1 : end])


def split_markdown_row(line: str) -> tuple[str, ...]:
    stripped = line.strip()
    assert stripped.startswith("|") and stripped.endswith("|"), (
        f"Ligne de table malformée : {line}"
    )
    cells = []
    current = []
    in_code = False
    escaped = False
    for character in stripped[1:-1]:
        if escaped:
            current.append(character)
            escaped = False
        elif character == "\\":
            current.append(character)
            escaped = True
        elif character == "`":
            current.append(character)
            in_code = not in_code
        elif character == "|" and not in_code:
            cells.append("".join(current).strip())
            current = []
        else:
            current.append(character)
    assert not in_code and not escaped, f"Ligne de table malformée : {line}"
    cells.append("".join(current).strip())
    return tuple(cells)


def parse_markdown_table(document: str, section_title: str) -> MarkdownTable:
    """Parse l'unique table d'une section, avec la première colonne comme clé."""
    blocks = []
    current = []
    for line in [*extract_section(document, section_title).splitlines(), ""]:
        if line.lstrip().startswith("|"):
            current.append(line)
        elif current:
            blocks.append(current)
            current = []
    assert len(blocks) == 1, f"Section {section_title}: une seule table est attendue"
    lines = blocks[0]
    assert len(lines) >= 3, f"Table malformée dans {section_title}"
    headers = split_markdown_row(lines[0])
    separator = split_markdown_row(lines[1])
    assert headers and all(headers), f"En-têtes malformés dans {section_title}"
    assert len(separator) == len(headers) and all(
        re.fullmatch(r":?-{3,}:?", cell.replace(" ", "")) for cell in separator
    ), f"Séparateur malformé dans {section_title}"
    rows = []
    for line in lines[2:]:
        cells = split_markdown_row(line)
        assert len(cells) == len(headers) and cells[0], (
            f"Table malformée dans {section_title} : {line}"
        )
        rows.append(cells)
    keys = [row[0] for row in rows]
    assert len(keys) == len(set(keys)), f"Clé dupliquée dans {section_title}"
    return MarkdownTable(headers=headers, rows=tuple(rows))


def plain_markdown(text: str) -> str:
    return re.sub(r"\s+", " ", text.replace("**", "").replace("`", "")).strip()


def assert_in_order(text: str, fragments: tuple[str, ...]) -> None:
    position = 0
    for fragment in fragments:
        index = text.find(fragment, position)
        assert index >= 0, f"Relation absente ou dans le désordre : {fragment!r} dans {text!r}"
        position = index + len(fragment)


def normalize_bash_command(command: str) -> str:
    normalized: list[str] = []
    pending_space = False
    quote: str | None = None
    escaped = False
    for character in command:
        if quote == "'":
            normalized.append(character)
            if character == "'":
                quote = None
            continue
        if escaped:
            normalized.append(character)
            escaped = False
            continue
        if quote == '"':
            normalized.append(character)
            if character == "\\":
                escaped = True
            elif character == '"':
                quote = None
            continue
        if character in ("'", '"'):
            if pending_space and normalized:
                normalized.append(" ")
            pending_space = False
            normalized.append(character)
            quote = character
        elif character == "\\":
            if pending_space and normalized:
                normalized.append(" ")
            pending_space = False
            normalized.append(character)
            escaped = True
        elif character.isspace():
            pending_space = True
        else:
            if pending_space and normalized:
                normalized.append(" ")
            pending_space = False
            normalized.append(character)
    assert quote is None, f"Guillemet non fermé dans la commande Bash : {command!r}"
    assert not escaped, f"Échappement incomplet dans la commande Bash : {command!r}"
    return "".join(normalized)


def extract_bash_blocks(document: str) -> tuple[BashBlock, ...]:
    blocks = []
    section = ""
    body = None
    for line in document.splitlines():
        if body is None:
            heading = re.match(r"^#{1,6}\s+(.+?)\s*$", line)
            if heading:
                section = heading.group(1)
            if line.strip() == "```bash":
                body = []
        elif line.strip() == "```":
            logical_lines = "\n".join(body).replace("\\\n", " ").splitlines()
            commands = tuple(
                normalize_bash_command(command)
                for command in logical_lines
                if command.strip() and not command.lstrip().startswith("#")
            )
            blocks.append(BashBlock(section=section, commands=commands))
            body = None
        else:
            body.append(line)
    assert body is None, "Bloc Bash non terminé"
    return tuple(blocks)


API_REPRODUCTION_COMMANDS = (
    "scripts/dev.sh",
    "LE_MAILLON_BASE_URL=http://127.0.0.1:8000 "
    ".venv/bin/python tests/contract/live_probe.py",
    "scripts/verify.sh",
    'LE_MAILLON_ORIGINAL_HTML="$PWD/.superpowers/sdd/PLAN_P0/Le maillon v2.html" '
    ".venv/bin/python -m pytest tests/contract/test_html_contract.py -v",
)


def assert_reproduction_commands(document: str) -> None:
    reproduction_commands = tuple(
        command
        for block in extract_bash_blocks(document)
        if block.section == "Reproduction"
        for command in block.commands
    )
    assert reproduction_commands == API_REPRODUCTION_COMMANDS, (
        f"Commandes API Reproduction inattendues : {reproduction_commands!r}"
    )


def test_normalize_bash_command_preserves_quoted_whitespace():
    assert normalize_bash_command(
        "  echo   'a  b\tc'   \"d  e\tf\"   g   h  "
    ) == "echo 'a  b\tc' \"d  e\tf\" g h"
    assert normalize_bash_command("printf  'a\\  b'  \"c\\\"  d\"  e") == (
        "printf 'a\\  b' \"c\\\"  d\" e"
    )
    with pytest.raises(AssertionError, match="Guillemet non fermé"):
        normalize_bash_command("echo 'foo  bar")
    with pytest.raises(AssertionError, match="Guillemet non fermé"):
        normalize_bash_command('echo "foo  bar')


DOMAIN_FIXTURES = (
    ("Racine Merkle vide", "`le-maillon:empty:v1`", "octets bruts, sans NUL ajouté"),
    ("Feuille Merkle", "`0x00`", "un octet avant la feuille canonique"),
    ("Nœud Merkle", "`0x01`", "un octet avant `left || right`"),
    ("Fragment", "`le-maillon:fragment:v1\\x00`", "octets bruts avec NUL"),
    ("Compte d’état", "`le-maillon:state-account:v1\\x00`", "octets bruts avec NUL"),
    ("Trésorerie d’état", "`le-maillon:state-treasury:v1\\x00`", "octets bruts avec NUL"),
    ("Usage mensuel", "`le-maillon:state-usage:v1\\x00`", "octets bruts avec NUL"),
    ("Nonce", "`le-maillon:state-nonce:v1\\x00`", "octets bruts avec NUL"),
    ("Totaux", "`le-maillon:state-totals:v1\\x00`", "octets bruts avec NUL"),
    ("Vote signé", "`le-maillon:vote-signing:v1`", "`encode_str`, donc longueur `u32` + UTF-8"),
    ("Vote sérialisé", "`le-maillon:vote:v1`", "`encode_str`"),
    ("Checkpoint", "`le-maillon:checkpoint:v1`", "`encode_str`"),
    ("Proposition de bloc", "`le-maillon:block-proposal:v1`", "`encode_str`"),
    ("Bloc complet", "`le-maillon:block:v1`", "`encode_str`"),
    ("Preuve Merkle", "`le-maillon:merkle-proof:v1`", "`encode_str`"),
    ("Preuve légère", "`le-maillon:light-proof:v1`", "`encode_str`"),
    ("Manifeste de preuve", "`le-maillon:proof-manifest:v1`", "`encode_str`"),
    ("Comité", "`le-maillon:committee:v1`", "octets bruts dans la sélection déterministe"),
    ("Paire de clés", "`le-maillon:keypair:v1\\x00`", "octets bruts avec NUL"),
)

LEGACY_COMMIT_PERSISTENCE = (
    "bloc complet et le LedgerState sont persistés atomiquement avant"
)
COMMIT_CASE_LABELS = (
    "`_storage is None`",
    "Stockage sans `block_state_provider`",
    "Provider présent",
    "Transaction non stagée",
    "`defer_block_commits`",
)


def commit_case(section: str, label: str) -> str:
    prefix = f"- **{label}**"
    matches = [line for line in section.splitlines() if line.startswith(prefix)]
    assert len(matches) == 1, f"Cas de commit absent ou dupliqué : {label}"
    return plain_markdown(matches[0])


def assert_commit_contract(document: str) -> None:
    machines = parse_markdown_table(document, "Machines prepare/commit/checkpoint")
    commit = plain_markdown(machines.row("`commit`")[1])
    assert LEGACY_COMMIT_PERSISTENCE not in commit, (
        "formulation non qualifiée de persistance atomique interdite"
    )
    assert_in_order(
        commit,
        (
            "_append_finalized_block",
            "est appelé avant",
            "finalized_target/BLOCK_FINALIZED",
            "stockage/provider/staging",
            "Garanties réelles du commit P0",
        ),
    )
    subsection_position = document.index("### Garanties réelles du commit P0")
    assert document.index("| `pruning` |") < subsection_position < document.index(
        "## Schéma archive, fenêtre active et pruning"
    )
    section = extract_section(document, "Garanties réelles du commit P0")
    case_lines = [line for line in section.splitlines() if line.startswith("- **")]
    assert len(case_lines) == 5, "Le contrat commit doit avoir cinq cas distincts"

    without_storage = commit_case(section, COMMIT_CASE_LABELS[0])
    assert_in_order(
        without_storage,
        (
            "_storage is None",
            "aucune écriture",
            "finalité seulement en mémoire",
            "consensus.py:943-944",
            "consensus.py:899-903",
        ),
    )
    without_provider = commit_case(section, COMMIT_CASE_LABELS[1])
    assert_in_order(
        without_provider,
        (
            "Stockage sans block_state_provider",
            "append_block(block) seul",
            "aucun LedgerState écrit",
            "consensus.py:963-965",
        ),
    )
    with_provider = commit_case(section, COMMIT_CASE_LABELS[2])
    assert_in_order(
        with_provider,
        (
            "Provider présent",
            "type LedgerState",
            "state_root",
            "méthode append_block_with_state validés",
            "écriture bloc+état dans une transaction",
            "consensus.py:966-976",
            "active_node.py:302-324",
        ),
    )
    non_staged = commit_case(section, COMMIT_CASE_LABELS[3])
    assert_in_order(
        non_staged,
        (
            "Transaction non stagée",
            "COMMIT dans append_block_with_state avant retour",
            "puis finalité",
            "active_node.py:321-324",
            "consensus.py:899-903",
        ),
    )
    staged = commit_case(section, COMMIT_CASE_LABELS[4])
    assert_in_order(
        staged,
        (
            "defer_block_commits",
            "BEGIN IMMEDIATE",
            "écritures stagées sans COMMIT",
            "finalized_target/BLOCK_FINALIZED",
            "avant le COMMIT ou ROLLBACK ultérieur du coordinateur",
            "Ne jamais prétendre à une persistance durable avant ce COMMIT",
            "active_node.py:314-324",
            "first_payment.py:470-480",
            "consensus.py:899-903",
        ),
    )

    interfaces = parse_markdown_table(document, "Interfaces Rust/Rattle à remplacer")
    consensus_interface = plain_markdown(interfaces.row("`ConsensusEngine`")[1])
    assert_in_order(
        consensus_interface,
        ("atomicité", "conditions de persistance", "Garanties réelles du commit P0"),
    )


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


def test_p1_domain_table_exactly_matches_golden_values_and_encodings():
    table = parse_markdown_table(read_document("docs/P1_PORTING.md"), "Séparateurs de domaine")
    assert table.headers == ("Usage", "Domaine ou préfixe exact", "Encodage")
    assert table.rows == DOMAIN_FIXTURES


def test_p1_blake3_table_matches_recalculated_library_digests():
    table = parse_markdown_table(read_document("docs/P1_PORTING.md"), "BLAKE3 et Merkle")
    assert table.headers == ("Vecteur", "Entrée", "Digest BLAKE3 attendu en hexadécimal")
    fixtures = {
        "BLAKE3 vide": ('`b""`', b""),
        "BLAKE3 `abc`": ('`b"abc"`', b"abc"),
        "Merkle vide": (
            '`BLAKE3(b"le-maillon:empty:v1")`',
            b"le-maillon:empty:v1",
        ),
    }
    assert len(table.rows) == len(fixtures)
    assert {row[0] for row in table.rows} == set(fixtures)
    for key, (input_cell, payload) in fixtures.items():
        row = table.row(key)
        assert row[1] == input_cell
        match = re.fullmatch(r"`([0-9a-f]{64})`", row[2])
        assert match, f"Digest BLAKE3 non hexadécimal sur 64 caractères : {row[2]}"
        digest = match.group(1)
        assert re.fullmatch(r"[0-9a-f]{64}", digest)
        assert digest == blake3.blake3(payload).hexdigest(), key


def test_p1_ml_dsa_sizes_match_structured_golden_table():
    table = parse_markdown_table(read_document("docs/P1_PORTING.md"), "ML-DSA-65")
    assert table.headers == ("Objet", "Taille exacte")
    expected = {"Clé publique": 1952, "Clé secrète": 4032, "Signature": 3309}
    assert len(table.rows) == len(expected)
    actual = {}
    for row in table.rows:
        match = re.fullmatch(r"\*\*(\d+) octets\*\*", row[1])
        assert match, f"Taille ML-DSA malformée : {row}"
        actual[row[0]] = int(match.group(1))
    assert actual == expected


def test_p1_commit_guard_checks_persistence_cases_and_temporal_relations():
    assert_commit_contract(read_document("docs/P1_PORTING.md"))


def test_p1_commit_guard_rejects_legacy_unqualified_persistence():
    document = read_document("docs/P1_PORTING.md")
    legacy_line = (
        "| `commit` | Uniquement sur la cible déjà `prepare`. Au quorum, le bloc "
        "complet et le `LedgerState` sont persistés atomiquement avant "
        "`finalized_target` et `BLOCK_FINALIZED`. `advance_height` est refusé sans "
        "finalité. |"
    )
    lines = document.splitlines()
    replaced = False
    for index, line in enumerate(lines):
        if line.startswith("| `commit` |"):
            lines[index] = legacy_line
            replaced = True
    assert replaced
    with pytest.raises(AssertionError, match="formulation non qualifiée"):
        assert_commit_contract("\n".join(lines))


def test_p1_checkpoint_pruning_and_archive_relations_are_structured():
    document = read_document("docs/P1_PORTING.md")
    machines = parse_markdown_table(document, "Machines prepare/commit/checkpoint")
    checkpoint = plain_markdown(machines.row("`checkpoint`")[1])
    assert_in_order(
        checkpoint,
        (
            "La cible lie hauteur, hash de bloc et racine d’état, votes exclus",
            "Au quorum, le checkpoint est finalisé",
            "ses hash doivent correspondre à la proposition pour être attaché au bloc",
            "Il peut être finalisé avant le commit",
            "rester en mémoire jusqu’à son ajout au bloc",
        ),
    )
    pruning = plain_markdown(machines.row("`pruning`")[1])
    assert_in_order(
        pruning,
        (
            "Seulement après validation du checkpoint canonique, de son quorum et du header",
            "La purge et son journal sont transactionnels",
            "l’échec de compactage est explicitement signalé",
        ),
    )
    archive = plain_markdown(extract_section(document, "Archive intégrale"))
    assert_in_order(
        archive,
        (
            "L’archive conserve 100 % des blocs bruts depuis la hauteur 0",
            "Elle ne subit aucun pruning",
            "sert à l’audit comme à la resynchronisation",
        ),
    )
    active = plain_markdown(extract_section(document, "Nœud actif et fenêtre de pruning"))
    assert "l’archive reste intégrale" in active


def test_readme_and_api_bash_blocks_match_real_command_interfaces_and_safety():
    readme = read_document("README.md")
    api = read_document("docs/API_P0.md")
    readme_blocks = extract_bash_blocks(readme)
    api_blocks = extract_bash_blocks(api)
    quickstart = [
        block
        for block in (*readme_blocks, *api_blocks)
        if block.section
        in {"Prérequis et sécurité", "Démarrage et vérification", "Reproduction"}
    ]
    assert quickstart
    forbidden = re.compile(
        r"\bsudo\b|\brm\s+-rf\b|\b(?:firewall|firewall-cmd|ufw|iptables|nft)\b|push-all\.sh",
        re.IGNORECASE,
    )
    for block in quickstart:
        for command in block.commands:
            assert not forbidden.search(command), f"Commande quickstart interdite : {command}"

    install_blocks = [
        block
        for block in readme_blocks
        if block.section == "Prérequis et sécurité"
        and any("pip install" in command for command in block.commands)
    ]
    assert len(install_blocks) == 1
    assert install_blocks[0].commands == (
        "python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'",
    )
    prerequisites = plain_markdown(extract_section(readme, "Prérequis et sécurité"))
    assert_in_order(
        prerequisites,
        (
            "Ne l’exécutez qu’après",
            "validation explicite de Flo",
            "commande par commande",
            "ni dev.sh ni verify.sh ne l’appellent",
        ),
    )

    startup_commands = tuple(
        command
        for block in readme_blocks
        if block.section == "Démarrage et vérification"
        for command in block.commands
    )
    assert startup_commands == (
        "tmux new -s le-maillon-p0",
        "scripts/dev.sh",
        "HOST=0.0.0.0 PORT=8000 scripts/dev.sh",
    )
    startup = plain_markdown(extract_section(readme, "Démarrage et vérification"))
    for variable in ("HOST", "PORT", "PYTHON_BIN", "LE_MAILLON_ORIGINAL_HTML"):
        assert variable in startup
    assert "scripts/verify.sh" in startup

    assert_reproduction_commands(api)

    dev_source = read_document("scripts/dev.sh")
    assert_in_order(
        dev_source,
        (
            "HOST=${HOST:-127.0.0.1}",
            "PORT=${PORT:-8000}",
            'UVICORN_BIN=${UVICORN_BIN:-"$ROOT/.venv/bin/uvicorn"}',
            'exec "$UVICORN_BIN" le_maillon.api.app:app --host "$HOST" --port "$PORT"',
        ),
    )
    verify_source = read_document("scripts/verify.sh")
    assert_in_order(
        verify_source,
        (
            'PYTHON_BIN=${PYTHON_BIN:-"$ROOT/.venv/bin/python"}',
            'LE_MAILLON_ORIGINAL_HTML=${LE_MAILLON_ORIGINAL_HTML:-"$ROOT/.superpowers/sdd/PLAN_P0/Le maillon v2.html"}',
            "export LE_MAILLON_ORIGINAL_HTML",
            '"$PYTHON_BIN" -m pytest -q',
            "PASS — suite P0 vérifiée",
        ),
    )
    assert "pip install" not in dev_source
    assert "pip install" not in verify_source


def test_reproduction_guard_rejects_double_space_in_original_html_quote():
    document = read_document("docs/API_P0.md")
    mutated = document.replace(
        'LE_MAILLON_ORIGINAL_HTML="$PWD/.superpowers/sdd/PLAN_P0/Le maillon v2.html"',
        'LE_MAILLON_ORIGINAL_HTML="$PWD/.superpowers/sdd/PLAN_P0/Le  maillon v2.html"',
        1,
    )
    assert mutated != document
    with pytest.raises(AssertionError):
        assert_reproduction_commands(mutated)


def test_markdown_table_parser_rejects_malformed_table():
    malformed = """## Séparateurs de domaine

| Usage | Domaine ou préfixe exact | Encodage |
|---|---|---|
| Fragment | `le-maillon:fragment:v1\\x00` |
"""
    with pytest.raises(AssertionError, match="Table malformée"):
        parse_markdown_table(malformed, "Séparateurs de domaine")


def test_markdown_table_parser_rejects_duplicate_domain():
    document = read_document("docs/P1_PORTING.md")
    duplicated = document.replace(
        "| Fragment |", "| Racine Merkle vide |", 1
    )
    assert duplicated != document
    with pytest.raises(AssertionError, match="Clé dupliquée"):
        parse_markdown_table(duplicated, "Séparateurs de domaine")
