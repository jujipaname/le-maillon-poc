import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"


def make_executable(path: Path, source: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!{sys.executable}\n{source}", encoding="utf-8")
    path.chmod(0o755)
    return path


def make_logger(path: Path, exit_variable: str = "") -> Path:
    exit_code = (
        f"sys.exit(int(os.environ.get({exit_variable!r}, '0')))\n"
        if exit_variable
        else ""
    )
    return make_executable(
        path,
        "import json\n"
        "import os\n"
        "from pathlib import Path\n"
        "import sys\n"
        "record = {\n"
        "    'argv': sys.argv[1:],\n"
        "    'cwd': os.getcwd(),\n"
        "    'original': os.environ.get('LE_MAILLON_ORIGINAL_HTML'),\n"
        "}\n"
        "with Path(os.environ['FAKE_LOG']).open('a', encoding='utf-8') as stream:\n"
        "    stream.write(json.dumps(record) + '\\n')\n"
        f"{exit_code}",
    )


def make_fake_git(path: Path) -> Path:
    return make_executable(
        path,
        "import json\n"
        "import os\n"
        "from pathlib import Path\n"
        "import sys\n"
        "log = Path(os.environ['FAKE_GIT_LOG'])\n"
        "calls = log.read_text(encoding='utf-8').splitlines() if log.exists() else []\n"
        "calls.append(json.dumps(sys.argv[1:]))\n"
        "log.write_text('\\n'.join(calls) + '\\n', encoding='utf-8')\n"
        "fail_call = int(os.environ.get('FAKE_GIT_FAIL_CALL', '0'))\n"
        "sys.exit(42 if fail_call == len(calls) else 0)\n",
    )


def run_script(name: str, cwd: Path, extra_env: dict[str, str] | None = None):
    env = os.environ.copy()
    for variable in ("HOST", "PORT", "UVICORN_BIN", "PYTHON_BIN", "LE_MAILLON_ORIGINAL_HTML"):
        env.pop(variable, None)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        ["/bin/bash", str(SCRIPTS / name)],
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
        timeout=10,
        check=False,
    )


def read_records(path: Path) -> list[dict]:
    assert path.exists(), f"Aucun appel journalisé dans {path}"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_dev_defaults_and_overrides_from_another_cwd_with_spaces():
    with tempfile.TemporaryDirectory() as temporary:
        base = Path(temporary)
        log = base / "uvicorn.jsonl"
        uvicorn = make_logger(base / "fake bin" / "uvicorn")
        cwd = base / "another cwd with spaces"
        cwd.mkdir()

        default = run_script(
            "dev.sh",
            cwd,
            {"UVICORN_BIN": str(uvicorn), "FAKE_LOG": str(log)},
        )
        assert default.returncode == 0, default.stderr
        override = run_script(
            "dev.sh",
            cwd,
            {
                "UVICORN_BIN": str(uvicorn),
                "FAKE_LOG": str(log),
                "HOST": "0.0.0.0",
                "PORT": "9123",
            },
        )
        assert override.returncode == 0, override.stderr

        records = read_records(log)
        assert [record["argv"] for record in records] == [
            ["le_maillon.api.app:app", "--host", "127.0.0.1", "--port", "8000"],
            ["le_maillon.api.app:app", "--host", "0.0.0.0", "--port", "9123"],
        ]
        assert {record["cwd"] for record in records} == {str(ROOT)}


def test_verify_exports_original_and_runs_pytest_from_root():
    with tempfile.TemporaryDirectory() as temporary:
        base = Path(temporary)
        log = base / "python.jsonl"
        python = make_logger(base / "fake bin" / "python")
        original = base / "original.html"
        original.write_text("original", encoding="utf-8")
        cwd = base / "another cwd with spaces"
        cwd.mkdir()

        result = run_script(
            "verify.sh",
            cwd,
            {
                "PYTHON_BIN": str(python),
                "LE_MAILLON_ORIGINAL_HTML": str(original),
                "FAKE_LOG": str(log),
            },
        )

        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == "PASS — suite P0 vérifiée"
        records = read_records(log)
        assert len(records) == 1
        assert records[0]["argv"] == ["-m", "pytest", "-q"]
        assert records[0]["original"] == str(original)
        assert records[0]["cwd"] == str(ROOT)


def test_verify_missing_original_is_explicit_and_never_calls_python():
    with tempfile.TemporaryDirectory() as temporary:
        base = Path(temporary)
        log = base / "python.jsonl"
        python = make_logger(base / "python")
        missing = base / "missing original.html"

        result = run_script(
            "verify.sh",
            base,
            {
                "PYTHON_BIN": str(python),
                "LE_MAILLON_ORIGINAL_HTML": str(missing),
                "FAKE_LOG": str(log),
            },
        )

        assert result.returncode != 0
        assert "LE_MAILLON_ORIGINAL_HTML" in result.stderr
        assert str(missing) in result.stderr
        assert not log.exists()
        assert "PASS" not in result.stdout + result.stderr


def test_verify_missing_python_is_explicit():
    with tempfile.TemporaryDirectory() as temporary:
        base = Path(temporary)
        original = base / "original.html"
        original.write_text("original", encoding="utf-8")
        missing = base / "missing python"

        result = run_script(
            "verify.sh",
            base,
            {
                "PYTHON_BIN": str(missing),
                "LE_MAILLON_ORIGINAL_HTML": str(original),
            },
        )

        assert result.returncode != 0
        assert "PYTHON_BIN" in result.stderr
        assert str(missing) in result.stderr
        assert "PASS" not in result.stdout + result.stderr


def test_verify_failed_python_never_prints_pass():
    with tempfile.TemporaryDirectory() as temporary:
        base = Path(temporary)
        log = base / "python.jsonl"
        python = make_logger(base / "python", "FAKE_PYTHON_EXIT")
        original = base / "original.html"
        original.write_text("original", encoding="utf-8")

        result = run_script(
            "verify.sh",
            base,
            {
                "PYTHON_BIN": str(python),
                "LE_MAILLON_ORIGINAL_HTML": str(original),
                "FAKE_LOG": str(log),
                "FAKE_PYTHON_EXIT": "19",
            },
        )

        assert result.returncode != 0
        assert len(read_records(log)) == 1
        assert "PASS" not in result.stdout + result.stderr


def run_push_with_fake_git(base: Path, fail_call: int = 0):
    fake_bin = base / "fake bin"
    log = base / "git.jsonl"
    make_fake_git(fake_bin / "git")
    result = run_script(
        "push-all.sh",
        base,
        {
            "PATH": str(fake_bin) + os.pathsep + os.environ.get("PATH", ""),
            "FAKE_GIT_LOG": str(log),
            "FAKE_GIT_FAIL_CALL": str(fail_call),
        },
    )
    calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    return result, calls


def test_push_all_uses_origin_then_gitea_with_fake_git():
    with tempfile.TemporaryDirectory() as temporary:
        result, calls = run_push_with_fake_git(Path(temporary))
        assert result.returncode == 0, result.stderr
        assert calls == [["push", "origin", "main"], ["push", "gitea", "main"]]


def test_push_all_stops_before_gitea_when_origin_fails():
    with tempfile.TemporaryDirectory() as temporary:
        result, calls = run_push_with_fake_git(Path(temporary), fail_call=1)
        assert result.returncode != 0
        assert calls == [["push", "origin", "main"]]
        assert all("gitea" not in call for call in calls)


def test_push_all_reports_second_failure_after_both_calls():
    with tempfile.TemporaryDirectory() as temporary:
        result, calls = run_push_with_fake_git(Path(temporary), fail_call=2)
        assert result.returncode != 0
        assert calls == [["push", "origin", "main"], ["push", "gitea", "main"]]


def test_shell_scripts_have_no_dangerous_traps_cleanup_install_or_firewall_changes():
    forbidden = [
        re.compile(r"\brm\s+-rf\b"),
        re.compile(r"\bsudo\b"),
        re.compile(r"\bmkfs\b"),
        re.compile(r"(?m)^\s*trap\b"),
        re.compile(r"(?m)^\s*(?:curl|wget|pip[0-9.]*|uv|apt-get|apt|dnf|yum)\b"),
        re.compile(r"\b(?:firewall|ufw|iptables|nft)\b", re.IGNORECASE),
    ]
    for name in ("dev.sh", "verify.sh", "push-all.sh"):
        script = SCRIPTS / name
        assert script.is_file(), f"{script} est absent"
        content = script.read_text(encoding="utf-8")
        for pattern in forbidden:
            assert not pattern.search(content), f"{name}: motif interdit {pattern.pattern!r}"
