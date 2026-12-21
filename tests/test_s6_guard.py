"""S6 tests: composite action, pre-commit hook, install-hook, .sentinelignore and agent doc."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sentinel.cli import main as cli_main  # noqa: E402
from sentinel.gate import gate as gate_api  # noqa: E402

VULN_SQL = "create table public.notes (\n  id uuid primary key,\n  body text\n);\n"
CLEAN_PY = "def add(a, b):\n    return a + b\n"


def _run_cli(args: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli_main(args)
    return rc, out.getvalue(), err.getvalue()


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
        cwd=root, check=True, capture_output=True, text=True,
    )


def _parse_action_inputs(text: str) -> dict[str, str]:
    """Parse the simple action.yml inputs block with the standard library."""
    block = text.split("\ninputs:\n", 1)[1].split("\noutputs:\n", 1)[0]
    inputs: dict[str, str] = {}
    current = None
    for line in block.splitlines():
        m = re.match(r"^  ([a-z0-9-]+):\s*$", line)
        if m:
            current = m.group(1)
            inputs[current] = ""
            continue
        if current and "default:" in line:
            inputs[current] = line.split("default:", 1)[1].strip().strip('"')
    return inputs


class S6ActionTests(unittest.TestCase):
    def test_action_yaml_has_required_contract(self) -> None:
        text = (ROOT / "action" / "action.yml").read_text(encoding="utf-8")
        inputs = _parse_action_inputs(text)
        self.assertEqual(
            {"path", "changed-only", "fail-on", "python-version", "version", "report"},
            set(inputs),
        )
        self.assertEqual(".", inputs["path"])
        self.assertEqual("false", inputs["changed-only"])
        self.assertEqual("high", inputs["fail-on"])
        self.assertEqual("3.11", inputs["python-version"])
        self.assertEqual("", inputs["version"])
        self.assertEqual("sentinel-report.json", inputs["report"])
        self.assertRegex(text, r"(?m)^\s*using:\s*['\"]?composite['\"]?\s*$")
        self.assertRegex(text, r"(?m)^outputs:\s*$")
        self.assertRegex(text, r"(?m)^  findings:\s*$")
        self.assertRegex(text, r"(?m)^  blocked:\s*$")
        self.assertIn("steps.gate.outputs.findings", text)
        self.assertIn("steps.gate.outputs.blocked", text)
        self.assertIn("pip install", text)
        self.assertIn("github.action_repository", text)
        self.assertIn("github.action_ref", text)
        self.assertIn("python -m sentinel", text)
        self.assertIn("gate_action.py", text)
        self.assertIn("--fail-on", text)
        uses = re.findall(r"uses:\s*([^\s#]+)", text)
        self.assertGreaterEqual(len(uses), 1)
        for ref in uses:
            self.assertRegex(ref, r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$", ref)
        readme = (ROOT / "action" / "README.md").read_text(encoding="utf-8")
        self.assertIn("uses: shreyas-tech7/sentinel/action@", readme)
        self.assertIn("changed-only", readme)
        self.assertIn("fail-on", readme)

    def _run_action_logic(self, target: Path, td: Path, fail_on: str = "high") -> tuple[int, dict, dict]:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT)
        env["GITHUB_OUTPUT"] = str(td / "github_output")
        report = td / "sentinel-report.json"
        gate_proc = subprocess.run(
            [sys.executable, "-m", "sentinel", "gate", str(target), "--json"],
            cwd=td, env=env, capture_output=True, text=True, timeout=120,
        )
        report.write_text(gate_proc.stdout, encoding="utf-8")
        action_proc = subprocess.run(
            [sys.executable, str(ROOT / "action" / "gate_action.py"),
             "--report", str(report), "--fail-on", fail_on, "--gate-exit", str(gate_proc.returncode)],
            cwd=td, env=env, capture_output=True, text=True, timeout=120,
        )
        outputs = {}
        for line in (td / "github_output").read_text(encoding="utf-8").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                outputs[key] = value
        return action_proc.returncode, json.loads(report.read_text(encoding="utf-8")), outputs

    def test_action_logic_runs_in_temp_folder(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            bad = base / "bad"
            bad.mkdir()
            (bad / "bad.sql").write_text(VULN_SQL, encoding="utf-8")
            rc, report, outputs = self._run_action_logic(bad, base)
            self.assertEqual(1, rc)
            self.assertEqual("block", report["verdict"])
            self.assertEqual("1", outputs["findings"])
            self.assertEqual("true", outputs["blocked"])
            # fail-on critical lets a High-only report pass the action.
            rc, report, outputs = self._run_action_logic(bad, base, fail_on="critical")
            self.assertEqual(0, rc)
            self.assertEqual("1", outputs["findings"])
            self.assertEqual("false", outputs["blocked"])
            clean = base / "clean"
            clean.mkdir()
            (clean / "clean.py").write_text(CLEAN_PY, encoding="utf-8")
            rc, report, outputs = self._run_action_logic(clean, base)
            self.assertEqual(0, rc)
            self.assertEqual("pass", report["verdict"])
            self.assertEqual("0", outputs["findings"])
            self.assertEqual("false", outputs["blocked"])


class S6HookTests(unittest.TestCase):
    def test_pre_commit_hooks_yaml_fields(self) -> None:
        text = (ROOT / "pre-commit-hooks.yaml").read_text(encoding="utf-8")
        self.assertIn("- id: sentinel-gate", text)
        self.assertIn("  name:", text)
        self.assertIn("  description:", text)
        self.assertRegex(text, r"(?m)^  entry:\s*sentinel gate\s*$")
        self.assertRegex(text, r"(?m)^  language:\s*python\s*$")
        self.assertRegex(text, r"(?m)^  pass_filenames:\s*true\s*$")
        self.assertRegex(text, r"(?m)^  types:\s*\[text\]\s*$")

    def test_install_hook_pre_commit_prints_pinned_block(self) -> None:
        rc, out, err = _run_cli(["install-hook", "--pre-commit"])
        self.assertEqual(0, rc, err)
        self.assertIn("repos:", out)
        self.assertIn("repo: https://github.com/shreyas-tech7/sentinel", out)
        self.assertRegex(out, r"rev:\s*v11\.0\.0")
        self.assertIn("- id: sentinel-gate", out)
        self.assertEqual("", err)

    def test_install_hook_plain_writes_backs_up_and_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git(repo, "init", "-q")
            env = dict(os.environ)
            env["PYTHONPATH"] = str(ROOT)
            (repo / "clean.py").write_text(CLEAN_PY, encoding="utf-8")
            _git(repo, "add", "clean.py")
            proc = subprocess.run(
                [sys.executable, "-m", "sentinel", "install-hook", "--plain"],
                cwd=repo, env=env, capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(0, proc.returncode, proc.stderr)
            hook = repo / ".git" / "hooks" / "pre-commit"
            self.assertTrue(hook.is_file())
            self.assertTrue(os.access(hook, os.X_OK))
            self.assertIn("Installed plain pre-commit hook", proc.stdout)
            clean_proc = subprocess.run([str(hook)], cwd=repo, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(0, clean_proc.returncode, clean_proc.stdout + clean_proc.stderr)
            (repo / "bad.sql").write_text(VULN_SQL, encoding="utf-8")
            _git(repo, "add", "bad.sql")
            bad_proc = subprocess.run([str(hook)], cwd=repo, env=env, capture_output=True, text=True, timeout=60)
            self.assertNotEqual(0, bad_proc.returncode)
            self.assertIn("SENT-VIBE-01/RLS-OFF", bad_proc.stdout + bad_proc.stderr)
            # Existing hook must be backed up, never overwritten silently.
            other = Path(td) / "other"
            other.mkdir()
            _git(other, "init", "-q")
            existing = other / ".git" / "hooks" / "pre-commit"
            existing.parent.mkdir(parents=True, exist_ok=True)
            existing.write_text("#!/bin/sh\necho old\n", encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-m", "sentinel", "install-hook", "--plain"],
                cwd=other, env=env, capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(0, proc.returncode, proc.stderr)
            backup = other / ".git" / "hooks" / ".pre-commit.sentinel-backup"
            self.assertEqual("#!/bin/sh\necho old\n", backup.read_text(encoding="utf-8"))
            self.assertIn("Backed up existing hook as .git/hooks/.pre-commit.sentinel-backup.", proc.stdout)

    def test_gate_cli_accepts_multiple_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            bad = base / "bad.sql"
            bad.write_text(VULN_SQL, encoding="utf-8")
            clean = base / "clean.py"
            clean.write_text(CLEAN_PY, encoding="utf-8")
            rc, out, _ = _run_cli(["gate", str(clean), str(bad), "--json"])
            self.assertEqual(1, rc)
            data = json.loads(out)
            self.assertEqual("block", data["verdict"])
            self.assertEqual(1, len(data["findings"]))


class S6IgnoreTests(unittest.TestCase):
    def test_sentinelignore_needs_exact_rule_and_line(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad = root / "bad.sql"
            bad.write_text(VULN_SQL, encoding="utf-8")
            ignore = root / ".sentinelignore"
            ignore.write_text("bad.sql:1 SENT-VIBE-01/RLS-OFF\n", encoding="utf-8")
            result = gate_api(root)
            self.assertEqual("pass", result["verdict"])
            self.assertEqual([], result["findings"])
            self.assertEqual(1, result["ignored_count"])
            # Missing line number, wrong line and wrong rule all do nothing.
            for text in ("bad.sql SENT-VIBE-01/RLS-OFF\n",
                         "bad.sql:2 SENT-VIBE-01/RLS-OFF\n",
                         "bad.sql:1 SENT-WRONG/ID\n",
                         "bad.sql:notanumber SENT-VIBE-01/RLS-OFF\n"):
                ignore.write_text(text, encoding="utf-8")
                result = gate_api(root)
                self.assertEqual("block", result["verdict"], text)
                self.assertEqual(1, len(result["findings"]), text)

    def test_owner_audit_docs_include_class_breakdown(self) -> None:
        doc = (ROOT / "docs" / "OWNER-AUDIT.md").read_text(encoding="utf-8")
        self.assertIn("| Findings by class |", doc)
        rows = [ln for ln in doc.splitlines() if ln.startswith("| shreyas-tech7/")]
        self.assertEqual(5, len(rows))
        summary = json.loads((ROOT / "results" / "s6_owner_audit" / "summary.json").read_text(encoding="utf-8"))
        for srow in summary["rows"]:
            expected = ", ".join(f"{k}: {v}" for k, v in sorted(srow["by_class"].items()))
            self.assertIn(expected, doc, srow["repo"])
            raw = ROOT / "results" / "s6_owner_audit" / f"{srow['repo'].rsplit('/', 1)[-1]}.json"
            self.assertTrue(raw.is_file(), raw)
            json.loads(raw.read_text(encoding="utf-8"))

    def test_agent_gate_doc_commands_exist(self) -> None:
        doc = (ROOT / "docs" / "AGENT-GATE.md").read_text(encoding="utf-8")
        self.assertIn(".sentinelignore", doc)
        for code in ("`0`", "`1`", "`2`"):
            self.assertIn(code, doc)
        self.assertIn("path/to/file.py:42 SENT-RULE/ID", doc)
        commands: list[str] = []
        for block in re.findall(r"```bash\n(.*?)```", doc, re.S):
            for line in block.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    commands.append(line)
        self.assertGreaterEqual(len(commands), 3)
        for command in commands:
            tokens = shlex.split(command)
            if tokens[:3] == ["python", "-m", "sentinel"]:
                subcommand = tokens[3]
            elif tokens[0] == "sentinel":
                subcommand = tokens[1]
            else:
                self.fail(f"unexpected command in agent doc: {command}")
            proc = subprocess.run(
                [sys.executable, "-m", "sentinel", subcommand, "--help"],
                cwd=ROOT, capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(0, proc.returncode, f"{command}: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
