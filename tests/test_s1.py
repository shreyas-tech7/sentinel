"""S1 tests: gate CLI, SARIF, fix --proof, explain, MCP server, action, skill, hooks."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sentinel import gate as gate_api  # noqa: E402
from sentinel.cli import main as cli_main  # noqa: E402
from sentinel.explain import checklist, explain  # noqa: E402
from sentinel.gate import GateError  # noqa: E402
from sentinel.fix import run_fix  # noqa: E402
from sentinel.mcp import handle  # noqa: E402
from sentinel.rules import ALL_RULES, VIBE_RULES  # noqa: E402

VULN_SQL = "create table public.notes (\n  id uuid primary key,\n  body text\n);\n"
CLEAN_PY = "def add(a, b):\n    return a + b\n"
UNFIXABLE_PY = (
    "import pickle\n"
    "from flask import request\n"
    "def load():\n"
    "    blob = request.cookies.get('s')\n"
    "    return pickle.loads(blob.encode('latin1'))\n"
)


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
        cwd=root, check=True, capture_output=True, text=True,
    )


def _run_cli(args: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli_main(args)
    return rc, out.getvalue(), err.getvalue()


class GateApiTests(unittest.TestCase):
    def test_gate_is_callable_from_package(self):
        self.assertTrue(callable(gate_api))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "app.py").write_text(CLEAN_PY)
            result = gate_api(root)
            self.assertEqual("pass", result["verdict"])
            self.assertEqual(0, result["exit_code"])

    def test_gate_blocks_critical_or_high_and_passes_clean(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bad.sql").write_text(VULN_SQL)
            result = gate_api(root)
            self.assertEqual("block", result["verdict"])
            self.assertEqual(1, result["exit_code"])
            self.assertGreaterEqual(result["summary"]["blocking"], 1)
            self.assertTrue(all(f["severity"] in ("critical", "high") for f in result["blocking"]))
            self.assertTrue(all(f["rule_id"] == "SENT-VIBE-01/RLS-OFF" for f in result["blocking"]))
            (root / "bad.sql").unlink()
            (root / "clean.py").write_text(CLEAN_PY)
            result = gate_api(root)
            self.assertEqual("pass", result["verdict"])
            self.assertEqual(0, result["exit_code"])

    def test_gate_medium_only_passes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "policy.sql").write_text(
                "create table public.notes (\n  id uuid primary key,\n  user_id uuid,\n  body text\n);\n"
                "alter table public.notes enable row level security;\n"
                "create policy \"p\" on public.notes for update to authenticated using (auth.uid() = user_id);\n"
            )
            result = gate_api(root)
            # V03 is medium; the gate must not block on medium alone.
            self.assertEqual(["medium"], [f["severity"] for f in result["findings"]])
            self.assertEqual("pass", result["verdict"])
            self.assertEqual(0, result["exit_code"])


class GateCliTests(unittest.TestCase):
    def _tree(self, td: str) -> Path:
        root = Path(td) / "app"
        root.mkdir()
        (root / "bad.sql").write_text(VULN_SQL)
        (root / "clean.py").write_text(CLEAN_PY)
        return root

    def test_cli_gate_exit_codes_and_json(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._tree(td)
            rc, out, _ = _run_cli(["gate", str(root), "--json"])
            self.assertEqual(1, rc)
            data = json.loads(out)
            self.assertEqual("block", data["verdict"])
            rc, out, _ = _run_cli(["gate", str(root)])
            self.assertEqual(1, rc)
            self.assertIn("BLOCK", out)
            (root / "bad.sql").unlink()
            rc, out, _ = _run_cli(["gate", str(root), "--json"])
            self.assertEqual(0, rc)
            self.assertEqual("pass", json.loads(out)["verdict"])

    def test_cli_gate_sarif(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._tree(td)
            sarif_path = Path(td) / "out" / "gate.sarif"
            rc, _, _ = _run_cli(["gate", str(root), "--sarif", str(sarif_path)])
            self.assertEqual(1, rc)
            data = json.loads(sarif_path.read_text())
            self.assertEqual("2.1.0", data["version"])
            run = data["runs"][0]
            self.assertEqual("sentinel", run["tool"]["driver"]["name"])
            self.assertEqual(1, len(run["results"]))
            self.assertEqual("SENT-VIBE-01/RLS-OFF", run["results"][0]["ruleId"])
            self.assertEqual("error", run["results"][0]["level"])
            self.assertEqual(1, run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"])

    def test_cli_gate_missing_path_is_exit_2(self):
        rc, _, err = _run_cli(["gate", "/nonexistent/sentinel-path"])
        self.assertEqual(2, rc)
        self.assertIn("error", err.lower())

    def test_gate_changed_only_filters_and_errors(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            root.mkdir()
            _git(root, "init", "-q")
            (root / "bad.sql").write_text(VULN_SQL)
            _git(root, "add", "bad.sql")
            _git(root, "commit", "-q", "-m", "base")
            # Committed vulnerability is not in the changed set; a clean new file is.
            (root / "clean.py").write_text(CLEAN_PY)
            result = gate_api(root, changed_only="HEAD")
            self.assertEqual("pass", result["verdict"])
            self.assertEqual(0, result["exit_code"])
            self.assertEqual(1, len(result["changed_files"]))
            # New vulnerable file blocks, including untracked files.
            (root / "new.sql").write_text(VULN_SQL)
            result = gate_api(root, changed_only="HEAD")
            self.assertEqual("block", result["verdict"])
            self.assertEqual(1, result["exit_code"])
            self.assertTrue(all(f["file"] == "new.sql" for f in result["blocking"]))
            # Unknown base is an error (exit 2).
            rc, _, err = _run_cli(["gate", str(root), "--changed-only", "no-such-ref"])
            self.assertEqual(2, rc)
            self.assertIn("error", err.lower())

    def test_gate_changed_only_rejects_option_like_base(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            root.mkdir()
            _git(root, "init", "-q")
            (root / "clean.py").write_text(CLEAN_PY)
            _git(root, "add", ".")
            _git(root, "commit", "-q", "-m", "base")
            with self.assertRaises(GateError):
                gate_api(root, changed_only="--output=/tmp/x")
            rc, _, err = _run_cli(["gate", str(root), "--changed-only=--output=/tmp/x"])
            self.assertEqual(2, rc)
            self.assertIn("error", err.lower())

    def test_gate_changed_only_handles_special_paths(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            root.mkdir()
            _git(root, "init", "-q")
            (root / "clean.py").write_text(CLEAN_PY)
            _git(root, "add", ".")
            _git(root, "commit", "-q", "-m", "base")
            weird = root / "caf\u00e9 notes.sql"
            weird.write_text(VULN_SQL, encoding="utf-8")
            result = gate_api(root, changed_only="HEAD")
            self.assertEqual("block", result["verdict"])
            self.assertEqual(["caf\u00e9 notes.sql"], [f["file"] for f in result["blocking"]])

    def test_gate_changed_only_scopes_file_target(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            root.mkdir()
            _git(root, "init", "-q")
            (root / "bad.sql").write_text(VULN_SQL)
            (root / "clean.py").write_text(CLEAN_PY)
            _git(root, "add", ".")
            _git(root, "commit", "-q", "-m", "base")
            (root / "bad.sql").write_text(VULN_SQL + "-- changed\n")
            result = gate_api(root / "bad.sql", changed_only="HEAD")
            self.assertEqual("block", result["verdict"])
            result = gate_api(root / "clean.py", changed_only="HEAD")
            self.assertEqual("pass", result["verdict"])
            self.assertEqual(0, len(result["changed_files"]))


class FixTests(unittest.TestCase):
    def test_fix_proof_on_rls_off_fixture(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bad.sql").write_text(VULN_SQL)
            rc, out, _ = _run_cli(["fix", str(root), "--proof"])
            self.assertEqual(0, rc)
            self.assertIn("proof: before_flagged=True after_flagged=False pass=True", out)
            self.assertIn("V01", out)
            # Without --write the source is untouched.
            self.assertEqual(VULN_SQL, (root / "bad.sql").read_text())

    def test_fix_json_reports_unfixed_for_class_without_fixer(self):
        # S4 added fixers for every V class and the seven core classes (including
        # Python pickle in UNFIXABLE_PY). Use a Java shell command pattern that
        # has no deterministic patch, so the CLI still reports it as unfixed.
        java = (
            "public class App {\n"
            "  public void run(@RequestParam String cmd) throws Exception {\n"
            '    Runtime.getRuntime().exec("sh -c " + cmd);\n'
            "  }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "App.java").write_text(java)
            rc, out, _ = _run_cli(["fix", str(root), "--proof", "--json"])
            self.assertEqual(1, rc)
            result = json.loads(out)
            self.assertEqual(0, len(result["fixes"]))
            self.assertGreaterEqual(len(result["unfixed"]), 1)
            self.assertFalse(result["all_critical_high_fixed"])

    def test_fix_write_applies_patch(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bad.sql").write_text(VULN_SQL)
            result = run_fix(root, write=True)
            self.assertEqual(0, result["exit_code"])
            self.assertIn("enable row level security", (root / "bad.sql").read_text().lower())


class ExplainTests(unittest.TestCase):
    def test_explain_rule_v_class_and_catalog(self):
        entry = explain("SENT-VIBE-07")
        self.assertEqual("V07", entry["class"])
        self.assertEqual("SENT-AUTHZ-01", entry["catalog_id"])
        self.assertEqual("V07", explain("v07")["class"])
        self.assertEqual("SENT-AUTHZ-01", explain("SENT-AUTHZ-01")["id"])
        self.assertEqual("sql_injection", explain("SENT-INJ-01")["vuln_class"])

    def test_explain_cli_json_and_unknown(self):
        rc, out, _ = _run_cli(["explain", "SENT-VIBE-01", "--json"])
        self.assertEqual(0, rc)
        self.assertEqual("V01", json.loads(out)["class"])
        rc, _, err = _run_cli(["explain", "NO-SUCH-ID"])
        self.assertEqual(2, rc)
        self.assertIn("unknown", err.lower())

    def test_checklist_has_14_classes_and_7_core_rules(self):
        data = checklist()
        self.assertEqual(14, len(data["classes"]))
        self.assertEqual(7, len(data["core_rules"]))
        self.assertEqual("sentinel gate . --changed-only origin/main", data["command"])


class McpTests(unittest.TestCase):
    def _session(self, messages: list[dict]) -> list[dict]:
        proc = subprocess.run(
            [sys.executable, "-m", "sentinel.mcp"],
            cwd=ROOT, input="".join(json.dumps(m) + "\n" for m in messages),
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(0, proc.returncode, proc.stderr)
        return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]

    def test_mcp_stdio_smoke(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bad.sql").write_text(VULN_SQL)
            clean = Path(td) / "clean"
            clean.mkdir()
            (clean / "clean.py").write_text(CLEAN_PY)
            calls = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                            "clientInfo": {"name": "smoke", "version": "1"}}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                 "params": {"name": "gate", "arguments": {"path": str(root)}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                 "params": {"name": "gate", "arguments": {"path": str(clean)}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                 "params": {"name": "scan", "arguments": {"path": str(root)}}},
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                 "params": {"name": "fix_plan", "arguments": {"path": str(root)}}},
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                 "params": {"name": "explain", "arguments": {"id": "V01"}}},
                {"jsonrpc": "2.0", "id": 8, "method": "tools/call",
                 "params": {"name": "checklist", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                 "params": {"name": "gate", "arguments": {"path": str(Path(td) / "missing")}}},
            ]
            responses = self._session(calls)
            by_id = {r["id"]: r for r in responses}
            self.assertEqual(9, len(responses))  # notification produced no response
            self.assertEqual("sentinel", by_id[1]["result"]["serverInfo"]["name"])
            self.assertIn("tools", by_id[1]["result"]["capabilities"])
            tool_names = [t["name"] for t in by_id[2]["result"]["tools"]]
            self.assertEqual(["scan", "gate", "fix_plan", "explain", "checklist"], tool_names)
            gate_bad = json.loads(by_id[3]["result"]["content"][0]["text"])
            self.assertEqual("block", gate_bad["verdict"])
            self.assertFalse(by_id[3]["result"]["isError"])
            gate_good = json.loads(by_id[4]["result"]["content"][0]["text"])
            self.assertEqual("pass", gate_good["verdict"])
            scan_out = json.loads(by_id[5]["result"]["content"][0]["text"])
            self.assertEqual("sentinel", scan_out["tool"])
            plan = json.loads(by_id[6]["result"]["content"][0]["text"])
            self.assertEqual("fix_plan", plan["mode"])
            self.assertTrue(plan["fixes"][0]["proof_test"]["pass"])
            explain_out = json.loads(by_id[7]["result"]["content"][0]["text"])
            self.assertEqual("V01", explain_out["class"])
            checklist_out = json.loads(by_id[8]["result"]["content"][0]["text"])
            self.assertEqual(14, len(checklist_out["classes"]))
            self.assertTrue(by_id[9]["result"]["isError"])

    def test_mcp_handle_rejects_symlink_escape(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "root"
            root.mkdir()
            outside = Path(td) / "outside.txt"
            outside.write_text("secret")
            try:
                (root / "link.py").symlink_to(outside)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks not supported")
            response = handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": "scan", "arguments": {"path": str(root)}}})
            self.assertTrue(response["result"]["isError"])
            self.assertIn("symlink", response["result"]["content"][0]["text"])

    def test_mcp_unknown_method_and_parse_error(self):
        response = handle({"jsonrpc": "2.0", "id": 1, "method": "nope"})
        self.assertEqual(-32601, response["error"]["code"])
        self.assertIsNone(handle({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.assertIsNone(handle({"jsonrpc": "2.0", "method": "tools/list"}))
        bad_method = handle({"jsonrpc": "2.0", "id": 2, "method": 123})
        self.assertEqual(-32600, bad_method["error"]["code"])
        bad_tool = handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                           "params": {"name": "nope", "arguments": {}}})
        self.assertEqual(-32602, bad_tool["error"]["code"])


class ActionTests(unittest.TestCase):
    def _run_action(self, target: Path, td: Path) -> tuple[int, Path, Path, Path, Path]:
        json_out = td / "gate.json"
        sarif_out = td / "gate.sarif"
        summary_out = td / "summary.md"
        comment_out = td / "comment.md"
        gh_out = td / "github_output"
        env = dict(os.environ)
        env["GITHUB_OUTPUT"] = str(gh_out)
        env["GITHUB_STEP_SUMMARY"] = str(summary_out)
        proc = subprocess.run(
            [sys.executable, "scripts/action_gate.py", "--path", str(target),
             "--json-out", str(json_out), "--sarif-out", str(sarif_out),
             "--summary-out", str(summary_out), "--comment-out", str(comment_out),
             "--post-comment", "--dry-run"],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=120,
        )
        return proc.returncode, json_out, sarif_out, summary_out, comment_out

    def test_action_blocks_seeded_vulnerable_pr(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            seeded = base / "seeded"
            seeded.mkdir()
            (seeded / "bad.sql").write_text(VULN_SQL)
            rc, json_out, sarif_out, summary, comment = self._run_action(seeded, base)
            self.assertEqual(1, rc)
            data = json.loads(json_out.read_text())
            self.assertEqual("block", data["verdict"])
            sarif = json.loads(sarif_out.read_text())
            self.assertEqual(len(data["findings"]), len(sarif["runs"][0]["results"]))
            self.assertIn("SENTINEL gate: BLOCK", summary.read_text())
            self.assertIn("SENT-VIBE-01/RLS-OFF", summary.read_text())
            self.assertIn("SENTINEL gate: BLOCK", comment.read_text())
            self.assertIn("exit_code=1", (base / "github_output").read_text())

    def test_action_passes_clean_pr(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            clean = base / "clean"
            clean.mkdir()
            (clean / "clean.py").write_text(CLEAN_PY)
            rc, json_out, sarif_out, summary, comment = self._run_action(clean, base)
            self.assertEqual(0, rc)
            data = json.loads(json_out.read_text())
            self.assertEqual("pass", data["verdict"])
            self.assertEqual(0, json.loads(sarif_out.read_text())["runs"][0]["results"].__len__())
            self.assertIn("SENTINEL gate: PASS", summary.read_text())
            self.assertIn("No Critical or High findings.", comment.read_text())
            self.assertIn("exit_code=0", (base / "github_output").read_text())

    def test_action_pr_number_reads_top_level_event_number(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("action_gate", ROOT / "scripts" / "action_gate.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as td:
            event = Path(td) / "event.json"
            event.write_text(json.dumps({"number": 42, "pull_request": {"head": {}}}))
            old = os.environ.get("GITHUB_EVENT_PATH")
            os.environ["GITHUB_EVENT_PATH"] = str(event)
            try:
                self.assertEqual(42, mod._pr_number())
            finally:
                if old is None:
                    os.environ.pop("GITHUB_EVENT_PATH", None)
                else:
                    os.environ["GITHUB_EVENT_PATH"] = old

    def test_action_yml_pins_actions_and_handles_public_and_private(self):
        text = (ROOT / "action.yml").read_text()
        self.assertRegex(text, r"(?m)^\s*using:\s*['\"]?composite['\"]?\s*$")
        uses = re.findall(r"uses:\s*([^\s#]+)", text)
        self.assertGreaterEqual(len(uses), 2)
        for ref in uses:
            self.assertRegex(ref, r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$", ref)
        self.assertIn("github.event.repository.private != true", text)
        self.assertIn("upload-sarif", text)
        self.assertIn("--post-comment", text)
        self.assertIn("GITHUB_STEP_SUMMARY", (ROOT / "scripts" / "action_gate.py").read_text())

    def test_private_comment_post_is_skipped_without_token(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "app"
            root.mkdir()
            (root / "bad.sql").write_text(VULN_SQL)
            env = {k: v for k, v in os.environ.items()
                   if k not in ("GITHUB_TOKEN", "GITHUB_REPOSITORY", "GITHUB_EVENT_PATH", "GITHUB_REF")}
            proc = subprocess.run(
                [sys.executable, "scripts/action_gate.py", "--path", str(root), "--post-comment"],
                cwd=ROOT, env=env, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(1, proc.returncode)
            self.assertIn("skipping PR comment", proc.stderr)


class SkillAndHookTests(unittest.TestCase):
    def test_skill_is_named_sentinel(self):
        text = (ROOT / "skill" / "SKILL.md").read_text()
        self.assertRegex(text, r"(?m)^name: sentinel$")
        proc = subprocess.run([sys.executable, "scripts/check_skill_package.py"],
                              cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
        self.assertIn("name='sentinel'", proc.stdout)

    def test_install_line_present_in_readme(self):
        readme = (ROOT / "README.md").read_text()
        self.assertIn("npx -y skills add shreyas-tech7/sentinel --skill sentinel", readme)

    def test_pre_commit_config_and_agents_snippet(self):
        hooks = (ROOT / ".pre-commit-hooks.yaml").read_text()
        cfg = (ROOT / ".pre-commit-config.yaml").read_text()
        self.assertIn("id: sentinel-gate", hooks)
        self.assertIn("id: sentinel-gate", cfg)
        self.assertIn("--changed-only", hooks)
        self.assertIn("--changed-only", cfg)
        self.assertIn("sentinel gate . --changed-only origin/main", (ROOT / "AGENTS.md").read_text())
        self.assertIn("Before you open a PR, run `sentinel gate . --changed-only origin/main`. Fix every block.",
                      (ROOT / "AGENTS.md").read_text())

    def test_rule_counts_stay_frozen(self):
        self.assertEqual(7, len(ALL_RULES))
        self.assertEqual(14, len(VIBE_RULES))
        ids = [r.rule_id.split("/")[0] for r in VIBE_RULES]
        self.assertEqual([f"SENT-VIBE-{i:02d}" for i in range(1, 15)], ids)

    def test_pyproject_console_script_and_package_api(self):
        text = (ROOT / "pyproject.toml").read_text()
        self.assertIn('sentinel = "sentinel.cli:main"', text)
        self.assertIn("dependencies = []", text)
        from sentinel import gate as exported
        self.assertTrue(callable(exported))


class S1ReportTests(unittest.TestCase):
    def test_readme_s1_numbers_equal_json(self):
        json_path = ROOT / "results" / "s1_checks.json"
        self.assertTrue(json_path.exists(), "results/s1_checks.json missing")
        data = json.loads(json_path.read_text())
        readme = (ROOT / "README.md").read_text()
        out = {}
        for line in readme.splitlines():
            m = re.match(r"^\s*(?:- )?([^:]+):\s*(.+?)\s*$", line)
            if m:
                out.setdefault(m.group(1).strip(), m.group(2).strip())
        expected = {
            "S1 unit tests": str(data["unit_tests"]["ran"]),
            "S1 validation tests": str(data["validation_tests"]["ran"]),
            "S1 MCP smoke": "pass" if data["mcp_smoke"]["passed"] else "fail",
            "S1 action seeded PR exit": str(data["action"]["seeded_exit"]),
            "S1 action clean PR exit": str(data["action"]["clean_exit"]),
            "S1 taint rules / vibe rules": f"{data['rule_counts']['taint_rules']} / {data['rule_counts']['vibe_rules']}",
        }
        for key, want in expected.items():
            self.assertEqual(want, out.get(key), f"README {key!r}: got {out.get(key)!r}, want {want!r}")


if __name__ == "__main__":
    unittest.main()
