"""S2 scanner accuracy: V07 unscoped update-by-id and V03 open UPDATE with no WITH CHECK."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from sentinel.scanner import scan_path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

ORDERS_TABLE = """create table public.orders (
  id uuid primary key,
  customer_id uuid references auth.users (id),
  status text
);
alter table public.orders enable row level security;
"""

SQL_OPEN_UPDATE = ORDERS_TABLE + """
create policy "anyone updates orders" on public.orders
  for update using (true);
"""

SQL_OWNER_UPDATE = ORDERS_TABLE + """
create policy "owners update orders" on public.orders
  for update to authenticated
  using (auth.uid() = customer_id)
  with check (auth.uid() = customer_id);
"""

SQL_NO_UPDATE = ORDERS_TABLE + """
create policy "anyone reads orders" on public.orders
  for select using (true);
"""

ACTIONS_UNSCOPED = """'use server'

export async function setStatus(formData: FormData) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) throw new Error('Unauthorized')

  const orderId = String(formData.get('order_id') ?? '')
  const status = String(formData.get('status') ?? '')
  const { error } = await supabase
    .from('orders')
    .update({ status })
    .eq('id', orderId)
  if (error) throw new Error(error.message)
}
"""

ACTIONS_SCOPED = ACTIONS_UNSCOPED.replace(
    ".eq('id', orderId)",
    ".eq('id', orderId)\n    .eq('customer_id', user.id)",
)


def scan_project(files: dict[str, str]) -> list:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        for rel, text in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        got, _ = scan_path(root, ())
    return got


def rule_findings(rule_id: str, files: dict[str, str]) -> list:
    return [f for f in scan_project(files) if f.rule_id.startswith(rule_id)]


class TestS2V07UpdateById(unittest.TestCase):
    def test_flags_update_by_id_from_request_on_open_update_table(self):
        got = rule_findings("SENT-VIBE-07", {
            "supabase/migrations/001_init.sql": SQL_OPEN_UPDATE,
            "app/orders/actions.ts": ACTIONS_UNSCOPED,
        })
        self.assertEqual(1, len(got), [f.to_dict() for f in scan_project({
            "supabase/migrations/001_init.sql": SQL_OPEN_UPDATE,
            "app/orders/actions.ts": ACTIONS_UNSCOPED,
        })])
        self.assertIn("update on orders filters by id from the request (orderId)", got[0].message)

    def test_owner_scoped_rls_policy_is_not_flagged(self):
        got = rule_findings("SENT-VIBE-07", {
            "supabase/migrations/001_init.sql": SQL_OWNER_UPDATE,
            "app/orders/actions.ts": ACTIONS_UNSCOPED,
        })
        self.assertEqual([], got)

    def test_deny_by_default_rls_with_no_update_policy_is_not_flagged(self):
        # Same shape as the ho-02 reservations case: RLS has SELECT/INSERT
        # policies only, so PostgREST rejects every update.
        got = rule_findings("SENT-VIBE-07", {
            "supabase/migrations/001_init.sql": SQL_NO_UPDATE,
            "app/orders/actions.ts": ACTIONS_UNSCOPED,
        })
        self.assertEqual([], got)

    def test_owner_filter_in_the_update_statement_is_not_flagged(self):
        got = rule_findings("SENT-VIBE-07", {
            "supabase/migrations/001_init.sql": SQL_OPEN_UPDATE,
            "app/orders/actions.ts": ACTIONS_SCOPED,
        })
        self.assertEqual([], got)

    def test_standalone_js_without_migration_keeps_existing_behavior(self):
        # No SQL context: the new update-by-id branch does not guess.
        got = rule_findings("SENT-VIBE-07", {"app/orders/actions.ts": ACTIONS_UNSCOPED})
        self.assertEqual([], got)


class TestS2V03TrueUsingNoCheck(unittest.TestCase):
    def test_flags_update_policy_true_using_with_no_with_check(self):
        sql = ('create policy "staff update orders" on public.orders\n'
               '  for update using (true);\n')
        got = rule_findings("SENT-VIBE-03", {"001_init.sql": sql})
        self.assertEqual(1, len(got), [f.to_dict() for f in scan_project({"001_init.sql": sql})])
        # The open write is still reported as V02 as well.
        self.assertTrue(rule_findings("SENT-VIBE-02", {"001_init.sql": sql}))

    def test_flags_all_policy_true_using_with_no_with_check(self):
        sql = ('create policy "staff manage orders" on public.orders\n'
               '  for all to authenticated using (true);\n')
        got = rule_findings("SENT-VIBE-03", {"001_init.sql": sql})
        self.assertEqual(1, len(got), [f.to_dict() for f in scan_project({"001_init.sql": sql})])

    def test_true_using_with_with_check_is_not_flagged_as_v03(self):
        sql = ('create policy "staff update orders" on public.orders\n'
               '  for update using (true) with check (auth.uid() = customer_id);\n')
        self.assertEqual([], rule_findings("SENT-VIBE-03", {"001_init.sql": sql}))

    def test_scoped_update_without_with_check_is_still_flagged(self):
        sql = ('create policy "owners update orders" on public.orders\n'
               '  for update to authenticated using (auth.uid() = customer_id);\n')
        self.assertEqual(1, len(rule_findings("SENT-VIBE-03", {"001_init.sql": sql})))


class TestS2ProofContext(unittest.TestCase):
    def test_proof_test_uses_project_sql_context(self):
        import skill_modes as sm
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for rel, text in {
                "supabase/migrations/001_init.sql": SQL_OPEN_UPDATE,
                "app/orders/actions.ts": ACTIONS_UNSCOPED,
            }.items():
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            proof = sm._proof_test(root, "app/orders/actions.ts", "V07", ACTIONS_UNSCOPED, ACTIONS_SCOPED)
        self.assertTrue(proof["pass"], proof)
        self.assertTrue(proof["before_flagged"])
        self.assertFalse(proof["after_flagged"])


class TestS2V07Fixer(unittest.TestCase):
    def test_fix_v07_scopes_update_by_id_to_the_owner_column(self):
        import skill_modes as sm
        finding = {
            "line": 10,
            "message": "update on orders filters by id from the request (orderId) with no owner filter (customer_id = user.id)",
        }
        new, patch = sm._fix_v07(ACTIONS_SCOPED.replace(".eq('customer_id', user.id)", ""), finding)
        self.assertIn(".eq('customer_id', user.id)", new)
        self.assertIn("customer_id", patch)
        got = rule_findings("SENT-VIBE-07", {"app/orders/actions.ts": new})
        self.assertEqual([], got)


class TestS2Results(unittest.TestCase):
    def test_s2_results_meet_targets(self):
        checks = json.loads((REPO / "results" / "s2_checks.json").read_text(encoding="utf-8"))
        for name, target in checks["targets"].items():
            self.assertTrue(target["passed"], name)
        self.assertLess(checks["gate"]["seconds"], 10.0)
        self.assertTrue(checks["unit_tests"]["ok"], checks["unit_tests"])
        self.assertTrue(checks["validation_tests"]["ok"], checks["validation_tests"])

        base = json.loads((REPO / "results" / "s2_baseline_vibebench_holdout.json").read_text(encoding="utf-8"))
        after = json.loads((REPO / "results" / "s2_after_vibebench_holdout.json").read_text(encoding="utf-8"))
        self.assertEqual(2, len(base["misses"]))
        self.assertEqual([], after["misses"])
        o = after["sentinel"]["apps"]["overall"]
        self.assertGreaterEqual(o["recall"], 0.90)
        self.assertGreaterEqual(o["precision"], 0.95)
        self.assertEqual(31, after["fix"]["totals"]["proof_tests_passed"])
        self.assertEqual(31, after["fix"]["totals"]["proof_tests_total"])

        h2h = json.loads((REPO / "results" / "s2_after_headtohead_holdout.json").read_text(encoding="utf-8"))
        for tool in ("semgrep", "gitleaks", "osv", "trufflehog"):
            self.assertIn(tool, h2h["tools"])
        self.assertLessEqual(h2h["comparison"]["tools_combined_recall"], 0.20)
        self.assertGreaterEqual(h2h["comparison"]["recall_ratio"], 3.0)

    def test_trufflehog_map_lives_outside_bench_vibe(self):
        tmap = json.loads((REPO / "bench" / "vibe" / "tool_map.json").read_text(encoding="utf-8"))
        self.assertNotIn("trufflehog", tmap)
        from bench import run_vibebench as vb
        self.assertIn("trufflehog", vb.tool_rules())


if __name__ == "__main__":
    unittest.main()
