"""M2 vibe rule pack: SENT-VIBE-01 .. SENT-VIBE-14, taint sources, targets, results."""

import json
import tempfile
import unittest
from pathlib import Path

from sentinel.rules import VIBE_RULES, rules_for_language
from sentinel.scanner import scan_path
from sentinel.taint import build_context

REPO = Path(__file__).resolve().parent.parent
VIBE = REPO / "bench" / "vibe"
RESULTS = REPO / "results"
CLASSES = [f"V{n:02d}" for n in range(1, 15)]


def findings(rule_id: str, name: str, code: str) -> list:
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(code, encoding="utf-8")
        got, _ = scan_path(path, ())
    return [f for f in got if f.rule_id.startswith(rule_id)]


class TestRegistry(unittest.TestCase):
    def test_one_rule_per_vibe_class(self):
        self.assertEqual(14, len(VIBE_RULES))
        ids = [r.rule_id for r in VIBE_RULES]
        for n in range(1, 15):
            self.assertTrue(any(i.startswith(f"SENT-VIBE-{n:02d}/") for i in ids), n)

    def test_class_map_covers_all_rules_and_classes(self):
        cmap = json.loads((VIBE / "class_map.json").read_text(encoding="utf-8"))["sentinel_to_vibe"]
        mapped = []
        for rule in VIBE_RULES:
            self.assertIn(rule.vuln_class, cmap, rule.rule_id)
            self.assertEqual(1, len(cmap[rule.vuln_class]))
            mapped.append(cmap[rule.vuln_class][0])
        self.assertEqual(CLASSES, sorted(mapped))

    def test_vibe_rules_are_registered_for_their_languages(self):
        js = {r.rule_id for r in rules_for_language("js")}
        sql = {r.rule_id for r in rules_for_language("sql")}
        jsn = {r.rule_id for r in rules_for_language("json")}
        self.assertIn("SENT-VIBE-06/AUTH-MISSING", js)
        self.assertIn("SENT-VIBE-01/RLS-OFF", sql)
        self.assertIn("SENT-VIBE-14/VULN-DEP", jsn)
        self.assertIn("SENT-INJ-01/SQLI", js)  # original rules unchanged


class TestTaintSources(unittest.TestCase):
    def test_php_cookie(self):
        code = "<?php\n$sid = $_COOKIE['sid'];\n$q = \"x $sid\";"
        ctx = build_context("t.php", "php", code)
        self.assertIn("sid", ctx.var_kinds)
        self.assertIn("q", ctx.string_tainted_vars)

    def test_req_cookies(self):
        ctx = build_context("t.ts", "js", "const sid = req.cookies.sid;\nconst q = `x ${sid}`;")
        self.assertIn("sid", ctx.source_tainted_vars)
        self.assertIn("q", ctx.string_tainted_vars)

    def test_next_cookies_get(self):
        ctx = build_context("t.ts", "js", 'const sid = cookies().get("sid");\nconst q = `x ${sid}`;')
        self.assertIn("sid", ctx.source_tainted_vars)
        self.assertIn("q", ctx.string_tainted_vars)


class TestVibeRules(unittest.TestCase):
    def test_v01_rls_off(self):
        bad = "create table public.projects (id uuid primary key);\n"
        good = bad + "alter table public.projects enable row level security;\n"
        self.assertTrue(findings("SENT-VIBE-01", "0001.sql", bad))
        self.assertFalse(findings("SENT-VIBE-01", "0001.sql", good))

    def test_v01_rls_in_sibling_migration_is_seen(self):
        with tempfile.TemporaryDirectory() as td:
            mig = Path(td) / "supabase" / "migrations"
            mig.mkdir(parents=True)
            (mig / "0001_init.sql").write_text("create table public.projects (id uuid primary key);\n")
            (mig / "0002_rls.sql").write_text("alter table public.projects enable row level security;\n")
            got, _ = scan_path(Path(td), ())
            self.assertFalse([f for f in got if f.rule_id.startswith("SENT-VIBE-01")])

    def test_v02_rls_open(self):
        bad = ('create policy "w" on public.notes for insert with check (true);\n')
        anon = ('create policy "a" on public.notes for insert to anon with check (auth.uid() = user_id);\n')
        good = ('create policy "o" on public.notes for insert to authenticated with check (auth.uid() = user_id);\n')
        self.assertTrue(findings("SENT-VIBE-02", "a.sql", bad))
        self.assertTrue(findings("SENT-VIBE-02", "b.sql", anon))
        self.assertFalse(findings("SENT-VIBE-02", "c.sql", good))

    def test_v03_no_with_check(self):
        bad = ('create policy "u" on public.tasks\n  for update to authenticated using (auth.uid() = user_id);\n')
        good = ('create policy "u" on public.tasks\n  for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);\n')
        self.assertTrue(findings("SENT-VIBE-03", "a.sql", bad))
        self.assertFalse(findings("SENT-VIBE-03", "b.sql", good))

    def test_v04_user_metadata(self):
        sql_bad = "create policy \"p\" on public.ws for update using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');\n"
        sql_good = "create policy \"p\" on public.ws for update using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');\n"
        ts_bad = "export async function f(user: any) { if (user.user_metadata?.role !== 'admin') return; }\n"
        self.assertTrue(findings("SENT-VIBE-04", "a.sql", sql_bad))
        self.assertFalse(findings("SENT-VIBE-04", "b.sql", sql_good))
        self.assertTrue(findings("SENT-VIBE-04", "c.ts", ts_bad))

    def test_v05_secret_client(self):
        pub = "const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!;\n"
        vite = "const s = import.meta.env.VITE_STRIPE_SECRET_KEY ?? 'FAKE-x';\n"
        client = "'use client'\nconst admin = createClient(url, 'FAKE-service-role-key-0001')\n"
        anon = "const k = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!;\n"
        server = "import 'server-only'\nconst k = process.env.SUPABASE_SERVICE_ROLE_KEY!;\n"
        self.assertTrue(findings("SENT-VIBE-05", "a.ts", pub))
        self.assertTrue(findings("SENT-VIBE-05", "b.ts", vite))
        self.assertTrue(findings("SENT-VIBE-05", "c.tsx", client))
        self.assertFalse(findings("SENT-VIBE-05", "d.ts", anon))
        self.assertFalse(findings("SENT-VIBE-05", "e.ts", server))

    def test_v06_auth_missing(self):
        bad = ("export async function POST(request: Request) {\n"
               "  const body = await request.json()\n"
               "  const { error } = await supabase.from('notes').insert({ body })\n"
               "}\n")
        good = ("export async function POST(request: Request) {\n"
                "  const { data: { user } } = await supabase.auth.getUser()\n"
                "  if (!user) return new Response('no', { status: 401 })\n"
                "  await supabase.from('notes').insert({ user_id: user.id })\n"
                "}\n")
        read_only = ("export async function GET() {\n"
                     "  const { data } = await supabase.from('recipes').select('id')\n"
                     "  return Response.json(data)\n"
                     "}\n")
        self.assertTrue(findings("SENT-VIBE-06", "route.ts", bad))
        self.assertFalse(findings("SENT-VIBE-06", "route.ts", good))
        self.assertFalse(findings("SENT-VIBE-06", "route.ts", read_only))

    def test_v07_idor(self):
        body = ("export async function POST(request: Request) {\n"
                "  const { data: { user } } = await supabase.auth.getUser()\n"
                "  if (!user) return new Response('no', { status: 401 })\n"
                "  const body = await request.json()\n"
                "  let companyId = body.companyId\n"
                "  await supabase.from('jobs').insert({ company_id: companyId, title: 'x' })\n"
                "}\n")
        owned = ("export async function PATCH(request: Request) {\n"
                 "  const { data: { user } } = await supabase.auth.getUser()\n"
                 "  const body = await request.json()\n"
                 "  await supabase.from('invoices').update({ status: 'x' }).eq('id', body.id).eq('user_id', user.id)\n"
                 "}\n")
        self.assertTrue(findings("SENT-VIBE-07", "route.ts", body))
        self.assertFalse(findings("SENT-VIBE-07", "route.ts", owned))

    def test_v08_session_trust(self):
        bad = ("export async function GET() {\n"
               "  const { data: { session } } = await supabase.auth.getSession()\n"
               "  if (!session) return new Response('no', { status: 401 })\n"
               "}\n")
        good = ("export async function GET() {\n"
                "  const { data: { user } } = await supabase.auth.getUser()\n"
                "  if (!user) return new Response('no', { status: 401 })\n"
                "}\n")
        self.assertTrue(findings("SENT-VIBE-08", "route.ts", bad))
        self.assertFalse(findings("SENT-VIBE-08", "route.ts", good))

    def test_v09_mass_assign(self):
        bad = ("export async function PATCH(request: Request) {\n"
               "  const body = await request.json()\n"
               "  await supabase.from('profiles').update(body).eq('id', 'x')\n"
               "}\n")
        spread = ("export async function POST(request: Request) {\n"
                  "  const body = await request.json()\n"
                  "  await supabase.from('tasks').insert({ ...body, user_id: 'x' })\n"
                  "}\n")
        good = ("export async function POST(request: Request) {\n"
                "  const body = await request.json()\n"
                "  const row = { title: String(body.title), done: false }\n"
                "  await supabase.from('tasks').insert(row)\n"
                "}\n")
        self.assertTrue(findings("SENT-VIBE-09", "route.ts", bad))
        self.assertTrue(findings("SENT-VIBE-09", "route.ts", spread))
        self.assertFalse(findings("SENT-VIBE-09", "route.ts", good))

    def test_v10_webhook_unsigned(self):
        bad = ("export async function POST(request: Request) {\n"
               "  const event = await request.json()\n"
               "  if (event.type === 'invoice.paid') await db.from('invoices').update({ status: 'paid' })\n"
               "}\n")
        good = ("export async function POST(request: Request) {\n"
                "  const body = await request.text()\n"
                "  const sig = request.headers.get('stripe-signature')\n"
                "  const event = stripe.webhooks.constructEvent(body, sig, secret)\n"
                "  if (event.type === 'invoice.paid') await db.from('invoices').update({ status: 'paid' })\n"
                "}\n")
        self.assertTrue(findings("SENT-VIBE-10", "webhooks/stripe/route.ts", bad))
        self.assertFalse(findings("SENT-VIBE-10", "webhooks/stripe/route.ts", good))

    def test_v11_paid_api_no_limit(self):
        bad = ("import OpenAI from 'openai'\n"
               "export async function POST(request: Request) {\n"
               "  const completion = await openai.chat.completions.create({ model: 'gpt-4o-mini' })\n"
               "  return Response.json(completion)\n"
               "}\n")
        good = ("import OpenAI from 'openai'\n"
                "export async function POST(request: Request) {\n"
                "  if (!allow(user.id)) return new Response('slow down', { status: 429 })\n"
                "  const completion = await openai.chat.completions.create({ model: 'gpt-4o-mini' })\n"
                "  return Response.json(completion)\n"
                "}\n")
        self.assertTrue(findings("SENT-VIBE-11", "api/chat/route.ts", bad))
        self.assertFalse(findings("SENT-VIBE-11", "api/chat/route.ts", good))

    def test_v12_bucket_public(self):
        bad = "insert into storage.buckets (id, name, public)\nvalues ('resumes', 'resumes', true)\non conflict (id) do nothing;\n"
        anon = ('create policy "p" on storage.objects for select to anon using (bucket_id = \'resumes\');\n')
        good = ("insert into storage.buckets (id, name, public)\nvalues ('resumes', 'resumes', false);\n"
                "create policy \"p\" on storage.objects for select to authenticated using (bucket_id = 'resumes' and owner = auth.uid());\n")
        self.assertTrue(findings("SENT-VIBE-12", "a.sql", bad))
        self.assertTrue(findings("SENT-VIBE-12", "b.sql", anon))
        self.assertFalse(findings("SENT-VIBE-12", "c.sql", good))

    def test_v13_cors_open(self):
        bad = ("const h = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Credentials': 'true' }\n")
        good = ("const h = { 'Access-Control-Allow-Origin': 'https://app.example.com', 'Access-Control-Allow-Credentials': 'true' }\n")
        self.assertTrue(findings("SENT-VIBE-13", "a.ts", bad))
        self.assertFalse(findings("SENT-VIBE-13", "a.ts", good))

    def test_v14_vuln_dep(self):
        bad = json.dumps({"dependencies": {"next": "14.2.24"}}, indent=2)
        clean = json.dumps({"dependencies": {"next": "14.2.25"}}, indent=2)
        clean15 = json.dumps({"dependencies": {"next": "15.2.3"}}, indent=2)
        rsc_bad = json.dumps({"dependencies": {"next": "15.2.3", "react-server-dom-webpack": "19.1.0"}}, indent=2)
        rsc_clean = json.dumps({"dependencies": {"next": "15.2.3", "react-server-dom-webpack": "19.0.1"}}, indent=2)
        self.assertTrue(findings("SENT-VIBE-14", "package.json", bad))
        self.assertFalse(findings("SENT-VIBE-14", "package.json", clean))
        self.assertFalse(findings("SENT-VIBE-14", "package.json", clean15))
        self.assertTrue(findings("SENT-VIBE-14", "package.json", rsc_bad))
        self.assertFalse(findings("SENT-VIBE-14", "package.json", rsc_clean))


class TestVibeTargets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = json.loads((RESULTS / "vibebench_baseline.json").read_text(encoding="utf-8"))
        cls.rob = json.loads((RESULTS / "robustness_vibe.json").read_text(encoding="utf-8"))
        cls.bench = json.loads((RESULTS / "m2_benchmark.json").read_text(encoding="utf-8"))

    def test_fixtures_precision_and_recall(self):
        fx = self.base["sentinel"]["fixtures"]["overall"]
        self.assertGreaterEqual(fx["precision"], 0.95)
        self.assertGreaterEqual(fx["recall"], 0.95)

    def test_apps_precision_and_recall(self):
        ap = self.base["sentinel"]["apps"]["overall"]
        self.assertGreaterEqual(ap["precision"], 0.85)
        self.assertGreaterEqual(ap["recall"], 0.80)

    def test_old_corpus_unchanged(self):
        corpus = self.bench["targets"]["corpus"]["overall"]
        self.assertEqual((39, 0, 0), (corpus["tp"], corpus["fp"], corpus["fn"]))
        self.assertEqual(1.0, corpus["precision"])
        self.assertEqual(1.0, corpus["recall"])

    def test_dvwa_no_new_fp_or_fn(self):
        dvwa = self.bench["targets"]["dvwa"]["overall"]
        self.assertEqual((18, 0, 5), (dvwa["tp"], dvwa["fp"], dvwa["fn"]))

    def test_gauntlet_vibe_retention_and_mutators(self):
        self.assertGreaterEqual(self.rob["overall"]["retention"], 0.90)
        from bench.gauntlet.vibe_mutator import MUTATORS, mutate_text
        self.assertEqual(CLASSES, sorted(MUTATORS))
        for c in CLASSES:
            self.assertTrue(self.rob["per_class"][c]["technique"])
        sample = "export async function POST(request: Request) {\n  return request\n}\n"
        self.assertNotEqual(sample, mutate_text("V10", sample, ".ts"))

    def test_one_app_scan_under_two_seconds(self):
        scan = json.loads((RESULTS / "m2_scan_time.json").read_text(encoding="utf-8"))
        self.assertLess(scan["seconds"], 2.0)

    def test_m2_results_md_equals_json_render(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("make_m2_results", VIBE / "make_m2_results.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        scan = json.loads((RESULTS / "m2_scan_time.json").read_text(encoding="utf-8"))
        md = (VIBE / "M2-RESULTS.md").read_text(encoding="utf-8")
        self.assertEqual(mod.build_markdown(self.base, self.rob, self.bench, scan), md)


class TestVibeData(unittest.TestCase):
    def test_auth_calls_data_matches_scanner(self):
        data = json.loads((VIBE / "auth_calls.json").read_text(encoding="utf-8"))
        from sentinel.vibe import next_routes as nr
        for item in data["v06_auth_checks"]:
            self.assertIsNotNone(nr.AUTH_CHECK.search(item["api"]), item["api"])
        for item in data["v08_server_session_calls"]:
            self.assertTrue(any(".auth.getSession(" in item["api"] for _ in [0]))
        for src in ("$_COOKIE", "req.cookies", "cookies().get"):
            self.assertIn(src, data["sources_expected_in_taint_model"])

    def test_advisories_snapshot_names_the_two_cves(self):
        data = json.loads((REPO / "sentinel/data/advisories.json").read_text(encoding="utf-8"))
        aliases = {a for adv in data["advisories"] for a in adv.get("aliases", [])}
        self.assertIn("CVE-2025-29927", aliases)
        self.assertIn("CVE-2025-55182", aliases)

    def test_vibe_mutator_lists_every_class(self):
        from bench.gauntlet.vibe_mutator import MUTATORS
        self.assertEqual(14, len(MUTATORS))
        for c in CLASSES:
            self.assertIn(c, MUTATORS)


if __name__ == "__main__":
    unittest.main()
