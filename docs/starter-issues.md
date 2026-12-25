# Starter issues from the benchmark misses

These are 10 draft starter issues for outside contributors. **They are not posted
to GitHub Issues.** The owner can copy each section into an issue and add the
labels (`good first issue`, `help wanted`, or `hard`) as needed.

All issues come from real misses recorded in [BENCHMARKS.md](../BENCHMARKS.md)
and re-checked on 2026-12-25 against the pinned practice targets:

```bash
bash bench/fetch_targets.sh
python bench/run_benchmark.py --targets-dir /tmp/bench-targets --out /tmp/benchout
python bench/run_robustness.py --out /tmp/robust
```

## Ground rules for every issue

- Do not tune a rule to one target. Fix the general shape, keep the safe
  counterpart clean, and keep `bench/corpus` at 39 TP / 0 FP / 0 FN.
- Detection files are frozen at tag `v11-rules-frozen`. A rule change needs the
  owner's agreement, a `DECISIONS.md` entry, and a full benchmark rerun.
- Add fixtures and tests before the rule change. Never edit a label or manifest
  to make a result pass.
- Run `python -m unittest discover -s tests`, `python scripts/check_repo.py`,
  and `sentinel gate . --changed-only origin/main` before you open a PR.
- Follow the [AI help policy](../CONTRIBUTING.md#ai-help-policy) and state any
  AI help in the PR.

## 1. Stored XSS via database round-trip in the PHP guestbook

- **Difficulty:** Hard
- **What is missing:** SENTINEL follows taint from a request source to an output
  sink in one file. It does not model request data written to a database and
  rendered later (stored XSS). The three DVWA guestbook source files get
  `0` findings, while the view that echoes the rows (`vulnerabilities/xss_s/index.php`)
  is outside the benchmark scan scope.
- **Evidence:** Current benchmark run: DVWA `18 TP / 0 FP / 5 FN`. File rows:
  `vulnerabilities/xss_s/source/low.php` (FN `xss`),
  `vulnerabilities/xss_s/source/medium.php` (FN `xss`),
  `vulnerabilities/xss_s/source/high.php` (FN `xss`). The per-class table in
  [results/m2_benchmark.json](../results/m2_benchmark.json) shows DVWA XSS
  `tp 9 / fn 3 / recall 0.75`, and [BENCHMARKS.md](../BENCHMARKS.md) section 4
  lists the same three misses. Labels are in
  [bench/groundtruth/dvwa.json](../bench/groundtruth/dvwa.json).
- **Files to look at:** `sentinel/rules/xss.py` (`_check_xss`, `SANITIZERS`),
  `sentinel/taint.py` (`TAINT_SOURCES`, `_propagate_taint`),
  [tests/test_rules.py](../tests/test_rules.py) (`TestXss`),
  [bench/corpus/xss/](../bench/corpus/xss/),
  [evals/cases.jsonl](../evals/cases.jsonl).
- **Fixture and test to add:** Add a PHP fixture under `bench/corpus/xss/` with
  request data written to a database (`mysqli_query` with `INSERT`) and a label
  in `bench/groundtruth/corpus.json` with `classes: ["xss"]`. Add a multi-file
  test (use the `scan_project` helper pattern in
  [tests/test_s2_rules.py](../tests/test_s2_rules.py)): page A stores
  `$_POST` data, page B reads and echoes it without encoding. Expect an `xss`
  finding. Add a clean counterpart that uses `htmlspecialchars` on output and
  expect no finding. Decide with the owner whether the fix is a same-file
  stored-XSS rule or a cross-file read model; do not simply widen `scan_scope`.
- **Note:** `xss_s/source/medium.php` and `high.php` apply partial sanitizers
  (`strip_tags`, `str_replace('<script>')`, `htmlspecialchars` on one field).
  The clean counterparts must include those shapes so the fix does not flag
  fully encoded output. Adding a corpus file changes
  `bench/stacks/BENCH_CORPUS.sha256`.

## 2. Cross-file source/sink split for the PHP `include` sink

- **Difficulty:** Medium
- **What is missing:** In DVWA `vulnerabilities/fi/index.php`, the sink
  `include($file)` is in one file. `$file` is assigned in
  `vulnerabilities/fi/source/{low,medium,high}.php` from `$_GET['page']`, loaded
  with `require_once` by the index page. Single-file analysis sees an untainted
  `$file` at the sink and no sink in the source file.
- **Evidence:** Current run: FN `vulnerabilities/fi/index.php` for
  `path_traversal` (DVWA path traversal `tp 0 / fp 0 / fn 1`). The excluded note
  in [bench/groundtruth/dvwa.json](../bench/groundtruth/dvwa.json) calls the
  source/sink split a documented analyzer limitation. [BENCHMARKS.md](../BENCHMARKS.md)
  section 4 lists this file, but gives the reason as "cookie-carried taint:
  `$_COOKIE['file']` is not modeled as a source". That reason does not match the
  pinned commit: `$_COOKIE` is already in `TAINT_SOURCES`, and the bundled
  `fi/source/*.php` files use `$_GET['page']`. The real gap is the cross-file
  flow.
- **Files to look at:** `sentinel/rules/path_traversal.py` (`_PHP_INCLUDE_TAINT`,
  `_check_path`), `sentinel/taint.py` (`TAINT_SOURCES`, `_propagate_taint`),
  `sentinel/scanner.py` (how `scan_path` builds per-file contexts),
  [tests/test_s2_rules.py](../tests/test_s2_rules.py) (`scan_project`),
  [bench/groundtruth/dvwa.json](../bench/groundtruth/dvwa.json).
- **Fixture and test to add:** Add a two-file PHP fixture (in a temp project for
  `scan_path`): `fi/source/low.php` sets `$file = $_GET['page'];` and
  `fi/index.php` does `require_once ...; include($file);`. Expect one
  `path_traversal` finding. Add a safe counterpart where the source file checks
  an allowlist before the `include`. Keep `require_once` of a constant/static
  file path clean. Test in `tests/test_rules.py` or alongside the multi-file
  tests in `tests/test_s2_rules.py`.

## 3. File-wide allowlist guard suppresses an unrelated `sendFile` sink

- **Difficulty:** Medium
- **What is missing:** `has_allowlist_guard` is a file-wide boolean. Any
  `endsWith('.md')`, `startsWith(`, or allowlist helper anywhere in a file turns
  off path-traversal checks for the whole file. In Juice Shop
  `routes/fileServer.ts`, the extension check
  `param.endsWith('.md') || param.endsWith('.pdf')` inside the nested
  `endsWithAllowlistedFileType` helper sets the flag. That suppresses
  `res.sendFile(path.resolve('ftp/', file))`, where `file = params.file`, even
  though the extension check does not contain the path and `path.resolve` is not
  a containment control.
- **Evidence:** Current run: Juice Shop `8 TP / 0 FP / 1 FN`; FN
  `routes/fileServer.ts` for `path_traversal`. [BENCHMARKS.md](../BENCHMARKS.md)
  section 4 lists the same miss and names the `!file.includes('/')` guard;
  the live file also fails through the `endsWith('.md')` guard heuristic.
  Label: [bench/groundtruth/juice-shop.json](../bench/groundtruth/juice-shop.json).
- **Files to look at:** `sentinel/rules/path_traversal.py` (`PATH_CONTROLS`,
  `_check_path`), `sentinel/taint.py` (`_ALLOWLIST_GUARD`,
  `_scan_allowlist_guard`), [tests/test_rules.py](../tests/test_rules.py)
  (`TestPath`), [tests/test_taint.py](../tests/test_taint.py).
- **Fixture and test to add:** Add a JS fixture where `params.file` passes an
  extension allowlist (`endsWith('.md')`) and then reaches
  `res.sendFile(path.resolve('ftp/', file))`; expect a `path_traversal` finding.
  Add a clean JS fixture that uses `path.basename(req.params.file)` with
  `sendFile(safe, { root: 'ftp/' })`; expect none. Add a guard-scoping test in
  `tests/test_taint.py` that a real allowlist for one sink does not hide a
  different unguarded sink in the same file.

## 4. Deserialization hidden behind a generic helper method

- **Difficulty:** Medium
- **What is missing:** WebGoat `SerializationHelper.fromString(String s)` does
  `Base64.getDecoder().decode(s)`, then `new ObjectInputStream(...)` and
  `readObject()`. The request source is in the caller; the helper file has no
  `@RequestParam`, no `getParameter`, and no tainted variable. The rule needs a
  source in the same file, so it reports nothing.
- **Evidence:** Current run: WebGoat `7 TP / 1 FP / 10 FN`; FN
  `src/main/java/org/owasp/webgoat/lessons/deserialization/SerializationHelper.java`
  for `insecure_deserialization`. [BENCHMARKS.md](../BENCHMARKS.md) section 4
  lists the same miss ("behind a generic helper; the call is legit-shaped").
  Label: [bench/groundtruth/webgoat.json](../bench/groundtruth/webgoat.json).
- **Files to look at:** `sentinel/rules/deserialization.py` (`DESER_SINKS`,
  `_check_deser`), `sentinel/taint.py` (`TAINT_SOURCES`, `JAVA_PARAM_DECL`,
  `_seed_declared_params`), [tests/test_rules.py](../tests/test_rules.py)
  (`TestDeserialization`), [tests/test_s2_rules.py](../tests/test_s2_rules.py)
  (`scan_project`).
- **Fixture and test to add:** Add a Java fixture with a controller method
  `completed(@RequestParam String token)` that calls a helper
  `fromString(String s)` containing `Base64` decode, `new ObjectInputStream`,
  and `readObject()`. Scan as one project and expect
  `insecure_deserialization`. Add a clean counterpart that parses JSON or uses a
  typed safe loader and expect none. Keep a helper that deserializes only a
  constant or test fixture data clean.

## 5. Helper-joined upload filename path traversal

- **Difficulty:** Medium
- **What is missing:** In WebGoat `ProfileUploadBase.execute(MultipartFile file,
  String fullName, String username)`, the sink is
  `new File(uploadDirectory, fullName)`. `fullName` is a plain method parameter
  filled by subclasses from request data, and `uploadDirectory` comes from the
  helper `cleanupAndCreateDirectoryForUser(username)`. SENTINEL does not follow a
  request parameter passed into a helper method, so the file gets `0` findings.
- **Evidence:** Current run: FN
  `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java`
  for `path_traversal`. [BENCHMARKS.md](../BENCHMARKS.md) section 4 lists the
  same miss ("filename joined into a destination path via helper methods").
  Labels for this file and the clean `ProfileUpload*.java` counterparts are in
  [bench/groundtruth/webgoat.json](../bench/groundtruth/webgoat.json).
- **Files to look at:** `sentinel/rules/path_traversal.py` (`PATH_SINKS`,
  `_check_path`), `sentinel/taint.py` (`JAVA_PARAM_DECL`,
  `_seed_declared_params`, `_propagate_taint`),
  [tests/test_rules.py](../tests/test_rules.py) (`TestPath`),
  [bench/groundtruth/webgoat.json](../bench/groundtruth/webgoat.json).
- **Fixture and test to add:** Add a Java fixture where
  `completed(@RequestParam String fullName)` calls
  `execute(file, fullName, username)`, and `execute` runs
  `new File(uploadDirectory, fullName)` then copies bytes. Expect a
  `path_traversal` finding. Add a clean counterpart with canonical-path
  containment (`getCanonicalFile().toPath().startsWith(base)`) and expect none.
  Run as one project with `scan_path` so the call chain is visible.

## 6. Zip-slip path traversal from archive entry names

- **Difficulty:** Medium
- **What is missing:** WebGoat `ProfileZipSlip.processZipUpload` reads a zip
  from an uploaded file, loops over `ZipEntry` values, and writes
  `new File(tmpZipDirectory.toFile(), e.getName())`. The tainted value is the
  archive entry name, not a request parameter expression. `TAINT_SOURCES` has no
  shape for archive entry names, so the sink sees no taint.
- **Evidence:** Current run: FN
  `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java`
  for `path_traversal`. [BENCHMARKS.md](../BENCHMARKS.md) section 4 lists the
  same miss ("zip-slip: entry names extracted from archive entries, not request
  parameters"). Label:
  [bench/groundtruth/webgoat.json](../bench/groundtruth/webgoat.json).
- **Files to look at:** `sentinel/rules/path_traversal.py`,
  `sentinel/taint.py` (`TAINT_SOURCES`), [tests/test_rules.py](../tests/test_rules.py)
  (`TestPath`), [bench/groundtruth/webgoat.json](../bench/groundtruth/webgoat.json).
- **Fixture and test to add:** Add a Java fixture with a `@RequestParam
  MultipartFile` zip upload, `ZipFile` + `ZipEntry.getName()`, and
  `new File(tmpDir, entry.getName())` followed by `Files.copy`. Expect
  `path_traversal`. Add a clean counterpart that checks the canonical target path
  stays under `tmpDir` (or rejects entry names with `..` or absolute paths) and
  expect none. A Python or JS zip fixture is also useful if the source model is
  shared.

## 7. Java SQLi: query built and run across helper methods

- **Difficulty:** Hard
- **What is missing:** In WebGoat introduction and advanced lessons, the
  controller takes request parameters and passes them to a helper such as
  `injectableQuery(accountName)` which builds the SQL string, then executes it
  with `statement.executeQuery(query)` (or passes it to another helper such as
  `executeSqlInjection(connection, query, usedUnion)`).
  `_propagate_taint` works per file assignment and seeds only annotated
  parameters; it does not connect a `@RequestParam` in one method to a plain
  parameter in another method or field.
- **Evidence:** Current run: FN for `sql_injection` in
  `SqlInjectionLesson5a.java`, `SqlInjectionLesson5b.java`,
  `SqlInjectionLesson6a.java`, `SqlInjectionLesson8.java`,
  `SqlInjectionLesson9.java`, and `SqlInjectionLesson10.java` under
  `src/main/java/org/owasp/webgoat/lessons/sqlinjection/`. [BENCHMARKS.md](../BENCHMARKS.md)
  section 4 lists "same multi-hop field-carried taint"; note that the current
  run adds `SqlInjectionLesson9.java` to the miss list. Labels:
  [bench/groundtruth/webgoat.json](../bench/groundtruth/webgoat.json).
  `SqlInjectionLesson5b.java` also puts a concatenated value next to a `?`
  placeholder inside `prepareStatement(queryString, ...)`; the fixture should
  make sure a placeholder alone is not treated as a safe parameterized query.
- **Files to look at:** `sentinel/rules/sqli.py` (`SQL_SINKS`, `_check_sqli`),
  `sentinel/taint.py` (`JAVA_PARAM_DECL`, `_seed_declared_params`,
  `_propagate_taint`), [tests/test_rules.py](../tests/test_rules.py)
  (`TestSqli`), [tests/test_taint.py](../tests/test_taint.py),
  [bench/groundtruth/webgoat.json](../bench/groundtruth/webgoat.json).
- **Fixture and test to add:** Add a Java fixture with
  `@RequestParam String account` calling `injectableQuery(account)`, assigning
  `String query = "SELECT ... '" + account + "'"`, and calling
  `statement.executeQuery(query)` in the helper. Expect `sql_injection`.
  Add a clean counterpart that uses `PreparedStatement` with `?` and bound
  parameters, and a constant-query helper that must stay clean (this guards the
  helpers in `SqlInjectionLesson8`/`9` from new false positives). Add unit tests
  in `TestSqli` and a taint propagation test in `tests/test_taint.py`.

## 8. Spring controller parameter without `@RequestParam` is not a source

- **Difficulty:** Easy
- **What is missing:** WebGoat `SqlInjectionLesson5` has
  `public AttackResult completed(String query)` and calls
  `injectableQuery(query)`, which runs `statement.executeQuery(query)`. Spring
  MVC binds plain method parameters from the request, but `JAVA_PARAM_DECL`
  only treats annotated `@RequestParam`/`@PathVariable`/etc. parameters as
  sources. The file has no source, so it is missed.
- **Evidence:** Current run: FN
  `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5.java`
  for `sql_injection`. [BENCHMARKS.md](../BENCHMARKS.md) section 4 lists it under
  multi-hop field-carried taint. Label:
  [bench/groundtruth/webgoat.json](../bench/groundtruth/webgoat.json).
- **Files to look at:** `sentinel/taint.py` (`TAINT_SOURCES`, `JAVA_PARAM_DECL`,
  `_seed_declared_params`), `sentinel/rules/sqli.py` (`_check_sqli`),
  [tests/test_rules.py](../tests/test_rules.py) (`TestSqli`),
  [tests/test_taint.py](../tests/test_taint.py).
- **Fixture and test to add:** Add a Java fixture with a Spring
  `@PostMapping` method whose plain `String` parameter is concatenated into a
  query and executed; expect `sql_injection`. Add a clean fixture where a plain
  `String` parameter is used as a bound parameter or only logged; expect none.
  Test that typed numeric parameters (`Long id`) and private helper methods on
  the same class are not falsely seeded. Keep the existing `@RequestParam`
  tests green.

## 9. NoSQL injection missed when the request value goes through one temporary

- **Difficulty:** Medium
- **What is missing:** The NoSQL rule fires on `{ email: req.body.email }`
  because the request reference appears directly in the document literal, or on
  an operator key (`$ne`, `$gt`, ...). It has no fallback when the request value
  is assigned to a variable first:
  `const email = req.body.email; db.users.findOne({ email: email })`. The
  variable is tainted, but the document filter branch only checks
  `NOSQL_BODY` or `has_direct_source(lang, n_args)`.
- **Evidence:** Current robustness run: 157 variants, 155 detected, 2 missed.
  The source-indirection technique is `31/32` (`97%`), and the missed variant
  is `source-indirection` on
  [bench/corpus/sql_injection/sqli_js_nosql_05.js](../bench/corpus/sql_injection/sqli_js_nosql_05.js).
  [BENCHMARKS.md](../BENCHMARKS.md) section 5 documents the same miss.
  Reproduce with `python bench/run_robustness.py --out /tmp/robust` and inspect
  the `sql_injection/sqli_js_nosql_05.js` row.
- **Files to look at:** `sentinel/rules/sqli.py` (`NOSQL_SINKS`, `NOSQL_BODY`,
  `_check_sqli`), `sentinel/taint.py` (`_propagate_taint`, `taint_vars_in`),
  [tests/test_rules.py](../tests/test_rules.py) (`TestSqli`),
  [bench/run_robustness.py](../bench/run_robustness.py),
  [bench/corpus/sql_injection/sqli_js_nosql_05.js](../bench/corpus/sql_injection/sqli_js_nosql_05.js).
- **Fixture and test to add:** In `TestSqli`, add
  `test_nosql_request_value_through_temporary` with
  `const email = req.body.email;` and
  `db.users.findOne({ email: email }, (err, user) => {});` and expect a
  finding. Add a clean test where the value is an allowlisted constant or a
  typed/validated string and expect none. The unit test is the regression
  fixture; no corpus change is needed.

## 10. NoSQL injection missed when the request value goes through two chained temporaries

- **Difficulty:** Medium
- **What is missing:** Same root shape as issue 9, but through two chained
  assignments (`const raw = req.body.email; const email = raw;`). The
  source-indirection-2 variant misses for the same reason: no variable-based
  fallback in the NoSQL filter branch, and propagation must keep the taint
  through both hops.
- **Evidence:** Current robustness run: source-indirection-2 is `31/32`
  (`97%`); the missed variant is `source-indirection-2` on
  `bench/corpus/sql_injection/sqli_js_nosql_05.js`. [BENCHMARKS.md](../BENCHMARKS.md)
  section 5 lists both misses. Reproduce with
  `python bench/run_robustness.py --out /tmp/robust`.
- **Files to look at:** `sentinel/rules/sqli.py`, `sentinel/taint.py`,
  [tests/test_rules.py](../tests/test_rules.py) (`TestSqli`),
  [bench/run_robustness.py](../bench/run_robustness.py).
- **Fixture and test to add:** Add
  `test_nosql_request_value_through_two_temporaries` with two assignments and
  expect a finding. Add a clean counterpart with an operator-free constant and
  expect none. Keep issue 9's fixture in the same PR only if both changes share
  one small fix; otherwise land them separately. Good first task for a
  contributor who wants to learn the taint map.

## Notes for the owner (not starter issues)

These came up while verifying the miss data. They are documentation or label
questions, not new detection work:

- **BENCHMARKS.md WebGoat counts differ from the current run.** The document and
  README report WebGoat `8 TP / 1 FP / 9 FN`; the 2026-12-25 run gives
  `7 TP / 1 FP / 10 FN` because
  `sqlinjection/introduction/SqlInjectionLesson9.java` is also missed. The
  aggregate complete-target headline (`57 TP / 0 FP / 5 FN`) is unchanged.
- **The DVWA `sql_injection` miss is attributed to the wrong file in
  BENCHMARKS.md.** Section 4 says `vulnerabilities/sqli/source/low.php`
  (session-carried taint). That file is detected by the current scanner. The
  current `sql_injection` FN is `vulnerabilities/xss_s/source/low.php`, which
  is labeled `sql_injection` in `bench/groundtruth/dvwa.json` even though the
  rule treats escaped-and-quoted values as safe (the documented control). Decide
  whether the label or the documentation is wrong; do not change the control
  without a benchmark decision.
- **WebGoat false positive remains:** `SqlInjectionLesson6b.java` is flagged for
  `hardcoded_secrets` on `String password = "dave"`, as documented in
  BENCHMARKS.md section 4 (lesson content, not a real credential). It is a
  false positive in the current run too.
- **Robustness baseline count:** `results/robustness_results.json` (generated,
  not committed) reports `baseline_detected: 38` while BENCHMARKS.md says 39
  vulnerable files detected before mutation. Check whether one corpus file no
  longer fires before mutation, or update the prose.
