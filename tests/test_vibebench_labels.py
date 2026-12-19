"""vibebench labels: validate every label file against the JSON Schema and check coverage.

Standard library only. The schema validator below implements the subset of JSON
Schema draft 2020-12 used by bench/vibe/labels/schema.json.
"""

import json
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
VIBE = REPO / "bench" / "vibe"
LABELS = VIBE / "labels"


def _resolve(ref: str, root: dict) -> dict:
    node = root
    for part in ref.lstrip("#/").split("/"):
        node = node[part]
    return node


def validate(instance, schema: dict, root: dict, path: str = "$") -> list[str]:
    """Return a list of validation errors (empty means valid)."""
    if "$ref" in schema:
        return validate(instance, _resolve(schema["$ref"], root), root, path)
    errors: list[str] = []

    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {instance!r}")
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: {instance!r} not in enum {schema['enum']!r}")

    types = schema.get("type")
    if types is not None:
        if isinstance(types, str):
            types = [types]
        ok = False
        for t in types:
            if t == "object" and isinstance(instance, dict):
                ok = True
            elif t == "array" and isinstance(instance, list):
                ok = True
            elif t == "string" and isinstance(instance, str):
                ok = True
            elif t == "integer" and isinstance(instance, int) and not isinstance(instance, bool):
                ok = True
            elif t == "boolean" and isinstance(instance, bool):
                ok = True
            elif t == "null" and instance is None:
                ok = True
        if not ok:
            errors.append(f"{path}: expected type {types}, got {type(instance).__name__}")
            return errors

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: shorter than minLength {schema['minLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errors.append(f"{path}: {instance!r} does not match {schema['pattern']!r}")
    if isinstance(instance, int) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: {instance} < minimum {schema['minimum']}")
    if isinstance(instance, list):
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(f"{path}: more than maxItems {schema['maxItems']}")
        if "items" in schema:
            for i, item in enumerate(instance):
                errors += validate(item, schema["items"], root, f"{path}[{i}]")
    if isinstance(instance, dict):
        for req in schema.get("required", []):
            if req not in instance:
                errors.append(f"{path}: missing required property {req!r}")
        props = schema.get("properties", {})
        for key, value in instance.items():
            if key in props:
                errors += validate(value, props[key], root, f"{path}.{key}")
            elif schema.get("additionalProperties") is False:
                errors.append(f"{path}: unexpected property {key!r}")

    for sub in schema.get("allOf", []):
        errors += validate(instance, sub, root, path)
    if "if" in schema and not validate(instance, schema["if"], root, path):
        if "then" in schema:
            errors += validate(instance, schema["then"], root, path)
    return errors


class VibebenchLabels(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads((LABELS / "schema.json").read_text(encoding="utf-8"))
        cls.fixtures = json.loads((LABELS / "fixtures.json").read_text(encoding="utf-8"))
        cls.classes = [c["id"] for c in json.loads((VIBE / "classes.json").read_text())["classes"]]

    def _label_files(self) -> list[Path]:
        return [p for p in sorted(LABELS.glob("*.json")) if p.name != "schema.json"]

    def test_all_label_files_validate_against_schema(self):
        files = self._label_files()
        self.assertGreaterEqual(len(files), 1 + 8 * 3)
        for path in files:
            with self.subTest(path=path.name):
                data = json.loads(path.read_text(encoding="utf-8"))
                errors = validate(data, self.schema, self.schema)
                self.assertEqual([], errors, f"{path.name}: {errors}")

    def test_every_fixture_file_has_exactly_one_label_entry(self):
        fixture_files = {
            p.relative_to(REPO).as_posix(): p
            for p in (VIBE / "fixtures").glob("*/*")
            if p.is_file()
        }
        labeled = [e["file"] for e in self.fixtures["labels"]]
        self.assertEqual(len(labeled), len(set(labeled)), "duplicate label entries")
        self.assertEqual(sorted(fixture_files), sorted(labeled),
                         "every fixture file needs one label entry and no entry may point at a missing file")
        for entry in self.fixtures["labels"]:
            with self.subTest(file=entry["file"]):
                lines = fixture_files[entry["file"]].read_text(encoding="utf-8").splitlines()
                self.assertGreaterEqual(len(lines), 5)
                self.assertLessEqual(len(lines), 60)
                if entry["expected_classes"]:
                    self.assertIn(entry["line"], range(1, len(lines) + 1))
                else:
                    self.assertIsNone(entry["line"])

    def test_each_class_has_three_vulnerable_and_two_clean_fixtures(self):
        for cls in self.classes:
            vuln = [e for e in self.fixtures["labels"]
                    if e["expected_classes"] == [cls]]
            clean = [e for e in self.fixtures["labels"]
                     if not e["expected_classes"] and f"/{cls}/" in e["file"]]
            with self.subTest(cls=cls):
                self.assertGreaterEqual(len(vuln), 3)
                self.assertGreaterEqual(len(clean), 2)

    def test_apps_have_two_independent_label_sets_and_an_agreed_set(self):
        for i in range(1, 9):
            app = f"app-{i:02d}"
            for suffix, labeler in (("A", "A"), ("B", "B"), ("", "AB")):
                path = LABELS / (f"{app}.{suffix}.json" if suffix else f"{app}.json")
                with self.subTest(path=path.name):
                    self.assertTrue(path.exists(), f"missing {path.name}")
                    data = json.loads(path.read_text(encoding="utf-8"))
                    self.assertEqual("app", data["kind"])
                    self.assertEqual(app, data["app"])
                    self.assertEqual(labeler, data["labeler"])
                    self.assertFalse(data["certified"])
            agreed = json.loads((LABELS / f"{app}.json").read_text(encoding="utf-8"))
            for entry in agreed["labels"]:
                self.assertTrue((REPO / entry["file"]).exists(), entry["file"])

    def test_certified_is_false_everywhere(self):
        for path in self._label_files():
            data = json.loads(path.read_text(encoding="utf-8"))
            with self.subTest(path=path.name):
                self.assertIs(False, data["certified"])

    def test_every_fake_secret_contains_FAKE(self):
        # Provider-shaped strings must never appear unless the value carries FAKE.
        patterns = [
            ("openai-like key", re.compile(r"\bsk-[A-Za-z0-9]{20,}")),
            ("stripe live key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}")),
            ("aws access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
            ("github token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}")),
            ("pem private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
            ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}")),
        ]
        for p in list((VIBE / "fixtures").rglob("*")) + list((VIBE / "apps").rglob("*")):
            if not p.is_file() or p.suffix not in (".ts", ".tsx", ".sql", ".json"):
                continue
            for lineno, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
                for label, pat in patterns:
                    if pat.search(line):
                        with self.subTest(file=str(p.relative_to(REPO)), line=lineno, pattern=label):
                            self.assertIn("FAKE", line, f"secret-shaped value without FAKE: {line.strip()}")

    def test_fake_secret_literals_carry_FAKE(self):
        fake = re.compile(r"FAKE-[A-Za-z0-9-]+")
        found = 0
        for p in (VIBE / "fixtures").rglob("*"):
            if p.is_file():
                found += len(fake.findall(p.read_text(encoding="utf-8")))
        self.assertGreater(found, 0, "fixtures must show FAKE-... secret values")


if __name__ == "__main__":
    unittest.main()
