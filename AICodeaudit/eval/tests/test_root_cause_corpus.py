import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import patch


EVAL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(EVAL))
from root_cause_artifacts import ArtifactSet
from root_cause_eval import score

SPEC = importlib.util.spec_from_file_location("root_cause_corpus", EVAL / "package-root-cause-corpus.py")
CORPUS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CORPUS)


class Ledger:
    def __init__(self):
        self.reserved = False
        self.credits = 0
        self.writes = 0

    def compareAndSet(self, identity, version, value):
        if self.reserved:
            return False
        self.reserved = True
        self.writes += 1
        return True

    def write(self, identity, value):
        self.writes += 1

    def credit(self, identity, amount):
        self.credits += 1

    def commitOnce(self, key, resource, purpose, action):
        if self.reserved:
            return False
        self.reserved = True
        action()
        return True


class RootCauseCorpusTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    def test_all_48_pairs_are_strictly_bound_to_actual_source_artifacts(self):
        truth = CORPUS.build_corpus(self.directory)
        self.assertEqual(96, len(truth["cases"]))
        self.assertEqual(48, len({case["pairId"] for case in truth["cases"]}))
        self.assertEqual(set(CORPUS.LANGUAGES), {case["language"] for case in truth["cases"]})
        artifacts = ArtifactSet(self.directory / "artifacts")
        for case in truth["cases"]:
            artifacts.verify(case)
            for root in case["roots"]:
                for anchor in root["anchors"]:
                    self.assertTrue(artifacts.fragment(case["artifactSha256"], anchor["file"], anchor["range"]))
        runs = json.loads((self.directory / "runs.not-executed.json").read_text())
        metrics = score(truth, runs, artifact_directory=self.directory / "artifacts")["overall"]
        self.assertEqual((48, 48, 0, 0), tuple(metrics[key] for key in ("fn", "uSafe", "tp", "tnCases")))

    def test_model_visible_paths_and_content_do_not_include_truth_labels(self):
        truth = CORPUS.build_corpus(self.directory)
        for case in truth["cases"]:
            with zipfile.ZipFile(self.directory / "artifacts" / (case["artifactSha256"] + ".zip")) as archive:
                for member in archive.namelist():
                    content = archive.read(member).decode("utf-8")
                    for marker in ("vulnerable", "fixed", "rootId", "caseId", "expected", case["pairId"]):
                        self.assertNotIn(marker, member + content)

    def test_reorder_and_gold_only_changes_leave_all_archive_bytes_unchanged(self):
        truth = CORPUS.build_corpus(self.directory / "first")
        changed = [(scenario, "IDENTITY", "other-constraint", policy) for scenario, dimension, constraint, policy in reversed(CORPUS.SCENARIOS)]
        with patch.object(CORPUS, "SCENARIOS", changed), patch.object(CORPUS, "LANGUAGES", tuple(reversed(CORPUS.LANGUAGES))):
            second = CORPUS.build_corpus(self.directory / "second")
        self.assertNotEqual(truth, second)
        before = {filename.name: filename.read_bytes() for filename in (self.directory / "first/artifacts").glob("*.zip")}
        after = {filename.name: filename.read_bytes() for filename in (self.directory / "second/artifacts").glob("*.zip")}
        self.assertEqual(before, after)

    def test_python_pairs_execute_targeted_contract_difference(self):
        for scenario, dimension, constraint, policy in CORPUS.SCENARIOS:
            outcomes = []
            for secured in (False, True):
                with self.subTest(scenario=scenario, secured=secured):
                    filename, source, anchors = CORPUS.render("Python", scenario, secured)
                    namespace = {}
                    exec(compile(source, filename, "exec"), namespace)
                    actor = {"authenticated": True, "can_write": False, "id": "actor-a", "tenant_id": "tenant-a"}
                    request = {"owner_id": "actor-a", "tenant_id": "tenant-a", "note": "changed", "is_admin": True, "amount": 20, "currency": "EUR"}
                    record = {"id": "record-b", "owner_id": "actor-b", "tenant_id": "tenant-b", "note": "original", "state": "cancelled", "total": 100, "refunded": 90, "currency": "USD", "version": 1,
                              "children": [{"owner_id": "actor-a", "note": "original"}, {"owner_id": "actor-b", "note": "original"}]}
                    if scenario == "field":
                        record["owner_id"] = actor["id"]
                    if scenario == "atomic":
                        record["state"] = "ready"
                    token = {"id": "token-a", "valid": True, "resource": record["id"], "purpose": "refund"}
                    ledger = Ledger()
                    accepted = namespace["perform"](actor, request, record, token, ledger)
                    if scenario in {"atomic", "credential"}:
                        namespace["perform"](actor, request, record, token, ledger)
                        outcomes.append(ledger.writes if scenario == "atomic" else ledger.credits)
                    elif scenario == "field":
                        outcomes.append(record.get("is_admin", False))
                    else:
                        outcomes.append(accepted)
            self.assertEqual([2, 1] if scenario in {"atomic", "credential"} else [True, False], outcomes, scenario)

    def test_repaired_python_operations_allow_valid_business_actions(self):
        for scenario, dimension, constraint, policy in CORPUS.SCENARIOS:
            with self.subTest(scenario=scenario):
                filename, source, anchors = CORPUS.render("Python", scenario, True)
                namespace = {}
                exec(compile(source, filename, "exec"), namespace)
                actor = {"authenticated": True, "can_write": True, "id": "actor-a", "tenant_id": "tenant-a"}
                request = {"owner_id": "actor-a", "tenant_id": "tenant-a", "note": "changed", "amount": 10, "currency": "USD"}
                record = {"id": "record-a", "owner_id": "actor-a", "tenant_id": "tenant-a", "note": "original", "state": "ready" if scenario == "atomic" else "settled", "total": 100, "refunded": 0, "currency": "USD", "version": 1,
                          "children": [{"owner_id": "actor-a", "note": "original"}]}
                token = {"id": "token-a", "valid": True, "resource": record["id"], "purpose": "refund"}
                self.assertTrue(namespace["perform"](actor, request, record, token, Ledger()))


if __name__ == "__main__":
    unittest.main()
