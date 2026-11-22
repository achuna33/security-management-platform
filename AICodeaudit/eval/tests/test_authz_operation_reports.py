import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

DIRECTORY = Path(__file__).resolve().parents[1] / "authz-operation-pairs"
sys.path.insert(0, str(DIRECTORY))
sys.path.insert(0, str(DIRECTORY.parent))
from root_cause_eval import score


def script(name):
    spec = importlib.util.spec_from_file_location(name, DIRECTORY / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class OperationReportTest(unittest.TestCase):
    def test_six_empty_runs_retain_denominators_and_control_pairs(self):
        compare = script("compare-builds").compare
        with tempfile.TemporaryDirectory() as directory:
            truth = script("package-pairs").build(directory)
            reports = []
            for i in range(6):
                configuration = {key: "1" * 64 for key in
                                 ("modelFingerprint", "promptDigest", "skillDigest", "toolsetDigest",
                                  "runtimeDigest", "policyDigest", "budgetDigest")}
                runs = dict(schemaVersion="root-cause-runs/2", producerId=str(i),
                            evaluationMode="mock", configuration=configuration, cases=[])
                report = score(truth, runs, artifact_directory=Path(directory) / "artifacts")
                self.assertEqual(48, len(report["authorizationOperationScopes"]))
                reports.append(report)
            result = compare(reports[:3], reports[3:])["strata"]["all"]["candidate"]
            self.assertEqual(22, result["rootRecall"]["denominator"])
            self.assertEqual(26, result["safeFalsePositiveRate"]["denominator"])
            self.assertEqual(24, result["pairSuccess"]["denominator"])
            self.assertEqual([0, 0, 0], result["rootRecall"]["perRun"])
            self.assertEqual([1, 1, 1], result["openRate"]["perRun"])
            with self.assertRaisesRegex(ValueError, "DISTINCT_RUN"):
                compare(reports[:3], reports[:3])

    def test_majority_is_per_case_and_pairs_are_matched_within_each_run(self):
        compare = script("compare-builds")
        self.assertEqual("INCONSISTENT", compare.majority(["HIT", "FAILED", "MISS"]))
        self.assertEqual("HIT", compare.majority(["HIT", "HIT", "MISS"]))
        cases = []
        for hit, safe in [(True, False), (False, True), (True, True)]:
            cases.append({"a": {"outcome": "HIT" if hit else "MISS", "rootDetails": [{"rootId": "r", "matched": hit}]},
                          "b": {"outcome": "SAFE" if safe else "FP", "rootDetails": []}})
        data = compare.summarize(cases, {"a": ("p", "vulnerable", "java", ("r",)), "b": ("p", "fixed", "java", ())})
        self.assertEqual([0, 0, 1], data["pairSuccess"]["perRun"])
        self.assertEqual(0, data["pairSuccess"]["majoritySuccess"])

    def test_shadow_attempts_deduplicate_by_track_window_and_project(self):
        shadow = script("shadow-tracks")
        entry = "a" * 64

        def event(track, plan, time, entries, project=1):
            return shadow.MARKER + json.dumps(dict(track=track, planId=plan, entries=entries, timeMs=time, projectId=project))
        lines = [event("V2", 4, 10, [entry])] * 2 + [event("SCOPE", 5, 11, []), event("SCOPE", 5, 12, [entry]),
                                                     event("SCOPE", 6, 20, []), event("V2", 7, 15, [], project=2)]
        result = shadow.report(lines, 1, 10, 20)["tracks"]
        self.assertEqual(1, result["V2"]["entries"])
        self.assertEqual(2, result["V2"]["attempts"])
        self.assertEqual(0.5, result["SCOPE"]["plansShare"])
        self.assertEqual(1, result["SCOPE"]["attemptsWithoutEntry"])
        self.assertIsNone(shadow.report([], 1, 10, 20)["tracks"]["V2"]["entriesShare"])
