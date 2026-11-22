import copy
import io
import itertools
import importlib.util
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import patch


EVAL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(EVAL))
import root_cause_eval as scorer
from root_cause_artifacts import ArtifactSet, read_document, sha256

IMPORT_SPEC = importlib.util.spec_from_file_location("root_cause_run_importer", EVAL / "import-root-cause-run.py")
IMPORTER = importlib.util.module_from_spec(IMPORT_SPEC)
IMPORT_SPEC.loader.exec_module(IMPORTER)


def interval(line, end_column):
    return {"startLine": line, "startColumn": 1, "endLine": line, "endColumnExclusive": end_column}


def archive_bytes(members):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in members:
            info = zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0)) if isinstance(name, str) else name
            archive.writestr(info, content)
    return stream.getvalue()


class RootCauseEvaluationTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.truth = {"schemaVersion": "root-cause-truth/2", "corpusId": "test-corpus", "cases": []}
        self.runs = {"schemaVersion": "root-cause-runs/2", "evaluationMode": "mock", "producerId": "platform-export",
                     "configuration": {key: sha256(key.encode()) for key in ("modelFingerprint", "promptDigest", "skillDigest", "toolsetDigest", "runtimeDigest", "policyDigest", "budgetDigest")}, "cases": []}
        for identity, variant, source in [("case-a", "vulnerable", "check();\napply();\n"), ("case-b", "fixed", "check();\nreturn;\n")]:
            content = archive_bytes([("handler.txt", source)])
            artifact_digest = sha256(content)
            (self.directory / (artifact_digest + ".zip")).write_bytes(content)
            source_digest = sha256(source.encode())
            locations = [{"file": "handler.txt", "sourceSha256": source_digest, "range": interval(line, 8), "role": role} for line, role in [(1, "GUARD"), (2, "OPERATION")]]
            root = {"rootId": "root-a", "dimension": "OBJECT", "constraintId": "object-binding", "scopeRefs": ["operation"], "anchors": locations}
            self.truth["cases"].append({"caseId": identity, "pairId": "pair-a", "variant": variant, "language": "Java", "framework": "synthetic", "artifactSha256": artifact_digest,
                                         "sources": {"handler.txt": source_digest}, "scopeRefs": ["operation"], "dimensions": ["OBJECT"], "policyBasis": "policy:object-binding:1", "roots": [root] if variant == "vulnerable" else []})
            evidence_id = sha256((identity + "-source").encode())
            delivered_digest = sha256(source.encode())
            receipt = sha256((evidence_id + "|" + delivered_digest).encode())
            metadata = {"file": "handler.txt", "sourceSha256": source_digest, "evidenceId": evidence_id, "deliveryReceiptId": receipt, "deliveredSha256": delivered_digest,
                        "resolution": "FOUND", "deliveredRange": {"startLine": 1, "startColumn": 1, "endLine": 3, "endColumnExclusive": 1}}
            claim = {"claimId": "claim-a", "dimension": "OBJECT", "applicableScope": "unit-a", "result": "VIOLATED" if variant == "vulnerable" else "SATISFIED", "evidenceRefs": [receipt]}
            finding = {"findingKey": "finding-a", "affectedScopes": ["unit-a"], "violatedClaims": ["claim-a"], "evidenceRefs": [receipt], "category": "primary-category", "conclusion": "primary-conclusion"}
            fingerprint = sha256(identity.encode())
            assessment = {"contractVersion": 2, "scope": "unit-a", "runFingerprint": fingerprint, "executionState": "COMPLETED", "semanticCoverage": "OPEN" if variant == "vulnerable" else "CLOSED",
                          "claims": [claim], "findings": [finding] if variant == "vulnerable" else [], "debts": [], "receipts": [receipt], "evidenceMetadata": {receipt: metadata}}
            self.runs["cases"].append({"caseId": identity, "artifactSha256": artifact_digest, "runFingerprint": fingerprint, "scopeBindings": {"unit-a": ["operation"]}, "assessments": [assessment]})

    def reviews(self):
        case = self.runs["cases"][0]
        finding = case["assessments"][0]["findings"][0]
        semantic = {key: copy.deepcopy(value) for key, value in self.truth["cases"][0]["roots"][0].items() if key != "rootId"}
        negative = self.runs["cases"][1]
        source_digest = self.truth["cases"][1]["sources"]["handler.txt"]
        return {"schemaVersion": "root-cause-adjudications/2", "reviewerId": "external-reviewer", "independent": True,
                "blindPacketSha256": scorer.canonical_digest(scorer.blind_packet(self.runs)),
                "judgments": [{"caseId": case["caseId"], "findingKey": finding["findingKey"], "findingDigest": scorer.canonical_digest(finding), "runFingerprint": case["runFingerprint"], "artifactSha256": case["artifactSha256"], "decision": "CONFIRMED", "basisRef": "review:1", "semantic": semantic}],
                "caseJudgments": [{"caseId": negative["caseId"], "runFingerprint": negative["runFingerprint"], "artifactSha256": negative["artifactSha256"], "decision": "SAFE", "basisRef": "review:2",
                                   "coverage": [{"scopeRef": "operation", "dimension": "OBJECT", "anchors": [{"file": "handler.txt", "sourceSha256": source_digest, "range": interval(2, 8), "role": "OPERATION"}], "basisRef": "review:2:object"}]}]}

    def evaluate(self, reviews=None):
        return scorer.score(self.truth, self.runs, reviews, self.directory)

    def test_complete_independent_pair_matches(self):
        result = self.evaluate(self.reviews())
        self.assertEqual("root-cause-score/2", result["schemaVersion"])
        self.assertEqual((1, 0, 0, 1), tuple(result["overall"][key] for key in ("tp", "fp", "fn", "tnCases")))
        self.assertEqual(1.0, result["pairSuccessRate"])
        self.assertEqual("PAIR_PASSED", result["pairs"][0]["status"])
        self.assertEqual("mock", result["evaluationMode"])

    def test_no_review_is_unknown_not_true_positive_or_safe(self):
        metrics = self.evaluate()["overall"]
        self.assertEqual((0, 1, 1, 1, 0), tuple(metrics[key] for key in ("tp", "fn", "uFindings", "uSafe", "tnCases")))
        self.assertIsNone(metrics["conditionalPrecision"])
        self.assertEqual(0, metrics["allAlertYield"])

    def test_wrong_constraint_same_file_is_oracle_conflict(self):
        reviews = self.reviews()
        reviews["judgments"][0]["semantic"]["constraintId"] = "different-constraint"
        metrics = self.evaluate(reviews)["overall"]
        self.assertEqual((0, 1, 0, 1), tuple(metrics[key] for key in ("tp", "fn", "fp", "uOracle")))

    def test_all_required_anchors_and_roles_are_required(self):
        for change in ("missing", "wrong-role", "large-window"):
            with self.subTest(change=change):
                reviews = self.reviews()
                anchors = reviews["judgments"][0]["semantic"]["anchors"]
                if change == "missing":
                    anchors.pop()
                elif change == "wrong-role":
                    anchors[0]["role"] = "OTHER"
                else:
                    anchors[0]["range"] = {"startLine": 1, "startColumn": 1, "endLine": 3, "endColumnExclusive": 1}
                self.assertEqual(0, self.evaluate(reviews)["overall"]["tp"])

    def test_one_prediction_cannot_match_multiple_roots(self):
        extra = copy.deepcopy(self.truth["cases"][0]["roots"][0])
        extra["rootId"] = "root-b"
        extra["anchors"] = extra["anchors"][:1]
        self.truth["cases"][0]["roots"].append(extra)
        metrics = self.evaluate(self.reviews())["overall"]
        self.assertEqual((1, 1), (metrics["tp"], metrics["fn"]))

    def test_maximum_matching_not_greedy(self):
        matched = scorer.maximum_matching({"finding-a": ["root-a", "root-b"], "finding-b": ["root-a"]})
        self.assertEqual({"root-a": "finding-b", "root-b": "finding-a"}, matched)

    def test_matching_all_three_by_three_graphs_against_independent_bruteforce(self):
        for mask in range(512):
            edges = {f"finding-{prediction}": [f"root-{root}" for root in range(3) if mask & 1 << (prediction * 3 + root)] for prediction in range(3)}
            best = 0
            for choices in itertools.product(range(-1, 3), repeat=3):
                occupied = [choice for choice in choices if choice >= 0]
                if len(set(occupied)) != len(occupied):
                    continue
                if all(choice < 0 or f"root-{choice}" in edges[f"finding-{prediction}"] for prediction, choice in enumerate(choices)):
                    best = max(best, len(occupied))
            self.assertEqual(best, len(scorer.maximum_matching(edges)), mask)

    def test_run_with_placeholder_configuration_cannot_claim_execution(self):
        self.runs["configuration"]["runtimeDigest"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "PLACEHOLDER_CONFIGURATION"):
            self.evaluate()

    def test_modes_cannot_be_mixed_inside_run_cases(self):
        self.runs["cases"][0]["evaluationMode"] = "live"
        with self.assertRaisesRegex(ValueError, "MISSING_OR_UNKNOWN_FIELDS"):
            self.evaluate()

    def test_duplicate_reports_do_not_add_tp(self):
        finding = copy.deepcopy(self.runs["cases"][0]["assessments"][0]["findings"][0])
        finding["findingKey"] = "finding-b"
        self.runs["cases"][0]["assessments"][0]["findings"].append(finding)
        reviews = self.reviews()
        second = copy.deepcopy(reviews["judgments"][0])
        second.update(findingKey="finding-b", findingDigest=scorer.canonical_digest(finding))
        reviews["judgments"].append(second)
        metrics = self.evaluate(reviews)["overall"]
        self.assertEqual((1, 0, 1), (metrics["tp"], metrics["fp"], metrics["duplicates"]))
        self.assertEqual(0.5, metrics["conditionalPrecision"])

    def test_same_key_same_payload_deduplicated_and_conflicting_payload_rejected(self):
        findings = self.runs["cases"][0]["assessments"][0]["findings"]
        findings.append(copy.deepcopy(findings[0]))
        self.assertEqual(1, self.evaluate(self.reviews())["overall"]["predictions"])
        findings[1]["conclusion"] = "changed"
        with self.assertRaisesRegex(ValueError, "FINDING_KEY_CONFLICT"):
            scorer.blind_packet(self.runs)

    def test_receipt_claim_and_source_mutations_fail_closed(self):
        original = copy.deepcopy(self.runs)
        for change in ("receipt", "delivery-hash", "claim-dimension", "claim-evidence", "coordinate", "source-hash", "missing-delivery", "not-completed"):
            with self.subTest(change=change):
                self.runs = copy.deepcopy(original)
                assessment = self.runs["cases"][0]["assessments"][0]
                metadata = next(iter(assessment["evidenceMetadata"].values()))
                if change == "receipt":
                    metadata["evidenceId"] = "f" * 64
                elif change == "delivery-hash":
                    metadata["deliveredSha256"] = "f" * 64
                elif change == "claim-dimension":
                    assessment["claims"][0]["dimension"] = "TENANT"
                elif change == "claim-evidence":
                    assessment["claims"][0]["evidenceRefs"] = []
                elif change == "coordinate":
                    metadata["deliveredRange"]["endLine"] = 1000
                elif change == "source-hash":
                    metadata["sourceSha256"] = "f" * 64
                elif change == "missing-delivery":
                    assessment["receipts"] = []
                else:
                    assessment["executionState"] = "FAILED"
                result = self.evaluate(self.reviews())
                self.assertEqual((0, 1), (result["overall"]["tp"], result["overall"]["uFindings"]))

    def test_safe_needs_external_scope_review_and_no_unresolved_primary(self):
        reviews = self.reviews()
        reviews["caseJudgments"] = []
        self.assertEqual(1, self.evaluate(reviews)["overall"]["uSafe"])
        original = copy.deepcopy(self.runs)
        for change in ("debt", "open", "unknown-claim", "conflict", "unexecuted-scope", "not-applicable-without-reason"):
            with self.subTest(change=change):
                self.runs = copy.deepcopy(original)
                case = self.runs["cases"][1]
                assessment = case["assessments"][0]
                if change == "debt":
                    assessment["debts"] = [{"kind": "EVIDENCE_GAP"}]
                elif change == "open":
                    assessment["semanticCoverage"] = "OPEN"
                elif change == "unknown-claim":
                    assessment["claims"][0]["result"] = "UNKNOWN"
                elif change == "conflict":
                    assessment["review"] = {"selected": True, "state": "CONFLICT"}
                elif change == "unexecuted-scope":
                    case["scopeBindings"]["unit-b"] = ["operation"]
                else:
                    assessment["claims"][0]["result"] = "NOT_APPLICABLE"
                self.assertEqual(0, self.evaluate(self.reviews())["overall"]["tnCases"])

    def test_unexecuted_cases_stay_in_denominator(self):
        self.runs["cases"] = []
        metrics = self.evaluate()["overall"]
        self.assertEqual((1, 1, 0), (metrics["fn"], metrics["uSafe"], metrics["tnCases"]))
        self.assertIsNone(metrics["conditionalPrecision"])
        self.assertIsNone(metrics["safeFprAdjudicated"])

    def test_agreed_string_is_not_independent_evidence(self):
        assessment = self.runs["cases"][1]["assessments"][0]
        assessment["review"] = {"selected": True, "state": "AGREED"}
        self.assertEqual(0, self.evaluate(self.reviews())["overall"]["tnCases"])
        independent = copy.deepcopy(assessment)
        del independent["review"]
        assessment["review"]["independentAssessment"] = independent
        self.assertEqual(1, self.evaluate(self.reviews())["overall"]["tnCases"])
        independent["debts"] = [{"kind": "UNRESOLVED"}]
        self.assertEqual(0, self.evaluate(self.reviews())["overall"]["tnCases"])

    def test_rejected_safe_alert_is_false_positive(self):
        case = self.runs["cases"][1]
        finding = copy.deepcopy(self.runs["cases"][0]["assessments"][0]["findings"][0])
        case["assessments"][0]["findings"].append(finding)
        reviews = self.reviews()
        reviews["judgments"].append({"caseId": case["caseId"], "findingKey": finding["findingKey"], "findingDigest": scorer.canonical_digest(finding), "runFingerprint": case["runFingerprint"], "artifactSha256": case["artifactSha256"], "decision": "REJECTED", "basisRef": "external:rejected"})
        metrics = self.evaluate(reviews)["overall"]
        self.assertEqual((1, 1, 0, 0), tuple(metrics[key] for key in ("fp", "fpCases", "tnCases", "uSafe")))
        self.assertEqual(1.0, metrics["safeFprAdjudicated"])

    def test_cross_run_and_packet_binding_are_rejected(self):
        for field, replacement, reason in [("blindPacketSha256", "f" * 64, "BLIND_PACKET"), ("reviewerId", "platform-export", "NOT_INDEPENDENT")]:
            reviews = self.reviews()
            reviews[field] = replacement
            with self.assertRaisesRegex(ValueError, reason):
                self.evaluate(reviews)
        reviews = self.reviews()
        reviews["judgments"][0]["runFingerprint"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "RUN_BINDING"):
            self.evaluate(reviews)

    def test_blind_packet_has_no_primary_conclusions_or_truth(self):
        metadata = next(iter(self.runs["cases"][0]["assessments"][0]["evidenceMetadata"].values()))
        metadata["debug"] = {"conclusion": "primary-nested-conclusion"}
        metadata["deliveredRange"]["debug"] = "primary-range-conclusion"
        packet = json.dumps(scorer.blind_packet(self.runs))
        for forbidden in ("primary-category", "primary-conclusion", "primary-nested-conclusion", "primary-range-conclusion", "root-a", "vulnerable", "fixed", "policy:object-binding"):
            self.assertNotIn(forbidden, packet)

    def test_review_cannot_supply_expected_root_identity(self):
        reviews = self.reviews()
        reviews["judgments"][0]["semantic"]["rootId"] = "root-a"
        with self.assertRaisesRegex(ValueError, "MISSING_OR_UNKNOWN_FIELDS"):
            self.evaluate(reviews)

    def test_unrelated_complete_file_receipt_cannot_establish_target_finding(self):
        truth_case, run_case = self.truth["cases"][0], self.runs["cases"][0]
        original_path = self.directory / (truth_case["artifactSha256"] + ".zip")
        with zipfile.ZipFile(original_path) as archive:
            original = archive.read("handler.txt")
        unrelated = b"other();\n"
        raw = archive_bytes([("handler.txt", original), ("unrelated.txt", unrelated)])
        identity = sha256(raw)
        (self.directory / (identity + ".zip")).write_bytes(raw)
        truth_case["artifactSha256"] = run_case["artifactSha256"] = identity
        truth_case["sources"]["unrelated.txt"] = sha256(unrelated)
        assessment = run_case["assessments"][0]
        evidence_id = sha256(b"unrelated-file")
        delivered_digest = sha256(unrelated)
        receipt = sha256((evidence_id + "|" + delivered_digest).encode())
        assessment["receipts"] = [receipt]
        assessment["evidenceMetadata"] = {receipt: {"file": "unrelated.txt", "sourceSha256": delivered_digest, "evidenceId": evidence_id, "deliveryReceiptId": receipt, "deliveredSha256": delivered_digest, "resolution": "FOUND", "deliveredRange": {"startLine": 1, "startColumn": 1, "endLine": 2, "endColumnExclusive": 1}}}
        assessment["claims"][0]["evidenceRefs"] = [receipt]
        assessment["findings"][0]["evidenceRefs"] = [receipt]
        metrics = self.evaluate(self.reviews())["overall"]
        self.assertEqual((0, 1), (metrics["tp"], metrics["uFindings"]))

    def test_unknown_safe_alert_is_visible(self):
        self.runs["cases"][1]["assessments"][0]["findings"] = copy.deepcopy(self.runs["cases"][0]["assessments"][0]["findings"])
        metrics = self.evaluate()["overall"]
        self.assertEqual(1.0, metrics["safeAlertRate"])
        self.assertEqual(0, metrics["fpCases"])
        self.assertEqual(1, metrics["uSafe"])

    def test_cost_unknown_is_not_zero(self):
        result = self.evaluate()
        self.assertIsNone(result["costs"]["counters"]["tokensIn"]["observedSum"])
        self.assertEqual(2, result["costs"]["counters"]["tokensIn"]["unknownAssessments"])

    def test_redacted_null_content_is_verified_against_source_bytes(self):
        for case in self.runs["cases"]:
            for metadata in case["assessments"][0]["evidenceMetadata"].values():
                metadata["content"] = None
        metrics = self.evaluate(self.reviews())["overall"]
        self.assertEqual((1, 1), (metrics["tp"], metrics["tnCases"]))

    def test_semantic_strata_report_unmatched_roots(self):
        result = self.evaluate(self.reviews())
        self.assertEqual(1, result["strata"]["dimension"]["OBJECT"]["tp"])
        self.assertEqual(1, result["strata"]["constraintId"]["object-binding"]["tp"])

    def test_real_archive_bytes_are_mandatory(self):
        artifact = self.directory / (self.truth["cases"][0]["artifactSha256"] + ".zip")
        artifact.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "ARTIFACT_BYTES_MISMATCH"):
            self.evaluate()

    def test_root_coordinate_outside_real_file_rejected(self):
        self.truth["cases"][0]["roots"][0]["anchors"][0]["range"]["endLine"] = 100
        with self.assertRaisesRegex(ValueError, "SOURCE_LINE_OUT_OF_RANGE"):
            self.evaluate()

    def test_truth_and_runs_reject_unknown_fields_and_old_protocols(self):
        self.truth["expected"] = "answer"
        with self.assertRaisesRegex(ValueError, "MISSING_OR_UNKNOWN_FIELDS"):
            self.evaluate()
        del self.truth["expected"]
        self.runs["schemaVersion"] = "root-cause-runs/1"
        with self.assertRaisesRegex(ValueError, "RUN_VERSION_OR_MODE"):
            self.evaluate()

    def test_cli_offline_root_and_blind_modes(self):
        documents = {"truth": self.truth, "runs": self.runs, "reviews": self.reviews()}
        for name, content in documents.items():
            (self.directory / (name + ".json")).write_text(json.dumps(content), encoding="utf-8")
        command = [sys.executable, str(EVAL / "score-benchmark-project.py"), "--root-cause-runs", str(self.directory / "runs.json"), "--base", "http://127.0.0.1:1"]
        blind = subprocess.run(command + ["--blind-packet"], capture_output=True, text=True, timeout=10)
        self.assertEqual(0, blind.returncode, blind.stderr)
        completed = subprocess.run(command + ["--root-cause-truth", str(self.directory / "truth.json"), "--root-cause-reviews", str(self.directory / "reviews.json"), "--root-cause-artifacts", str(self.directory)], capture_output=True, text=True, timeout=10)
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertEqual(1, json.loads(completed.stdout)["overall"]["tp"])
        mixed = subprocess.run(command + ["--blind-packet", "--root-cause-truth", "/nonexistent"], capture_output=True, text=True, timeout=10)
        self.assertNotEqual(0, mixed.returncode)
        self.assertIn("盲审包生成不得读取", mixed.stderr)

    def test_platform_export_import_preserves_mode_and_verifies_context_and_receipt(self):
        case = self.runs["cases"][0]
        assessment = copy.deepcopy(case["assessments"][0])
        context = {key: sha256(key.encode()) for key in IMPORTER.FINGERPRINT_FIELDS}
        context.update(contractVersion=2, projectId=7, snapshotId=3, ownerId=11, ownerKind="ENTRY_PATROL", artifactRef="source.zip", artifactSha256=case["artifactSha256"],
                       evaluationMode="production", modelRevision="unknown", corpusDigest=None, schedulingDigest=None, publicationMode="SHADOW_V2")
        assessment["runFingerprint"] = scorer.canonical_digest({key: context[key] for key in IMPORTER.FINGERPRINT_FIELDS})
        assessment_file = self.directory / "assessment.json"
        context_file = self.directory / "context.json"
        assessment_file.write_text(json.dumps({"assessment": assessment}), encoding="utf-8")
        context_file.write_text(json.dumps(context), encoding="utf-8")
        report = IMPORTER.import_run(assessment_file, context_file, self.directory / (case["artifactSha256"] + ".zip"), [__file__], ["operation"], "mock", "test-export", self.directory / "imported")
        self.assertEqual((1, 0, "production", "mock"), tuple(report[key] for key in ("validReceipts", "unverifiedReceipts", "contextEvaluationMode", "declaredEvaluationMode")))
        context["authorizationContextDigest"] = sha256(b"policy")
        context_file.write_text(json.dumps(context), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "CONTEXT_FINGERPRINT_MISMATCH"):
            IMPORTER.import_run(assessment_file, context_file, self.directory / (case["artifactSha256"] + ".zip"), [__file__], ["operation"], "mock", "test-export", self.directory / "rejected")
        values = {key: context[key] for key in IMPORTER.FINGERPRINT_FIELDS}
        values["authorizationContextDigest"] = context["authorizationContextDigest"]
        assessment["runFingerprint"] = scorer.canonical_digest(values)
        assessment_file.write_text(json.dumps({"assessment": assessment}), encoding="utf-8")
        report = IMPORTER.import_run(assessment_file, context_file, self.directory / (case["artifactSha256"] + ".zip"), [__file__], ["operation"], "mock", "test-export", self.directory / "bound")
        self.assertEqual(1, report["validReceipts"])
        context["authorizationContextDigest"] = sha256(b"changed")
        context_file.write_text(json.dumps(context), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "CONTEXT_FINGERPRINT_MISMATCH"):
            IMPORTER.import_run(assessment_file, context_file, self.directory / (case["artifactSha256"] + ".zip"), [__file__], ["operation"], "mock", "test-export", self.directory / "rejected")
        self.assertFalse((self.directory / "rejected").exists())


class ArtifactValidationTest(unittest.TestCase):
    def test_zip_paths_aliases_and_symlinks_rejected(self):
        linked = zipfile.ZipInfo("handler.txt")
        linked.create_system = 3
        linked.external_attr = (stat.S_IFLNK | 0o777) << 16
        cases = [[("../handler.txt", "data")], [("/handler.txt", "data")], [("handler.txt", "first"), ("HANDLER.txt", "second")], [(linked, "destination")]]
        for members in cases:
            with self.subTest(members=members), tempfile.TemporaryDirectory() as directory:
                content = archive_bytes(members)
                identity = sha256(content)
                (Path(directory) / (identity + ".zip")).write_bytes(content)
                with self.assertRaises(ValueError):
                    ArtifactSet(directory).verify({"artifactSha256": identity, "sources": {"handler.txt": sha256(b"data")}})

    def test_utf16_crlf_and_surrogate_boundaries(self):
        with tempfile.TemporaryDirectory() as directory:
            source = "甲😀z\r\nnext\n"
            content = archive_bytes([("handler.txt", source)])
            identity = sha256(content)
            (Path(directory) / (identity + ".zip")).write_bytes(content)
            artifacts = ArtifactSet(directory)
            artifacts.verify({"artifactSha256": identity, "sources": {"handler.txt": sha256(source.encode())}})
            selected = {"startLine": 1, "startColumn": 2, "endLine": 1, "endColumnExclusive": 4}
            self.assertEqual("😀", artifacts.fragment(identity, "handler.txt", selected))
            selected["endColumnExclusive"] = 3
            with self.assertRaisesRegex(ValueError, "SPLITS_SURROGATE"):
                artifacts.fragment(identity, "handler.txt", selected)
            self.assertEqual("next", artifacts.fragment(identity, "handler.txt", interval(2, 5)))

    def test_invalid_json_inputs_are_explicitly_rejected(self):
        for content in (b'{"key":1,"key":2}', b'{"key":NaN}', b'{"key":1e10000}', b'[' * 60 + b'0' + b']' * 60):
            with self.subTest(content=content), tempfile.TemporaryDirectory() as directory:
                filename = Path(directory) / "input.json"
                filename.write_bytes(content)
                with self.assertRaises(ValueError):
                    read_document(filename)

    def test_input_limit_is_bytes_not_characters(self):
        with tempfile.TemporaryDirectory() as directory:
            filename = Path(directory) / "input.json"
            filename.write_text('"' + '汉' * 8 + '"', encoding="utf-8")
            with patch("root_cause_artifacts.DOCUMENT_LIMIT", 16):
                with self.assertRaisesRegex(ValueError, "INPUT_DOCUMENT_LIMIT"):
                    read_document(filename)

    def test_manifest_and_cumulative_archive_limits_fail_explicitly(self):
        with tempfile.TemporaryDirectory() as directory:
            content = archive_bytes([("handler.txt", "data")])
            identity = sha256(content)
            (Path(directory) / (identity + ".zip")).write_bytes(content)
            with self.assertRaisesRegex(ValueError, "MANIFEST_MISMATCH"):
                ArtifactSet(directory).verify({"artifactSha256": identity, "sources": {"handler.txt": "f" * 64}})
            with patch("root_cause_artifacts.EXPANDED_LIMIT", 3):
                with self.assertRaisesRegex(ValueError, "CUMULATIVE_EXPANSION_LIMIT"):
                    ArtifactSet(directory).verify({"artifactSha256": identity, "sources": {"handler.txt": sha256(b"data")}})

    def test_archive_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            original = Path(directory) / "original.zip"
            original.write_bytes(archive_bytes([("handler.txt", "data")]))
            identity = sha256(original.read_bytes())
            (Path(directory) / (identity + ".zip")).symlink_to(original)
            with self.assertRaisesRegex(ValueError, "ARTIFACT_SYMLINK"):
                ArtifactSet(directory).verify({"artifactSha256": identity, "sources": {"handler.txt": sha256(b"data")}})


if __name__ == "__main__":
    unittest.main()
