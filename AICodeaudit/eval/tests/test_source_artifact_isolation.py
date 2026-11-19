import hashlib
import importlib.util
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace


MODULE_PATH = Path(__file__).resolve().parents[1] / "package-benchmark-artifacts.py"
SPEC = importlib.util.spec_from_file_location("source_artifact_packager", MODULE_PATH)
PACKAGER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGER)


class SourceArtifactIsolationTest(unittest.TestCase):
    def test_authz_cli_creates_only_selected_archives_and_sidecars(self):
        with tempfile.TemporaryDirectory() as directory:
            completed = subprocess.run([sys.executable, str(MODULE_PATH), "--suite", "authz", "--out", directory],
                                       check=True, capture_output=True, text=True)
            self.assertIn("25 例", completed.stdout)
            root = Path(directory)
            self.assertEqual(2, len(list(root.glob("*.zip"))))
            self.assertEqual(2, len(list(root.glob("*.labels.json"))))
            self.assertFalse(list(root.glob("deep-chain-*")))

    def test_existing_go_corpus_has_opaque_paths_separate_packages_and_external_labels(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifact = root / "source.zip"
            labels = root / "oracle.labels.json"
            count = PACKAGER.build_go(artifact, labels)
            oracle = json.loads(labels.read_text(encoding="utf-8"))
            self.assertEqual(8, count)
            self.assertEqual(PACKAGER.PACKAGING_VERSION, oracle["packagingVersion"])
            self.assertEqual(hashlib.sha256(artifact.read_bytes()).hexdigest(), oracle["artifactSha256"])
            with zipfile.ZipFile(artifact) as archive:
                names = archive.namelist()
                self.assertEqual(sorted(names), names)
                self.assertEqual(count + 2, len(names))
                source_names = [name for name in names if name.endswith(".go")]
                self.assertEqual(count, len({Path(name).parent for name in source_names}))
                self.assertEqual(count, len({Path(name).name for name in source_names}))
                for name in source_names:
                    self.assertRegex(name, r"^samples/[0-9a-f]{20}/unit_[0-9a-f]{20}\.go$")
                for name in names:
                    self.assertNotRegex(name.lower(), r"strict|safe|vuln|fixed|labels|expected")
                    self.assertNotIn("realVulnerability", archive.read(name).decode("utf-8"))
                self.assertEqual(set(source_names), {case["file"] for case in oracle["cases"]})
                self.assertEqual(set(source_names), {case["files"][0] for case in oracle["cases"]})
                self.assertNotIn("作为对照", archive.read("README.md").decode("utf-8"))

    def test_existing_file_level_scorer_can_read_sidecar_without_matching_every_case(self):
        score_path = MODULE_PATH.parent / "score-benchmark-project.py"
        score_spec = importlib.util.spec_from_file_location("legacy_file_scorer", score_path)
        scorer = importlib.util.module_from_spec(score_spec)
        score_spec.loader.exec_module(scorer)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            labels = root / "oracle.labels.json"
            PACKAGER.build_go(root / "source.zip", labels)
            oracle = json.loads(labels.read_text(encoding="utf-8"))
            first = next(case for case in oracle["cases"] if case["vulnerable"])
            findings = [{"file": first["file"], "type": "AUTH_BYPASS"}]
            args = SimpleNamespace(base="unused", user="unused", password="unused", project=0,
                                   labels=str(labels), discovery=None)
            output = io.StringIO()
            with patch.object(scorer, "client", return_value="offline"), \
                    patch.object(scorer, "fetch_findings", return_value=findings), contextlib.redirect_stdout(output):
                scorer.run_single_project(args)
            positives = sum(case["vulnerable"] for case in oracle["cases"])
            self.assertIn(f"tp=1 fp=0 fn={positives - 1} tn={len(oracle['cases']) - positives}", output.getvalue())

    def test_truth_and_manifest_order_do_not_change_model_visible_archive_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources = root / "inputs"
            sources.mkdir()
            (sources / "OriginalVuln.go").write_text("package handlers\nfunc Process() {}\n", encoding="utf-8")
            (sources / "OriginalSafe.go").write_text("package handlers\nfunc Process() { return }\n", encoding="utf-8")
            manifest = root / "manifest.json"
            cases = [
                {"file": "OriginalVuln.go", "name": "private-positive", "realVulnerability": True},
                {"file": "OriginalSafe.go", "name": "private-negative", "realVulnerability": False},
            ]
            manifest.write_text(json.dumps({"cases": cases}), encoding="utf-8")
            with patch.object(PACKAGER, "STAT_CASES", sources), patch.object(PACKAGER, "STAT_MANIFEST", manifest):
                PACKAGER.build_go(root / "first.zip", root / "first.labels.json")
                for case in cases:
                    case["realVulnerability"] = not case["realVulnerability"]
                    case["name"] = "PRIVATE_REVERSED_TRUTH"
                manifest.write_text(json.dumps({"cases": list(reversed(cases))}), encoding="utf-8")
                PACKAGER.build_go(root / "second.zip", root / "second.labels.json")
            self.assertEqual((root / "first.zip").read_bytes(), (root / "second.zip").read_bytes())
            with zipfile.ZipFile(root / "second.zip") as archive:
                for name in archive.namelist():
                    self.assertNotIn("PRIVATE_REVERSED_TRUTH", archive.read(name).decode("utf-8"))

    def test_existing_java_corpus_retains_source_names_but_not_labels(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifact = root / "java.zip"
            labels = root / "java.labels.json"
            count = PACKAGER.build_java(artifact, labels)
            oracle = json.loads(labels.read_text(encoding="utf-8"))
            self.assertEqual(25, count)
            self.assertEqual(8, len(oracle["excludedCases"]))
            with zipfile.ZipFile(artifact) as archive:
                self.assertEqual(count + 1, len(archive.namelist()))
                for case in oracle["cases"]:
                    self.assertIn(case["file"], archive.namelist())
                self.assertFalse(any(name.endswith(".json") for name in archive.namelist()))
                self.assertFalse(any(name.endswith(".go") for name in archive.namelist()))

    def test_duplicate_or_label_bearing_members_fail_before_writing_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "source.zip"
            for members in [
                [("handler.go", "package handlers"), ("handler.go", "package handlers")],
                [("handlers_strict.go", "package handlers")],
                [("oracle.labels.json", "{}")],
                [("handler.go", "// vulnerable implementation")],
            ]:
                with self.assertRaises(SystemExit):
                    PACKAGER.write_source_archive(artifact, members)
                self.assertFalse(artifact.exists())


if __name__ == "__main__":
    unittest.main()
