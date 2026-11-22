#!/usr/bin/env python3
"""Offline integration checks for generated fixtures and the real worker pipeline."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


DIRECTORY = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "authz_pair_generator", DIRECTORY.parent / "generate-authz-operation-pairs.py")
GENERATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GENERATOR)


class WorkerPreflightTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="authz-worker-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def generate(self, mode):
        subprocess.run(
            [sys.executable, "-B", str(DIRECTORY.parent / "generate-authz-operation-pairs.py"),
             "--mode", mode, "--out", str(self.root)], check=True, capture_output=True, text=True)

    def test_all_24_core_targets_reach_real_pipeline(self):
        self.generate("core")
        report = GENERATOR.verify_worker_projects(self.root)
        self.assertEqual(24, report["summary"]["cases"])
        self.assertEqual(24, report["summary"]["casesWithTargetOperations"])
        self.assertEqual(report, json.loads((self.root / "worker-preflight.json").read_text()))
        for case in report["cases"]:
            with self.subTest(case=case["case"]):
                self.assertTrue(case["targetOperations"])
                self.assertEqual([], case["parseErrors"])
                self.assertTrue(case["routes"])

    def test_guard_select_cannot_substitute_for_target_update(self):
        self.generate("core")
        source = self.root / "H03/vulnerable/app.py"
        source.write_text(source.read_text().replace(
            "session.execute(update(orders)", "session.connection().execute(update(orders)"))
        with self.assertRaisesRegex(AssertionError, "H03/vulnerable"):
            GENERATOR.verify_worker_projects(self.root)

    def test_untyped_session_fails_preflight(self):
        self.generate("core")
        source = self.root / "H01/fixed/app.py"
        source.write_text(source.read_text().replace(
            "session: Annotated[Session, Depends(get_session)]", "session=Depends(get_session)"))
        with self.assertRaisesRegex(AssertionError, "H01/fixed"):
            GENERATOR.verify_worker_projects(self.root)

    def test_orm_remains_outside_operation_support(self):
        self.generate("orm")
        for scenario in GENERATOR.SCENARIOS:
            for variant in ("vulnerable", "fixed"):
                with self.subTest(scenario=scenario, variant=variant):
                    facts = GENERATOR.analyze_fixture(self.root / scenario / variant)
                    self.assertEqual([], facts["parseErrors"])
                    self.assertEqual([], facts["businessRelationFacts"]["operations"])

    def test_audited_sources_do_not_contain_scenario_labels(self):
        for mode in ("orm", "core"):
            self.generate(mode)
            for source in self.root.glob("H*/*/app.py"):
                content = source.read_text()
                with self.subTest(mode=mode, source=source):
                    self.assertNotIn(source.parent.parent.name, content)
                    for label in ("vulnerable", "fixed", "漏洞", "合法对照", "越权"):
                        self.assertNotIn(label, content)


if __name__ == "__main__":
    unittest.main(verbosity=2)
