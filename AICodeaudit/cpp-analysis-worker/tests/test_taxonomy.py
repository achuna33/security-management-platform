# -*- coding: utf-8 -*-
"""source-taxonomy-v1 / confidence-scale-v1 契约一致性闸门。

契约文件是跨语言档位/刻度的唯一权威定义；本测试解析契约并断言 CPP worker 的映射
一致——任一漂移即失败（Python test_taxonomy / Java SourceTaxonomyContractTest 同款闸门）。
"""
import json
import os
import unittest

from src.taint import engine

BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
TAXONOMY = os.path.join(BASE, 'contracts', 'source-taxonomy-v1', 'taxonomy.json')
CONFIDENCE = os.path.join(BASE, 'contracts', 'worker-v1', 'confidence-scale-v1.json')

# CPP 支持的粗档 → 契约 kind 名；CLI_ARG 是方言粗档（契约 categories 有 CLI_ARG 细档、
# kinds 无对应档）→ 映射 UNKNOWN 档保守值 20（与 python worker 注释同源）。
CPP_KIND_TO_CONTRACT = {
    'WEB_REQUEST': 'WEB_REQUEST',
    'FILE_UPLOAD': 'FILE_UPLOAD',
    'CLI_ARG': 'UNKNOWN',
    'UNKNOWN': 'UNKNOWN',
}


class SourceTaxonomyContractCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(TAXONOMY) as f:
            cls.contract = json.load(f)
        cls.kinds = {k['name']: k for k in cls.contract['kinds']}

    def test_base_percent_matches_contract(self):
        for cpp_kind, contract_kind in CPP_KIND_TO_CONTRACT.items():
            expected = self.kinds[contract_kind]['basePercent']
            got = engine.base_percent_for(cpp_kind)
            self.assertEqual(got, expected,
                             '%s(→契约 %s) basePercent=%s 与契约 %s 漂移' % (
                                 cpp_kind, contract_kind, got, expected))

    def test_unknown_kind_falls_back_to_contract_unknown(self):
        self.assertEqual(engine.base_percent_for('not-a-kind'),
                         self.kinds['UNKNOWN']['basePercent'],
                         '未识别档必须回落契约 UNKNOWN 档刻度')

    def test_fine_categories_subset_of_contract(self):
        contract_categories = set(self.contract['categories'])
        used = set(engine.COARSE_SOURCE_KINDS.keys()) | {'CLI_ARG'}
        extra = used - contract_categories
        self.assertFalse(extra, 'engine 细档超出契约 categories: %s' % extra)

    def test_no_assumed_capping_required(self):
        # CPP 无参数回退档（workerSupport 矩阵 assumedCap: n/a）
        self.assertNotIn('ASSUMED_ALL_PARAMS', engine.SOURCE_KIND_BASE_PERCENT,
                         '引入 ASSUMED_ALL_PARAMS 档必须同步实现 verdict 封顶 CANDIDATE（契约 verdictRules.assumedCap）')


class ConfidenceScaleContractCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(CONFIDENCE) as f:
            cls.scale = json.load(f)

    def test_verdict_confidence_matches_contract(self):
        """verdict→confidence 钉死 confidence-scale-v1：PROVEN traced=1.0，CANDIDATE=0.45，SANITIZED/INCONCLUSIVE 同刻度。"""
        static_verdict = self.scale['staticVerdict']
        traced = self.scale['traced']
        self.assertEqual(engine.PROVEN, traced['PROVEN'])
        self.assertEqual(engine.CANDIDATE, static_verdict['CANDIDATE'])
        self.assertEqual(engine.SANITIZED, static_verdict['SANITIZED'])
        self.assertEqual(engine.INCONCLUSIVE, static_verdict['INCONCLUSIVE'])
        self.assertLessEqual(engine.CANDIDATE, traced['CANDIDATE_CAP'])


if __name__ == '__main__':
    unittest.main()
