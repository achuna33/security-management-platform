# -*- coding: utf-8 -*-
"""source-taxonomy-v1 契约一致性闸门（TODO-203 契约第二批）。

契约文件 contracts/source-taxonomy-v1/taxonomy.json 是跨语言源档位/basePercent 的
唯一权威定义；本测试解析契约并断言 Python worker 的映射一致——任一漂移即失败
（Java SourceTaxonomyContractTest / Go taxonomy_test.go 同款闸门，六轨对齐）。
"""
import json
import os
import unittest

from src.taint import engine

CONTRACT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        '..', '..', 'contracts', 'source-taxonomy-v1', 'taxonomy.json')

# Python 支持的粗档（workerSupport 矩阵）→ 契约 kind 名；CLI_ARG 是方言粗档
# （契约 categories 有 CLI_ARG 细档、kinds 无对应档）→ 映射 UNKNOWN 档保守值 20。
PY_KIND_TO_CONTRACT = {
    'WEB_REQUEST': 'WEB_REQUEST',
    'FILE_UPLOAD': 'FILE_UPLOAD',
    'CLI_ARG': 'UNKNOWN',  # 方言粗档映射（保守），engine.SOURCE_KIND_BASE_PERCENT 注释同源
    'UNKNOWN': 'UNKNOWN',
}


class SourceTaxonomyContractCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(CONTRACT) as f:
            cls.contract = json.load(f)
        cls.kinds = {k['name']: k for k in cls.contract['kinds']}

    def test_base_percent_matches_contract(self):
        for py_kind, contract_kind in PY_KIND_TO_CONTRACT.items():
            expected = self.kinds[contract_kind]['basePercent']
            got = engine.base_percent_for(py_kind)
            self.assertEqual(got, expected,
                             '%s(→契约 %s) basePercent=%s 与契约 %s 漂移' % (
                                 py_kind, contract_kind, got, expected))

    def test_unknown_kind_falls_back_to_contract_unknown(self):
        self.assertEqual(engine.base_percent_for('not-a-kind'),
                         self.kinds['UNKNOWN']['basePercent'],
                         '未识别档必须回落契约 UNKNOWN 档刻度')

    def test_fine_categories_subset_of_contract(self):
        contract_categories = set(self.contract['categories'])
        # engine 用到的细档（COARSE_SOURCE_KINDS 键 + category 语义）必须是契约 9 类的子集；
        # COOKIE/HTTP_COOKIE 是并存的等价历史名（契约 categories 仅 COOKIE）——语义被
        # WEB_REQUEST 粗档吸收，登记边界不反向扩契约
        legacy_aliases = {'COOKIE', 'HTTP_COOKIE'}
        used = set(engine.COARSE_SOURCE_KINDS.keys()) | {'CLI_ARG'}
        extra = used - contract_categories - legacy_aliases
        self.assertFalse(extra, 'engine 细档超出契约 categories: %s' % extra)
        for alias in legacy_aliases & set(engine.COARSE_SOURCE_KINDS.keys()):
            self.assertEqual(engine.COARSE_SOURCE_KINDS[alias], 'WEB_REQUEST',
                             '%s 历史名必须归并到 WEB_REQUEST 粗档' % alias)

    def test_no_assumed_capping_required(self):
        # Python 无参数回退档（workerSupport 矩阵 assumedCap: n/a）——若未来引入
        # ASSUMED_ALL_PARAMS 档，契约要求 verdict 封顶 CANDIDATE（本断言守护矩阵语义不被静默突破）
        self.assertNotIn('ASSUMED_ALL_PARAMS', engine.SOURCE_KIND_BASE_PERCENT,
                         '引入 ASSUMED_ALL_PARAMS 档必须同步实现 verdict 封顶 CANDIDATE（契约 verdictRules.assumedCap）')


if __name__ == '__main__':
    unittest.main()
