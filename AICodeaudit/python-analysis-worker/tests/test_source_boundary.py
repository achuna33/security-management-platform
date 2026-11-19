import hashlib
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.pipeline import analyze_project
from src.taint.engine import analyze_file


class SourceBoundaryTest(unittest.TestCase):
    def test_unicode_crlf_nested_methods_and_same_line_suffix(self):
        source = '# 中文😀\r\nclass Orders:\r\n    async def load(self):\r\n        return "订单😀"; suffix = 2\r\n'
        encoded = source.encode('utf-8')
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, 'orders.py'), 'wb') as handle:
                handle.write(encoded)
            facts = analyze_project(root, {})
        boundary = next(symbol['sourceBoundary'] for symbol in facts['symbols'] if symbol['name'] == 'Orders.load')
        self.assertEqual(2, boundary['contractVersion'])
        self.assertEqual('python/ast', boundary['parser'])
        self.assertTrue(boundary['parserVersion'])
        self.assertEqual(hashlib.sha256(encoded).hexdigest(), boundary['sourceSha256'])
        selected = encoded[boundary['byteStart']:boundary['byteEndExclusive']].decode('utf-8')
        self.assertEqual('async def load(self):\r\n        return "订单😀"; suffix = 2', selected)

    def test_parse_failure_cannot_emit_method_boundary(self):
        analysis, errors = analyze_file('broken.py', 'def load(:\n    pass')
        self.assertTrue(errors)
        self.assertEqual([], analysis.symbols)

    def test_boundary_includes_all_authorization_decorators_and_multiline_expression(self):
        source = 'class Orders:\n    @(\n        authorize("订单😀")\n    )\n    @tenant_bound\n    async def load(self):\n        return 1\n'
        analysis, errors = analyze_file('orders.py', source)
        self.assertEqual([], errors)
        boundary = analysis.symbols[0]['sourceBoundary']
        selected = source.encode('utf-8')[boundary['byteStart']:boundary['byteEndExclusive']].decode('utf-8')
        self.assertEqual('@(\n        authorize("订单😀")\n    )\n    @tenant_bound\n    async def load(self):\n        return 1', selected)
