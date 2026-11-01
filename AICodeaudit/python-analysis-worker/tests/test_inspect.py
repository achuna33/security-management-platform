"""Inspect SPI 单测：ast-dump / symbol-at 带内失败语义与定位正确性。"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.inspect import ast_dump, symbol_at  # noqa: E402

SRC = (
    "import os\n"
    "\n"
    "\n"
    "class UserService:\n"
    "    def query(self, uid):\n"
    "        return uid\n"
    "\n"
    "\n"
    "def list_users(request):\n"
    "    name = request.args.get('name')\n"
    "    return name\n"
)


class AstDumpCase(unittest.TestCase):
    def test_dump_contains_nodes_and_attributes(self):
        result = ast_dump('app.py', SRC, 'annotated')
        self.assertFalse(result['parseError'])
        self.assertEqual(result['language'], 'python')
        self.assertEqual(result['parser'], 'python-ast')
        self.assertIn('FunctionDef', result['astText'])
        self.assertIn('lineno', result['astText'])

    def test_syntax_error_is_inline_not_http(self):
        result = ast_dump('broken.py', 'def f(:\n')
        self.assertTrue(result['parseError'])
        self.assertIn('语法错误', result['astText'])

    def test_compact_mode(self):
        result = ast_dump('app.py', SRC, 'compact')
        self.assertFalse(result['parseError'])
        self.assertEqual(result['mode'], 'compact')
        self.assertNotIn('lineno=', result['astText'])

    def test_truncation_flag(self):
        result = ast_dump('big.py', 'x = [%s]\n' % ','.join(str(i) for i in range(200000)))
        self.assertFalse(result['parseError'])
        self.assertTrue(result['truncated'])


class SymbolAtCase(unittest.TestCase):
    def _offset(self, needle, occurrence=0):
        data = SRC.encode('utf-8')
        target = needle.encode('utf-8')
        seen = -1
        while occurrence >= 0:
            seen = data.find(target, seen + 1)
            occurrence -= 1
        return seen

    def test_function_definition_line(self):
        result = symbol_at('app.py', SRC, self._offset('def list_users') + 4)
        self.assertTrue(result['found'])
        self.assertEqual(result['kind'], 'function')
        self.assertEqual(result['name'], 'list_users')
        self.assertEqual(result['declLine'], 9)

    def test_class_definition(self):
        result = symbol_at('app.py', SRC, self._offset('class UserService') + 6)
        self.assertTrue(result['found'])
        self.assertEqual(result['kind'], 'class')
        self.assertEqual(result['name'], 'UserService')
        self.assertEqual(result['declLine'], 4)

    def test_name_reference_inside_function(self):
        # list_users 体内第 10 行的 name 引用 → enclosing function
        result = symbol_at('app.py', SRC, self._offset('name =') + 1)
        self.assertTrue(result['found'])
        self.assertEqual(result['name'], 'name')
        self.assertEqual(result['base'], 'list_users')

    def test_offset_miss_returns_found_false(self):
        result = symbol_at('app.py', SRC, self._offset('import os'))
        self.assertFalse(result['found'])

    def test_syntax_error_is_found_false(self):
        result = symbol_at('broken.py', 'def f(:\n', 0)
        self.assertFalse(result['found'])


if __name__ == '__main__':
    unittest.main()
