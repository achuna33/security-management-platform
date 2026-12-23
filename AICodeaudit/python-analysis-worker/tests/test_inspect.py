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


class SymbolAtFacadeContractCase(unittest.TestCase):
    """Server 端 Python 跳转门面（PythonSymbolNavigationService）依赖的口径。

    偏移没落在 ast.Name 上时（def / class 关键字、定义名、形参名、obj.attr 的属性段、import 里的名字），
    返回的是「所在行最外层的定义」而不是被点的那个符号；Name 命中时 base 是最外层定义。
    门面据此把这类结果只当「点击位置在定义范围内」的信号，引用一律按名字重新定位。
    这里逐条钉住，worker 侧改动口径时先在这里显式改测试。
    """

    SRC_METHODS = (
        "class A:\n"
        "    def run(self):\n"
        "        return self.helper()\n"
        "    def helper(self):\n"
        "        return 1\n"
        "def run(value):\n"
        "    return value\n"
        "y = run(1)\n"
    )

    def _at(self, needle, occurrence=0):
        data = self.SRC_METHODS.encode('utf-8')
        seen = -1
        for _ in range(occurrence + 1):
            seen = data.find(needle.encode('utf-8'), seen + 1)
        return seen

    def _shape(self, result):
        return {key: result[key] for key in ('found', 'kind', 'name', 'base', 'declLine')}

    def test_attribute_part_returns_outermost_definition(self):
        result = symbol_at('x.py', self.SRC_METHODS, self._at('helper()'))
        self.assertEqual(self._shape(result),
                         {'found': True, 'kind': 'class', 'name': 'A', 'base': None, 'declLine': 1})

    def test_def_keyword_and_definition_name_return_outermost_definition(self):
        # 第 4 行 def helper：最外层覆盖它的定义是类 A（第 1 行），不是 helper 自己
        keyword = symbol_at('x.py', self.SRC_METHODS, self._at('def helper') + 1)
        definition_name = symbol_at('x.py', self.SRC_METHODS, self._at('def helper') + 4)
        for result in (keyword, definition_name):
            self.assertEqual(self._shape(result),
                             {'found': True, 'kind': 'class', 'name': 'A', 'base': None, 'declLine': 1})

    def test_parameter_name_is_not_a_name_node(self):
        # 形参名（ast.arg）不是 Name：同样回落到最外层定义（类 A，而不是它所在的 run）
        result = symbol_at('x.py', self.SRC_METHODS, self._at('self):') + 1)
        self.assertEqual(self._shape(result),
                         {'found': True, 'kind': 'class', 'name': 'A', 'base': None, 'declLine': 1})

    def test_name_inside_method_reports_outermost_class_as_base(self):
        # 方法体内的 Name 引用（这里的 self）：base / declLine 是最外层定义（类），不是所在方法的行
        result = symbol_at('x.py', self.SRC_METHODS, self._at('self.helper()') + 1)
        self.assertEqual(self._shape(result),
                         {'found': True, 'kind': 'reference', 'name': 'self', 'base': 'A', 'declLine': 1})

    def test_module_level_name_is_kind_name_with_own_line(self):
        result = symbol_at('x.py', self.SRC_METHODS, self._at('y = run(1)') + 4)
        self.assertEqual(self._shape(result),
                         {'found': True, 'kind': 'name', 'name': 'run', 'base': None, 'declLine': 8})

    def test_multibyte_text_does_not_shift_byte_offsets(self):
        src = "def run(raw):\n    s = \"订单编号\"  # 中文注释 😀\n    return helper(s)\n"
        result = symbol_at('x.py', src, src.encode('utf-8').decode('utf-8').encode('utf-8')
                           .find(b'helper(s)') + 1)
        self.assertEqual((result['kind'], result['name'], result['base']), ('reference', 'helper', 'run'))


if __name__ == '__main__':
    unittest.main()
