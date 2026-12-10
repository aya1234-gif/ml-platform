import unittest

from api.agent_tools.validate import validate_tool_code


class ToolValidation(unittest.TestCase):
    def test_valid_tool(self):
        self.assertEqual(validate_tool_code("def add(a, b):\n    return a + b\n"), [])

    def test_syntax_error_is_reported(self):
        self.assertIn("syntax error", validate_tool_code("def add(a, b)\n    return a\n")[0])

    def test_tool_needs_a_function(self):
        self.assertEqual(validate_tool_code("x = 1\n"), ["a tool must define at least one function"])

    def test_bad_default_value_is_reported(self):
        self.assertTrue(validate_tool_code("def f(a=undefined_name):\n    return a\n")[0].startswith("f:"))
