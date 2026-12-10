"""Validation of the Python tools that users write for the team's AI agents."""
import ast


def validate_tool_code(code: str) -> list[str]:
    """Return the problems found in a tool's code (empty list = valid)."""
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return [f"syntax error line {exc.lineno}: {exc.msg}"]
    errors = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            # define the function to catch errors in its signature (default values, decorators)
            try:
                namespace: dict = {}
                exec(compile(ast.Module(body=[node], type_ignores=[]), "<tool>", "exec"), namespace)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{node.name}: {exc}")
    if not any(isinstance(n, ast.FunctionDef) for n in tree.body):
        errors.append("a tool must define at least one function")
    return errors
