

import ast
from pathlib import Path


def extract_vulnerable_code(
    project_root: Path,
    file_path: str,
    start_line: int,
    context_lines: int = 10
):
    """
    Extract source-code context around a Semgrep finding.
    """

    root = project_root.resolve()
    source_path = (root / file_path).resolve()

    if not source_path.is_relative_to(root):
        raise ValueError("Finding path is outside the project.")

    if not source_path.is_file():
        raise FileNotFoundError(
            f"Source file not found: {file_path}"
        )

    if source_path.suffix.lower() != ".py":
        raise ValueError("Only Python files are supported.")

    if "patched_project" in source_path.parts:
        raise ValueError("Cannot analyze an already patched project.")

    lines = source_path.read_text(
        encoding="utf-8"
    ).splitlines()

    if start_line < 1 or start_line > len(lines):
        raise ValueError("Invalid Semgrep line number.")

    first_line = max(0, start_line - 1 - context_lines)
    last_line = min(
        len(lines),
        start_line + context_lines
    )

    return "\n".join(lines[first_line:last_line])


def extract_sql_vulnerable_block(
    project_root: Path,
    file_path: str
):
    """
    Extract the exact SQL f-string assignment and
    corresponding cursor.execute() statement.
    """

    root = project_root.resolve()
    source_path = (root / file_path).resolve()

    if not source_path.is_relative_to(root):
        raise ValueError("File path is outside the project.")

    if not source_path.is_file():
        raise FileNotFoundError(
            f"Source file not found: {file_path}"
        )

    if source_path.suffix.lower() != ".py":
        raise ValueError("Only Python files are supported.")

    source = source_path.read_text(encoding="utf-8")
    lines = source.splitlines()

    tree = ast.parse(source)

    for node in ast.walk(tree):

        if not isinstance(node, ast.Assign):
            continue

        if not isinstance(node.value, ast.JoinedStr):
            continue

        if len(node.targets) != 1:
            continue

        target = node.targets[0]

        if not isinstance(target, ast.Name):
            continue

        query_variable = target.id

        for execute_node in ast.walk(tree):

            if not isinstance(execute_node, ast.Call):
                continue

            if not isinstance(execute_node.func, ast.Attribute):
                continue

            if execute_node.func.attr != "execute":
                continue

            if not isinstance(execute_node.func.value, ast.Name):
                continue

            if execute_node.func.value.id != "cursor":
                continue

            if not execute_node.args:
                continue

            argument = execute_node.args[0]

            if not isinstance(argument, ast.Name):
                continue

            if argument.id != query_variable:
                continue

            start = node.lineno - 1
            end = execute_node.end_lineno

            vulnerable_block = "\n".join(
                lines[start:end]
            )

            return vulnerable_block

    return None

def extract_finding_line(
    project_root: Path,
    file_path: str,
    start_line: int
):
    """
    Extract the exact line reported by Semgrep.
    """

    root = project_root.resolve()
    source_path = (root / file_path).resolve()

    if not source_path.is_relative_to(root):
        raise ValueError("Finding path is outside the project.")

    if not source_path.is_file():
        raise FileNotFoundError(
            f"Source file not found: {file_path}"
        )

    if source_path.suffix.lower() != ".py":
        raise ValueError("Only Python files are supported.")

    if "patched_project" in source_path.parts:
        raise ValueError("Cannot read an already patched project.")

    lines = source_path.read_text(
        encoding="utf-8"
    ).splitlines()

    if start_line < 1 or start_line > len(lines):
        raise ValueError("Invalid Semgrep line number.")

    return lines[start_line - 1]