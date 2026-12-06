
from pathlib import Path

from patcher import apply_patch


def test_multiple_fixes_are_preserved(tmp_path):
    project_root = tmp_path

    source_dir = project_root / "security-tests"
    source_dir.mkdir()

    source_file = source_dir / "sample.py"

    source_file.write_text(
        "def first():\n"
        "    return 'VULNERABLE_ONE'\n\n"
        "def second():\n"
        "    return 'VULNERABLE_TWO'\n",
        encoding="utf-8"
    )

    first_result = apply_patch(
        str(source_file),
        "VULNERABLE_ONE",
        "FIXED_ONE",
        str(project_root)
    )

    assert first_result["status"] == "awaiting_semgrep_validation"

    second_result = apply_patch(
        str(source_file),
        "VULNERABLE_TWO",
        "FIXED_TWO",
        str(project_root)
    )

    assert second_result["status"] == "awaiting_semgrep_validation"

    patched_file = (
        project_root
        / "patched_project"
        / "security-tests"
        / "sample.py"
    )

    content = patched_file.read_text(encoding="utf-8")

    assert "FIXED_ONE" in content
    assert "FIXED_TWO" in content
    assert "VULNERABLE_ONE" not in content
    assert "VULNERABLE_TWO" not in content


def test_already_patched_fix_is_detected(tmp_path):
    project_root = tmp_path

    source_dir = project_root / "security-tests"
    source_dir.mkdir()

    source_file = source_dir / "sample.py"

    source_file.write_text(
        "def example():\n"
        "    return 'VULNERABLE'\n",
        encoding="utf-8"
    )

    first_result = apply_patch(
        str(source_file),
        "VULNERABLE",
        "FIXED",
        str(project_root)
    )

    assert first_result["status"] == "awaiting_semgrep_validation"

    second_result = apply_patch(
        str(source_file),
        "VULNERABLE",
        "FIXED",
        str(project_root)
    )

    assert second_result["status"] == "already_patched"
