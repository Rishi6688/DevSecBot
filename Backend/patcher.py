
import shutil
from pathlib import Path

from .validator import validate_patched_file


def apply_patch(
    original_file: str,
    vulnerable_code: str,
    fixed_code: str,
    project_root: str
):
    source_path = Path(original_file).resolve()
    root_path = Path(project_root).resolve()
    output_root = root_path / "patched_project"

    if not source_path.is_file():
        return {
            "status": "failed",
            "message": "Original file not found."
        }

    if source_path.suffix.lower() != ".py":
        return {
            "status": "failed",
            "message": "Only Python files are supported."
        }

    if not vulnerable_code or not fixed_code:
        return {
            "status": "failed",
            "message": "Vulnerable code or fixed code is missing."
        }

    try:
        relative_path = source_path.relative_to(root_path)

        if "patched_project" in relative_path.parts:
            raise ValueError(
                "Cannot apply a patch to an already patched file."
            )

        project_created = False

        if not output_root.exists():
            ignored = shutil.ignore_patterns(
                ".git",
                ".venv",
                "venv",
                "__pycache__",
                "*.pyc",
                ".env",
                "patched_files",
                "patched_projects",
                "patched_project"
            )

            shutil.copytree(
                root_path,
                output_root,
                ignore=ignored
            )

            project_created = True

        output_path = output_root / relative_path

        if not output_path.is_file():
            raise FileNotFoundError(
                f"Patched file not found: {output_path}"
            )

        previous_content = output_path.read_text(
            encoding="utf-8"
        )

        occurrences = previous_content.count(vulnerable_code)

        # Detect an already-applied fix
        if occurrences == 0:
            if fixed_code in previous_content:
                return {
                    "status": "already_patched",
                    "original_file": str(source_path),
                    "patched_file": str(output_path),
                    "patched_project": str(output_root),
                    "message": (
                        "The requested fix is already present "
                        "in the patched project."
                    )
                }

            if project_created:
                shutil.rmtree(
                    output_root,
                    ignore_errors=True
                )

            return {
                "status": "failed",
                "message": (
                    "The vulnerable code was not found, "
                    "and the requested fixed code is not present."
                )
            }

        if occurrences != 1:
            if project_created:
                shutil.rmtree(
                    output_root,
                    ignore_errors=True
                )

            return {
                "status": "failed",
                "message": (
                    f"Expected exactly one occurrence, "
                    f"but found {occurrences}."
                )
            }

        # Apply the fix while preserving other existing changes
        patched_content = previous_content.replace(
            vulnerable_code,
            fixed_code,
            1
        )

        output_path.write_text(
            patched_content,
            encoding="utf-8"
        )

        validation = validate_patched_file(
            str(output_path)
        )

        if validation["status"] != "passed":
            output_path.write_text(
                previous_content,
                encoding="utf-8"
            )

            if project_created:
                shutil.rmtree(
                    output_root,
                    ignore_errors=True
                )

            return {
                "status": "failed",
                "validation": validation,
                "message": (
                    "Patched file failed local validation. "
                    "Previous content has been restored."
                )
            }

        return {
            "status": "awaiting_semgrep_validation",
            "original_file": str(source_path),
            "patched_file": str(output_path),
            "patched_project": str(output_root),
            "validation": validation,
            "message": (
                "Patch applied successfully. "
                "Existing fixes were preserved. "
                "Full-project Semgrep verification is still required."
            )
        }

    except (OSError, ValueError) as error:
        return {
            "status": "failed",
            "message": str(error)
        }
