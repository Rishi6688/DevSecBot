import re

def build_path_traversal_fix(code: str):
    """
    Fixes the supported Path Traversal pattern by
    ensuring the resolved path stays inside uploads.
    """

    pattern = re.compile(
        r'(?P<indent>^[ \t]*)file_path\s*=\s*'
        r'os\.path\.join\(["\']uploads["\'],\s*filename\)',
        re.MULTILINE
    )

    match = pattern.search(code)

    if not match:
        return None

    fixed_code = (
        'base_dir = os.path.realpath("uploads")\n'
        'file_path = os.path.realpath(os.path.join(base_dir, filename))\n\n'
        'if os.path.commonpath([base_dir, file_path]) != base_dir:\n'
        '    raise ValueError("Invalid file path")'
    )

    return fixed_code