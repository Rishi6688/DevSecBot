from fixers.path_traversal import build_path_traversal_fix

def test_path_traversal_fix_is_generated():
    code = 'file_path = os.path.join("uploads", filename)'

    fixed_code = build_path_traversal_fix(code)

    assert fixed_code is not None
    assert "os.path.realpath" in fixed_code
    assert "os.path.commonpath" in fixed_code
    assert "Invalid file path" in fixed_code

def test_unsupported_pattern_is_rejected():
    code = 'file_path = os.path.join("documents", filename)'

    assert build_path_traversal_fix(code) is None

def test_indentation_is_preserved():
    code = '    file_path = os.path.join("uploads", filename)'

    fixed_code = build_path_traversal_fix(code)

    assert fixed_code is not None
    assert fixed_code.startswith("base_dir = ")