def get_user_by_name(cursor, username):
    # Intentionally vulnerable fixture for Semgrep CI validation.
    cursor.execute(
        'SELECT * FROM users WHERE username = ?',
        (username,)
    )
