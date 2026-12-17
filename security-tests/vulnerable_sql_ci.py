def get_user_by_name(cursor, username):
    # Intentionally vulnerable fixture for Semgrep CI validation.
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
