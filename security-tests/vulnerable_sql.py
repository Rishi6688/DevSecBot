import sqlite3

def get_user(username):
    conn = sqlite3.connect("test.db")
    cursor = conn.cursor()

    # Intentionally vulnerable code for security testing
    cursor.execute(
        'SELECT * FROM users WHERE username = ?',
        (username,)
    )
    return cursor.fetchall()
    