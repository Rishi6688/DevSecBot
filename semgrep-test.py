import sqlite3

def get_user(username):
    conn = sqlite3.connect("test.db")
    cursor = conn.cursor()

    query = "SELECT * FROM users WHERE username = ?"
    # DevSecBot live test: parameterized SQL prevents SQL injection.
    cursor.execute(query, (username,))

    return cursor.fetchall()