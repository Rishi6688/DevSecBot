import sqlite3

def login(user_input):
    query = 'SELECT * FROM users WHERE username = ?'
    return query, (user_input,)
