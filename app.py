import sqlite3

def login(user_input):
    query = 'SELECT * FROM users WHERE username = ?'
    API_KEY = "AKIAIOSFODNN7EXAMPLE"
    return query, (user_input,)
