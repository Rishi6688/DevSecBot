import sqlite3
import unittest

from app import login


class LoginQueryTests(unittest.TestCase):
    def test_login_returns_parameterized_query_and_params(self):
        query, params = login("rishi")

        self.assertEqual(
            query,
            "SELECT * FROM users WHERE username = ?",
        )
        self.assertEqual(params, ("rishi",))

    def test_login_query_executes_with_sqlite_parameter_binding(self):
        connection = sqlite3.connect(":memory:")
        try:
            connection.execute("CREATE TABLE users (username TEXT)")
            connection.execute(
                "INSERT INTO users (username) VALUES (?)",
                ("rishi",),
            )

            query, params = login("rishi")
            cursor = connection.execute(query, params)

            self.assertEqual(cursor.fetchone(), ("rishi",))
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
