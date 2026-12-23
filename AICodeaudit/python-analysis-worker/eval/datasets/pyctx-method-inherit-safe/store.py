import sqlite3

conn = sqlite3.connect('/tmp/users.db')
cursor = conn.cursor()


class BaseRepo:
    def execute(self, sql, params):
        cursor.execute(sql, params)
        return True


class UserRepo(BaseRepo):
    def save(self, name):
        return self.execute('UPDATE users SET name = ?', (name,))
