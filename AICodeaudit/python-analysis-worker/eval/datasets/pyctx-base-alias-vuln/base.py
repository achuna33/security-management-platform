import sqlite3

cursor = sqlite3.connect('/tmp/users.db').cursor()


class BaseRepo:
    def execute(self, sql):
        cursor.execute(sql)
        return True
