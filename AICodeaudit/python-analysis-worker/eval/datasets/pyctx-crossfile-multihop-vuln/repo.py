import sqlite3


def execute_report(query):
    conn = sqlite3.connect('/tmp/orders.db')
    try:
        return conn.execute(query).fetchall()
    finally:
        conn.close()
