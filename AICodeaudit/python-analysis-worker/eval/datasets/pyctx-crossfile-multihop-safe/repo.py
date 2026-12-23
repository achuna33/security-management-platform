import sqlite3


def execute_report(query, params):
    conn = sqlite3.connect('/tmp/orders.db')
    try:
        return conn.execute(query, params).fetchall()
    finally:
        conn.close()
