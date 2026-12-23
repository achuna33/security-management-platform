# pyctx 嵌套函数 safe：嵌套函数内参数化查询
import sqlite3

from flask import request

conn = sqlite3.connect('/tmp/orders.db')


def handler():
    def run(query, params):
        return conn.execute(query, params)

    return run('SELECT * FROM orders WHERE buyer = ?', (request.args.get('buyer'),))
