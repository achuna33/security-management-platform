# pyctx 嵌套函数 vuln：闭包变量在 def 之后才被赋成请求值，随后调用嵌套函数
import sqlite3

from flask import request

conn = sqlite3.connect('/tmp/orders.db')


def handler():
    def run():
        return conn.execute("SELECT * FROM orders WHERE buyer = '" + name + "'")

    name = request.args.get('buyer')
    return run()
