"""Flask 反例：参数化查询 + 整数强转，均不得报 SQL 注入。"""
import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.route('/users')
def list_users():
    uid = request.args.get('id', '0')
    conn = sqlite3.connect('app.db')
    if uid.isdigit():
        return str(conn.execute('SELECT * FROM users WHERE id = ?', (int(uid),)).fetchall())
    return 'bad id'


@app.route('/probe')
def probe():
    count = int(request.args.get('count', '1'))
    return str(count + 1)
