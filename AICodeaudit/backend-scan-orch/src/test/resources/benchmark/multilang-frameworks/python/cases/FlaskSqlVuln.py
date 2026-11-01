"""Flask SQL 注入正例：request.args 拼接进原生 execute。"""
import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.route('/users')
def list_users():
    name = request.args.get('name', '')
    conn = sqlite3.connect('app.db')
    sql = "SELECT * FROM users WHERE name='" + name + "'"
    return str(conn.execute(sql).fetchall())
