"""FastAPI 反例：参数化查询 + 整数强转，均不得报 SQL 注入。"""
import sqlite3
from fastapi import FastAPI, Request

app = FastAPI()


@app.get('/users')
def list_users(request: Request):
    uid = request.query_params.get('id', '0')
    conn = sqlite3.connect('app.db')
    if uid.isdigit():
        return str(conn.execute('SELECT * FROM users WHERE id = ?', (int(uid),)).fetchall())
    return 'bad id'


@app.get('/probe')
def probe(request: Request):
    count = int(request.query_params.get('count', '1'))
    return str(count + 1)
