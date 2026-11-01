"""FastAPI SQL 注入正例：query_params 拼接进原生 execute（f-string 形态）。"""
import sqlite3
from fastapi import FastAPI, Request

app = FastAPI()


@app.get('/users')
def list_users(request: Request):
    name = request.query_params.get('name', '')
    conn = sqlite3.connect('app.db')
    return str(conn.execute(f'SELECT * FROM users WHERE name={name!r}').fetchall())
