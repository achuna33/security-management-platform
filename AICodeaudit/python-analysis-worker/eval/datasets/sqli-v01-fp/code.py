# 生成样本 python-generate-datasets@v1|sqli/vuln1/fp|vulnerable
from fastapi import FastAPI
import sqlite3

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()

app = FastAPI()


@app.get('/t')
def t(q: str = None):
    user_input = q
    cursor.execute("SELECT * FROM users WHERE id='" + user_input + "'")
    return {'ok': True}
