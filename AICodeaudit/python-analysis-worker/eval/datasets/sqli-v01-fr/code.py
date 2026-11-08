# 生成样本 python-generate-datasets@v1|sqli/vuln1/fr|vulnerable
from fastapi import FastAPI, Request
import sqlite3

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()

app = FastAPI()


@app.get('/t')
def t(request: Request):
    user_input = request.query_params.get('id')
    cursor.execute("SELECT * FROM users WHERE id='" + user_input + "'")
    return {'ok': True}
