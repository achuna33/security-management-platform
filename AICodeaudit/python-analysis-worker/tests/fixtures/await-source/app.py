from fastapi import FastAPI, Request
import sqlite3

app = FastAPI()
conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


@app.get('/t')
async def t(request: Request):
    raw = (await request.body()).decode()
    cursor.execute('SELECT * FROM t WHERE k=' + raw)
    return {'ok': True}
