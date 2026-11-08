# 生成样本 python-generate-datasets@v1|websocket/fastapi-ws-safe-int|safe
from fastapi import FastAPI, WebSocket
import sqlite3

app = FastAPI()
conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


@app.websocket('/ws')
async def ws(websocket: WebSocket):
    await websocket.accept()
    data = await websocket.receive_text()
    cursor.execute('SELECT * FROM users WHERE id=%d' % int(data))
    await websocket.send_text('ok')
