# pyctx websocket 入口：连接对象消息源 → sink
from fastapi import FastAPI, WebSocket
import sqlite3

app = FastAPI()
conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


@app.websocket('/events')
async def events(websocket: WebSocket):
    await websocket.accept()
    payload = await websocket.receive_text()
    cursor.execute('SELECT * FROM events WHERE tag = ' + payload)
    await websocket.send_text('ok')
