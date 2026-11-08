# 生成样本 python-generate-datasets@v1|websocket/flasksock-safe-param|safe
from flask import Flask
from flask_sock import Sock
import sqlite3

app = Flask(__name__)
sock = Sock(app)
conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


@sock.route('/ws')
def ws(ws):
    data = ws.receive()
    cursor.execute('SELECT * FROM users WHERE name=%s', (data,))
    ws.send('ok')
