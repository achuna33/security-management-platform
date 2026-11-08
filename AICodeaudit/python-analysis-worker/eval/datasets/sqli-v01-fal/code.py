# 生成样本 python-generate-datasets@v1|sqli/vuln1/fal|vulnerable
from flask import Flask
from flask import request as req
import sqlite3

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = req.args.get('id')
    cursor.execute("SELECT * FROM users WHERE id='" + user_input + "'")
    return 'ok'
