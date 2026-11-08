# 生成样本 python-generate-datasets@v1|pathtraver/vuln2/fa|vulnerable
from flask import Flask, request
import os

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    entries = os.listdir('/data/' + user_input)
    return 'ok'
