# 生成样本 python-generate-datasets@v1|deser-pickle/safe2|safe
from flask import Flask, request
import json

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    data = json.loads('{"k": 1}')
    return 'ok'
