# 生成样本 python-generate-datasets@v1|deser-pickle/safe1|safe
from flask import Flask, request
import json

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    data = json.loads(user_input)
    return 'ok'
