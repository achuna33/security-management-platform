# 生成样本 python-generate-datasets@v1|pathtraver/safe1|safe
from flask import Flask, request

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    content = open('/data/static/known.txt').read()
    return 'ok'
