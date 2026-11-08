# 生成样本 python-generate-datasets@v1|codei/safe2|safe
from flask import Flask, request

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    total = int(user_input)
    return 'ok'
