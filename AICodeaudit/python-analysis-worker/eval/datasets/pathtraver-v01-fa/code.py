# 生成样本 python-generate-datasets@v1|pathtraver/vuln1/fa|vulnerable
from flask import Flask, request

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    content = open('/data/' + user_input).read()
    return 'ok'
