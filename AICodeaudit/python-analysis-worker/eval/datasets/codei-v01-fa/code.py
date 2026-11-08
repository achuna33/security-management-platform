# 生成样本 python-generate-datasets@v1|codei/vuln1/fa|vulnerable
from flask import Flask, request

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    result = eval(user_input)
    return 'ok'
