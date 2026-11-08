# 生成样本 python-generate-datasets@v1|cmdi/vuln1/fj|vulnerable
from flask import Flask, request
import os

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.get_json().get('id')
    os.system('ping -c 1 ' + user_input)
    return 'ok'
