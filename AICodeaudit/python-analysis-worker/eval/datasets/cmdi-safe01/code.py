# 生成样本 python-generate-datasets@v1|cmdi/safe1|safe
from flask import Flask, request
import os
import shlex

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    os.system('ping -c 1 ' + shlex.quote(user_input))
    return 'ok'
