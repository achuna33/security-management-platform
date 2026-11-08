# 生成样本 python-generate-datasets@v1|cmdi/vuln1/fal|vulnerable
from flask import Flask
from flask import request as req
import os

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = req.args.get('id')
    os.system('ping -c 1 ' + user_input)
    return 'ok'
