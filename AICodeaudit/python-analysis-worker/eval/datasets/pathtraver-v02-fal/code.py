# 生成样本 python-generate-datasets@v1|pathtraver/vuln2/fal|vulnerable
from flask import Flask
from flask import request as req
import os

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = req.args.get('id')
    entries = os.listdir('/data/' + user_input)
    return 'ok'
