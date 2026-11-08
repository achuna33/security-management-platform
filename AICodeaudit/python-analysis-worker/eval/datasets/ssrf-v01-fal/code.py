# 生成样本 python-generate-datasets@v1|ssrf/vuln1/fal|vulnerable
from flask import Flask
from flask import request as req
import requests

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = req.args.get('id')
    resp = requests.get(user_input)
    return 'ok'
