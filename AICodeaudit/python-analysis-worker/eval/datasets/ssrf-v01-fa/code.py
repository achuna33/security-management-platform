# 生成样本 python-generate-datasets@v1|ssrf/vuln1/fa|vulnerable
from flask import Flask, request
import requests

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    resp = requests.get(user_input)
    return 'ok'
