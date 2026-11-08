# 生成样本 python-generate-datasets@v1|ssrf/safe1|safe
from flask import Flask, request
import requests

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    resp = requests.get('https://api.internal.example.com/v1')
    return 'ok'
