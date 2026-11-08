# 生成样本 python-generate-datasets@v1|ssrf/safe2|safe
from flask import Flask, request
import urllib.request

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    resp = urllib.request.urlopen('https://api.internal.example.com/v1')
    return 'ok'
