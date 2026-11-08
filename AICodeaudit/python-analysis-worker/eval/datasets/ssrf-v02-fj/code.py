# 生成样本 python-generate-datasets@v1|ssrf/vuln2/fj|vulnerable
from flask import Flask, request
import urllib.request

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.get_json().get('id')
    resp = urllib.request.urlopen(user_input)
    return 'ok'
