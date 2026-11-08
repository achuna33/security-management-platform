# 生成样本 python-generate-datasets@v1|ssrf/vuln2/fal|vulnerable
from flask import Flask
from flask import request as req
import urllib.request

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = req.args.get('id')
    resp = urllib.request.urlopen(user_input)
    return 'ok'
