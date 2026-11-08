# 生成样本 python-generate-datasets@v1|deser-yaml/vuln1/fj|vulnerable
from flask import Flask, request
import yaml

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.get_json().get('id')
    data = yaml.load(user_input)
    return 'ok'
