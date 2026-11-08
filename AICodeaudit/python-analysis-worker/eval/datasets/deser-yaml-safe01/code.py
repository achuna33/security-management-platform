# 生成样本 python-generate-datasets@v1|deser-yaml/safe1|safe
from flask import Flask, request
import yaml

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    data = yaml.load(user_input, Loader=yaml.SafeLoader)
    return 'ok'
