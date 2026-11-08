# 生成样本 python-generate-datasets@v1|deser-yaml/vuln1/fal|vulnerable
from flask import Flask
from flask import request as req
import yaml

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = req.args.get('id')
    data = yaml.load(user_input)
    return 'ok'
