# 生成样本 python-generate-datasets@v1|deser-pickle/vuln1/fal|vulnerable
from flask import Flask
from flask import request as req
import pickle

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = req.args.get('id')
    data = pickle.loads(user_input)
    return 'ok'
