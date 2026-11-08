# 生成样本 python-generate-datasets@v1|deser-pickle/vuln1/fa|vulnerable
from flask import Flask, request
import pickle

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    data = pickle.loads(user_input)
    return 'ok'
