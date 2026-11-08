# 生成样本 python-generate-datasets@v1|cmdi/vuln2/fj|vulnerable
from flask import Flask, request
import subprocess

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.get_json().get('id')
    subprocess.run('ls ' + user_input, shell=True)
    return 'ok'
