# 生成样本 python-generate-datasets@v1|cmdi/safe2|safe
from flask import Flask, request
import subprocess

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    subprocess.run(['ls', '-la'])
    return 'ok'
