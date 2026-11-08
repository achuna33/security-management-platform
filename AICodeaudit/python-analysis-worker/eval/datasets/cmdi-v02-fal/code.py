# 生成样本 python-generate-datasets@v1|cmdi/vuln2/fal|vulnerable
from flask import Flask
from flask import request as req
import subprocess

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = req.args.get('id')
    subprocess.run('ls ' + user_input, shell=True)
    return 'ok'
