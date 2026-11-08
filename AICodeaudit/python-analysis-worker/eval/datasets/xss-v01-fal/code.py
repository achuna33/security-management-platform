# 生成样本 python-generate-datasets@v1|xss/vuln1/fal|vulnerable
from flask import Flask
from flask import request as req
from flask import render_template_string

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = req.args.get('id')
    return render_template_string('<h1>' + user_input + '</h1>')
    return 'ok'
