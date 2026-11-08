# 生成样本 python-generate-datasets@v1|xss/safe2|safe
from flask import Flask, request
from flask import render_template_string

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    return render_template_string('<h1>hello</h1>')
    return 'ok'
