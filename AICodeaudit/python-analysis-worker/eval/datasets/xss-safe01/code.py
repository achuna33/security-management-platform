# 生成样本 python-generate-datasets@v1|xss/safe1|safe
from flask import Flask, request
import html
from flask import render_template_string

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    return render_template_string('<h1>' + html.escape(user_input) + '</h1>')
    return 'ok'
