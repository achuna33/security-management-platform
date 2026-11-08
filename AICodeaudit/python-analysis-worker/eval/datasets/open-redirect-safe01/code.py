# 生成样本 python-generate-datasets@v1|open-redirect/safe1|safe
from flask import Flask, request
from flask import redirect

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    return redirect('/home')
    return 'ok'
