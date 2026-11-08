# 生成样本 python-generate-datasets@v1|open-redirect/vuln1/fj|vulnerable
from flask import Flask, request
from flask import redirect

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.get_json().get('id')
    return redirect(user_input)
    return 'ok'
