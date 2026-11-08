# 生成样本 python-generate-datasets@v1|open-redirect/vuln1/fal|vulnerable
from flask import Flask
from flask import request as req
from flask import redirect

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = req.args.get('id')
    return redirect(user_input)
    return 'ok'
