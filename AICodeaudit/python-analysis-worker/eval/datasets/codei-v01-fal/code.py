# 生成样本 python-generate-datasets@v1|codei/vuln1/fal|vulnerable
from flask import Flask
from flask import request as req

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = req.args.get('id')
    result = eval(user_input)
    return 'ok'
