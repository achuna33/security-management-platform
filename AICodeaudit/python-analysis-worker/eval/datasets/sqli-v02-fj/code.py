# 生成样本 python-generate-datasets@v1|sqli/vuln2/fj|vulnerable
from flask import Flask, request
from sqlalchemy import text

class _Db(object):
    pass


db = _Db()

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.get_json().get('id')
    db.execute(text('SELECT * FROM users WHERE id=' + user_input))
    return 'ok'
