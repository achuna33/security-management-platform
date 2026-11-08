# 生成样本 python-generate-datasets@v1|pathtraver/safe2|safe
from flask import Flask, request
import os
import os.path

app = Flask(__name__)


@app.route('/t')
def t():
    user_input = request.args.get('id')
    content = open('/data/' + os.path.basename(user_input)).read()
    return 'ok'
