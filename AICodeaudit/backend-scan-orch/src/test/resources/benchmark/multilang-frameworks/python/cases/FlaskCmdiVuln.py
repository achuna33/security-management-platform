"""Flask 命令注入正例：request.form 拼接进 os.popen。"""
import os
from flask import Flask, request

app = Flask(__name__)


@app.route('/ping', methods=['POST'])
def ping_host():
    host = request.form['host']
    return os.popen('ping -c 1 ' + host).read()
