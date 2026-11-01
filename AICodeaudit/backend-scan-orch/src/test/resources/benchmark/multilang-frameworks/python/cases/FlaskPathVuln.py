"""Flask 路径穿越正例：request.args 拼接路径后 open。"""
import os
from flask import Flask, request, send_file

app = Flask(__name__)


@app.route('/download')
def download_report():
    filename = request.args.get('filename', '')
    path = os.path.join('/data/reports', filename)
    with open(path) as handle:
        return handle.read()
