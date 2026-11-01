"""Flask SSRF 正例：request.args URL 直入 requests.get。"""
import requests
from flask import Flask, request

app = Flask(__name__)


@app.route('/fetch')
def fetch_url():
    target = request.args.get('url', '')
    resp = requests.get(target, timeout=5)
    return resp.text
