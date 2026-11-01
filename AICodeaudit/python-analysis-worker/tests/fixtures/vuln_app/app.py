"""fixtures：Flask 漏洞样例（每条规则正例，含同文件污点传播与过程间链）。"""
import os
import pickle
import subprocess

import requests
from flask import Flask, Markup, redirect, render_template_string, request, send_file

import db

app = Flask(__name__)


@app.route('/users')
def list_users():
    name = request.args.get('name')
    sql = "SELECT * FROM users WHERE name='" + name + "'"
    rows = db.raw_query(sql)
    return str(rows)


@app.route('/users/search')
def search_users():
    keyword = request.values['q']
    sql = "SELECT * FROM users WHERE name LIKE '%%%s%%'" % keyword
    return str(db.raw_query(sql))


@app.route('/ping', methods=['POST'])
def ping_host():
    host = request.form['host']
    output = os.popen('ping -c 1 ' + host).read()
    return output


@app.route('/exec')
def run_expr():
    expr = request.args.get('expr')
    return str(eval(expr))


@app.route('/download')
def download_report():
    filename = request.args.get('filename')
    path = os.path.join('/data/reports', filename)
    with open(path) as handle:
        return handle.read()


@app.route('/fetch')
def fetch_url():
    target = request.args.get('url')
    resp = requests.get(target, timeout=5)
    return resp.text


@app.route('/greet')
def greet():
    who = request.args.get('who', '')
    return Markup('<h1>hello ' + who + '</h1>')


@app.route('/redirect')
def do_redirect():
    next_url = request.args.get('next')
    return redirect(next_url)


@app.route('/import', methods=['POST'])
def import_data():
    blob = request.get_data()
    session = pickle.loads(blob)
    return str(session)


@app.route('/legacy')
def legacy_view():
    template = '<p>%s</p>' % request.args.get('content')
    return render_template_string(template)


@app.route('/attachment')
def attachment():
    name = request.args['name']
    return send_file('/var/uploads/' + name)


def _shell_probe(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True)


@app.route('/probe')
def probe():
    target = request.args.get('target')
    return _shell_probe('nslookup ' + target).stdout.decode()


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
