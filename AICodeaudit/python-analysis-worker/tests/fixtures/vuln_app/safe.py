"""fixtures：反例——参数化/强转/sanitizer/SafeLoader 必须全部免报。"""
import hashlib
import os
import subprocess

import requests
import yaml
from flask import Markup, redirect, request, send_file
from werkzeug.utils import secure_filename

from db import raw_query


def safe_list_users():
    name = request.args.get('name')
    sql = 'SELECT * FROM users WHERE name = ?'
    conn = None
    import sqlite3
    conn = sqlite3.connect('/tmp/fixtures.db')
    try:
        return conn.execute(sql, (name,)).fetchall()  # 参数化：模板为常量
    finally:
        conn.close()


def safe_id_lookup():
    user_id = int(request.args.get('id'))  # 强转净化
    return raw_query('SELECT * FROM users WHERE id = %d' % user_id)


def safe_download():
    filename = secure_filename(request.args.get('filename'))  # sanitizer
    return send_file(os.path.join('/var/uploads', filename))


def safe_yaml():
    payload = request.get_data()
    return yaml.load(payload, Loader=yaml.SafeLoader)


def safe_shell():
    host = request.args.get('host')
    return subprocess.run(['ping', '-c', '1', host], capture_output=True)  # 无 shell + 列表参数


def safe_escape():
    who = request.args.get('who')
    return Markup('<h1>hello %s</h1>' % Markup.escape(who))


def safe_checksum(data):
    return hashlib.sha256(data).hexdigest()


def safe_redirect():
    next_url = request.args.get('next', '/')
    allowed = {'/home', '/profile'}
    if next_url in allowed:  # 白名单
        return redirect(next_url)
    return redirect('/home')
