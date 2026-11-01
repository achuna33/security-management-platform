"""Django 反例：参数化查询 + 整数强转，均不得报 SQL 注入。"""
import sqlite3
from django.http import HttpResponse


def list_users(request):
    uid = request.GET.get('id', '0')
    conn = sqlite3.connect('app.db')
    if uid.isdigit():
        return HttpResponse(str(conn.execute('SELECT * FROM users WHERE id = ?', (int(uid),)).fetchall()))
    return HttpResponse('bad id')


def probe(request):
    count = int(request.GET.get('count', '1'))
    return HttpResponse(str(count + 1))
