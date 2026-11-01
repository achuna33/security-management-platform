"""Django SQL 注入正例：request.GET 拼接进原生 execute。"""
import sqlite3
from django.http import HttpResponse


def list_users(request):
    name = request.GET.get('name', '')
    conn = sqlite3.connect('app.db')
    sql = "SELECT * FROM users WHERE name='%s'" % name
    return HttpResponse(str(conn.execute(sql).fetchall()))
