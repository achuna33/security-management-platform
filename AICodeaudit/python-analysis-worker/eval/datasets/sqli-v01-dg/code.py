# 生成样本 python-generate-datasets@v1|sqli/vuln1/dg|vulnerable
from django.http import HttpResponse
import sqlite3

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()

def t(request):
    user_input = request.GET.get('id')
    cursor.execute("SELECT * FROM users WHERE id='" + user_input + "'")
    return HttpResponse('ok')
