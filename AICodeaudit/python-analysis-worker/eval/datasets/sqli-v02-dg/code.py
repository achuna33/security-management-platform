# 生成样本 python-generate-datasets@v1|sqli/vuln2/dg|vulnerable
from django.http import HttpResponse
from sqlalchemy import text

class _Db(object):
    pass


db = _Db()

def t(request):
    user_input = request.GET.get('id')
    db.execute(text('SELECT * FROM users WHERE id=' + user_input))
    return HttpResponse('ok')
