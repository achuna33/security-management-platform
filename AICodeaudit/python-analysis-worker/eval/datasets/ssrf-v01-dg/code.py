# 生成样本 python-generate-datasets@v1|ssrf/vuln1/dg|vulnerable
from django.http import HttpResponse
import requests

def t(request):
    user_input = request.GET.get('id')
    resp = requests.get(user_input)
    return HttpResponse('ok')
