# 生成样本 python-generate-datasets@v1|ssrf/vuln2/dg|vulnerable
from django.http import HttpResponse
import urllib.request

def t(request):
    user_input = request.GET.get('id')
    resp = urllib.request.urlopen(user_input)
    return HttpResponse('ok')
