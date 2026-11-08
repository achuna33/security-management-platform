# 生成样本 python-generate-datasets@v1|cmdi/vuln1/dg|vulnerable
from django.http import HttpResponse
import os

def t(request):
    user_input = request.GET.get('id')
    os.system('ping -c 1 ' + user_input)
    return HttpResponse('ok')
