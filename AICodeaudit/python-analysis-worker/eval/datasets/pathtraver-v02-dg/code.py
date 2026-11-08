# 生成样本 python-generate-datasets@v1|pathtraver/vuln2/dg|vulnerable
from django.http import HttpResponse
import os

def t(request):
    user_input = request.GET.get('id')
    entries = os.listdir('/data/' + user_input)
    return HttpResponse('ok')
