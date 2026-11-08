# 生成样本 python-generate-datasets@v1|cmdi/vuln2/dg|vulnerable
from django.http import HttpResponse
import subprocess

def t(request):
    user_input = request.GET.get('id')
    subprocess.run('ls ' + user_input, shell=True)
    return HttpResponse('ok')
