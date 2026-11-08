# 生成样本 python-generate-datasets@v1|deser-yaml/vuln1/dg|vulnerable
from django.http import HttpResponse
import yaml

def t(request):
    user_input = request.GET.get('id')
    data = yaml.load(user_input)
    return HttpResponse('ok')
