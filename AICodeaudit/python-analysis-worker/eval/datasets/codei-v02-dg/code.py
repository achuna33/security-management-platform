# 生成样本 python-generate-datasets@v1|codei/vuln2/dg|vulnerable
from django.http import HttpResponse

def t(request):
    user_input = request.GET.get('id')
    exec(user_input)
    return HttpResponse('ok')
