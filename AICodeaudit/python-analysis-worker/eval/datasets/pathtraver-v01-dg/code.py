# 生成样本 python-generate-datasets@v1|pathtraver/vuln1/dg|vulnerable
from django.http import HttpResponse

def t(request):
    user_input = request.GET.get('id')
    content = open('/data/' + user_input).read()
    return HttpResponse('ok')
