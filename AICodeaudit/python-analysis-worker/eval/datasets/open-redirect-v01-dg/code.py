# 生成样本 python-generate-datasets@v1|open-redirect/vuln1/dg|vulnerable
from django.http import HttpResponse
from django.shortcuts import redirect

def t(request):
    user_input = request.GET.get('id')
    return redirect(user_input)
    return HttpResponse('ok')
