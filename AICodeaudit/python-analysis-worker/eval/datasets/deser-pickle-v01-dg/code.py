# 生成样本 python-generate-datasets@v1|deser-pickle/vuln1/dg|vulnerable
from django.http import HttpResponse
import pickle

def t(request):
    user_input = request.GET.get('id')
    data = pickle.loads(user_input)
    return HttpResponse('ok')
