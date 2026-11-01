"""Django 代码执行正例：request.GET 输入 eval。"""
from django.http import HttpResponse


def calc(request):
    expr = request.GET.get('expr', '0')
    return HttpResponse(str(eval(expr)))
