"""Django 命令注入正例：request.POST 拼接进 os.system。"""
import os
from django.http import HttpResponse


def ping_host(request):
    host = request.POST['host']
    os.system('ping -c 1 ' + host)
    return HttpResponse('ok')
