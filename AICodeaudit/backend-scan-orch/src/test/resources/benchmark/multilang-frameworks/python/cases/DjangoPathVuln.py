"""Django 路径穿越正例：request.GET 拼接路径后 open。"""
import os
from django.http import HttpResponse


def download_report(request):
    filename = request.GET.get('filename', '')
    path = os.path.join('/data/reports', filename)
    with open(path) as handle:
        return HttpResponse(handle.read())
