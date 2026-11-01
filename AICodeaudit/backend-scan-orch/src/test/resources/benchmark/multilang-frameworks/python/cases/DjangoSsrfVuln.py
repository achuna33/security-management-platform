"""Django SSRF 正例：request.GET URL 直入 requests.get。"""
import requests
from django.http import HttpResponse


def fetch_url(request):
    target = request.GET.get('url', '')
    resp = requests.get(target, timeout=5)
    return HttpResponse(resp.text)
