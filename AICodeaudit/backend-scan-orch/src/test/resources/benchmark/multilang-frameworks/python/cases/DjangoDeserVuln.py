"""Django 反序列化正例：request.body 直入 pickle.loads。"""
import pickle
from django.http import HttpResponse


def import_data(request):
    session = pickle.loads(request.body)
    return HttpResponse(str(session))
