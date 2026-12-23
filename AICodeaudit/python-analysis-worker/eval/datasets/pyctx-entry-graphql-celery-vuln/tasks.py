# pyctx Celery 任务入口：消息载荷参数
import os
from celery import Celery

app = Celery(__name__)


@app.task
def render_report(path):
    return os.popen('cat ' + path).read()
