# pyctx Celery 任务入口 safe：shlex.quote 净化
import os
import shlex
from celery import Celery

app = Celery(__name__)


@app.task
def render_report(path):
    return os.popen('cat ' + shlex.quote(path)).read()
