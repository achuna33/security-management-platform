# pyctx 过程间净化链 safe：helper 内部 html.escape 后返回，调用方的 sink 处应出 SANITIZED 证据
import html
import os

from flask import request


def clean(value):
    return html.escape(value)


def handler():
    safe = clean(request.args.get('q'))
    return os.popen('echo ' + safe).read()
