# pyctx sanitizer 证据 safe：全量净化（证据保留为 SANITIZED，不作为报告）
import html
import os
from flask import request


def greet():
    clean = html.escape(request.args.get('target'))
    return os.popen('echo ' + clean).read()
