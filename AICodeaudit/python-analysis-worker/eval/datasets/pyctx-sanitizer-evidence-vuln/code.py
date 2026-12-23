# pyctx sanitizer 证据 vuln：一段输入被净化，另一段仍为原始输入（部分净化≠安全）
import html
import os
from flask import request


def greet(target, suffix):
    clean = html.escape(target)
    return os.popen('echo ' + request.args.get('raw') + clean + suffix).read()
