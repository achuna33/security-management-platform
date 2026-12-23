# pyctx *args/**kwargs safe：入参仅进日志格式化，shell 命令全部为常量
import os
import subprocess
from flask import request


def run_all(*cmd_parts, **opts):
    audit(opts)
    return subprocess.run(['echo'] + ['fixed'] * len(cmd_parts), capture_output=True)


def audit(opts):
    return opts
