# pyctx *args/**kwargs：溢出实参绑定形参后触达 sink
import os
from flask import request


def run_all(*cmd_parts, **opts):
    extra = opts.get('shell_prefix', '')
    return os.popen(' '.join(cmd_parts) + ' ' + extra).read()


def dispatch():
    return run_all('echo', request.args.get('word'), prefix=request.args.get('p'))
