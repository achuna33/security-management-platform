# pyctx 堆写读 safe：写入堆的值先经 int 强转净化，读取路径仅常量
import os
from flask import request


class Job:
    def __init__(self):
        self.cached = None
        self.steps = {}

    def attr_flow(self):
        self.cached = int(request.args.get('q'))
        return os.popen('echo job-' + str(self.cached)).read()

    def dict_flow(self):
        self.steps['mode'] = 'list'
        return os.popen('ls ' + self.steps['mode']).read()
