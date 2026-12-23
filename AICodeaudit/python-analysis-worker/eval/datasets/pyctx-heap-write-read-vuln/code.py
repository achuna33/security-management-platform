# pyctx 堆写读：属性写 / 下标写之后读取触达 sink
import os
from flask import request


class Job:
    def __init__(self):
        self.cached = None
        self.steps = {}

    def attr_flow(self):
        self.cached = request.args.get('q')
        return os.popen('echo ' + self.cached).read()

    def dict_flow(self):
        self.steps['cmd'] = request.args.get('k')
        return os.popen('sh -c ' + self.steps['cmd']).read()
