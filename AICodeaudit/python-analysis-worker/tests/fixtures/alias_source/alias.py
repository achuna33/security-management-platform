"""fixtures：request 的 import 别名 / 全限定形态（各语言 Web 输入源判定调研 §10-2 回归）。"""
import os

import flask
from flask import request as req


def view_alias():
    # from flask import request as req → req.args 归一为 request.args
    os.system('echo ' + req.args.get('cmd', ''))


def view_qualified():
    # import flask → flask.request.args 归一为 request.args
    os.system('echo ' + flask.request.args.get('cmd', ''))
