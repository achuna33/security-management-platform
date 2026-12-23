# pyctx 跨文件多跳 safe：全链参数化（repo 层绑定参数），无注入
from flask import request

from svc import process_order


def place_order():
    buyer = request.args.get('buyer')
    return process_order(buyer)
