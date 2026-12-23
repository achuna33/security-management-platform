# pyctx 跨文件多跳：handler → service → repo → sink（每帧跨文件，链帧真实）
from flask import request

from svc import process_order


def place_order():
    buyer = request.args.get('buyer')
    return process_order(buyer)
