# pyctx 实例方法/继承方法：receiver 类型推断 + 基类上溯解析
from flask import request

from store import UserRepo


def update_profile():
    repo = UserRepo()
    return repo.save(request.args.get('name'))
