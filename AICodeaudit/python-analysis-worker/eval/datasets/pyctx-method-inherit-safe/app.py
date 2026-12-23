# pyctx 实例方法/继承方法 safe：SQL 参数化
from flask import request

from store import UserRepo


def update_profile():
    repo = UserRepo()
    return repo.save(request.args.get('name'))
