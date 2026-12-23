# pyctx 基类别名导入：from base import BaseRepo as Base → self.execute 应精确解析（此前降成 BY_NAME / CANDIDATE）
from flask import request

from base import BaseRepo as Base


class UserRepo(Base):
    def save(self, name):
        return self.execute("UPDATE users SET name = '" + name + "'")


def update_profile():
    repo = UserRepo()
    return repo.save(request.args.get('name'))
