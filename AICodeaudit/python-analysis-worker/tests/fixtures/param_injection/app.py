"""fixtures：框架 handler 参数注入源（各语言 Web 输入源判定调研 §10-2 回归）。

覆盖：FastAPI path 模板变量 / 简单类型 query 形参 / 自定义模型 body 形参 /
Request 别名载体；Flask 路由模板变量。
"""
import os

from fastapi import FastAPI, Request

app = FastAPI()


@app.get('/items/{item_id}')
def read_item(item_id: int, q: str = None):
    # item_id：path 模板变量；q：FastAPI 简单类型 query 形参
    os.system('echo ' + str(item_id))
    if q:
        os.system('echo ' + q)


@app.post('/users')
def create_user(payload: User):  # noqa: F821 —— 模型绑定形参（body 整对象）
    os.system('echo ' + payload.name)


@app.get('/whoami')
def whoami(req: Request):
    # Request 别名载体：req.headers 经别名归一命中 fastapi 前缀表
    os.system('echo ' + req.headers.get('x-user', ''))
