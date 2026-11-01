"""FastAPI 代码执行正例：query_params 输入 eval。"""
from fastapi import FastAPI, Request

app = FastAPI()


@app.get('/calc')
def calc(request: Request):
    expr = request.query_params.get('expr', '0')
    return str(eval(expr))
