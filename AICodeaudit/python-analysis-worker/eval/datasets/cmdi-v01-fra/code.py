# 生成样本 python-generate-datasets@v1|cmdi/vuln1/fra|vulnerable
from fastapi import FastAPI, Request
import os

app = FastAPI()


@app.get('/t')
async def t(request: Request):
    user_input = (await request.body()).decode()
    os.system('ping -c 1 ' + user_input)
    return {'ok': True}
