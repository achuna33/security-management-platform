# 生成样本 python-generate-datasets@v1|pathtraver/vuln2/fra|vulnerable
from fastapi import FastAPI, Request
import os

app = FastAPI()


@app.get('/t')
async def t(request: Request):
    user_input = (await request.body()).decode()
    entries = os.listdir('/data/' + user_input)
    return {'ok': True}
