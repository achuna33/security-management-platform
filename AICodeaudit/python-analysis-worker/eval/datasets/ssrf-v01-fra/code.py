# 生成样本 python-generate-datasets@v1|ssrf/vuln1/fra|vulnerable
from fastapi import FastAPI, Request
import requests

app = FastAPI()


@app.get('/t')
async def t(request: Request):
    user_input = (await request.body()).decode()
    resp = requests.get(user_input)
    return {'ok': True}
