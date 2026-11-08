# 生成样本 python-generate-datasets@v1|ssrf/vuln2/fra|vulnerable
from fastapi import FastAPI, Request
import urllib.request

app = FastAPI()


@app.get('/t')
async def t(request: Request):
    user_input = (await request.body()).decode()
    resp = urllib.request.urlopen(user_input)
    return {'ok': True}
