# 生成样本 python-generate-datasets@v1|pathtraver/vuln1/fra|vulnerable
from fastapi import FastAPI, Request

app = FastAPI()


@app.get('/t')
async def t(request: Request):
    user_input = (await request.body()).decode()
    content = open('/data/' + user_input).read()
    return {'ok': True}
