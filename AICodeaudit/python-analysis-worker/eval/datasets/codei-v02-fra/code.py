# 生成样本 python-generate-datasets@v1|codei/vuln2/fra|vulnerable
from fastapi import FastAPI, Request

app = FastAPI()


@app.get('/t')
async def t(request: Request):
    user_input = (await request.body()).decode()
    exec(user_input)
    return {'ok': True}
