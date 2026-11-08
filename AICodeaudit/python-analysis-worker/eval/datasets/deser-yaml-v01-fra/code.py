# 生成样本 python-generate-datasets@v1|deser-yaml/vuln1/fra|vulnerable
from fastapi import FastAPI, Request
import yaml

app = FastAPI()


@app.get('/t')
async def t(request: Request):
    user_input = (await request.body()).decode()
    data = yaml.load(user_input)
    return {'ok': True}
