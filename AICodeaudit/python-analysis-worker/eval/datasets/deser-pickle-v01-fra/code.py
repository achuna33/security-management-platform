# 生成样本 python-generate-datasets@v1|deser-pickle/vuln1/fra|vulnerable
from fastapi import FastAPI, Request
import pickle

app = FastAPI()


@app.get('/t')
async def t(request: Request):
    user_input = (await request.body()).decode()
    data = pickle.loads(user_input)
    return {'ok': True}
