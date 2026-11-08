# 生成样本 python-generate-datasets@v1|cmdi/vuln2/fra|vulnerable
from fastapi import FastAPI, Request
import subprocess

app = FastAPI()


@app.get('/t')
async def t(request: Request):
    user_input = (await request.body()).decode()
    subprocess.run('ls ' + user_input, shell=True)
    return {'ok': True}
