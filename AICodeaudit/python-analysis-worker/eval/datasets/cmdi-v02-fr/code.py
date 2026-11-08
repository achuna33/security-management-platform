# 生成样本 python-generate-datasets@v1|cmdi/vuln2/fr|vulnerable
from fastapi import FastAPI, Request
import subprocess

app = FastAPI()


@app.get('/t')
def t(request: Request):
    user_input = request.query_params.get('id')
    subprocess.run('ls ' + user_input, shell=True)
    return {'ok': True}
