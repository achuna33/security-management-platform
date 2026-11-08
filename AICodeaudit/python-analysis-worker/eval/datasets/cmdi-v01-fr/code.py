# 生成样本 python-generate-datasets@v1|cmdi/vuln1/fr|vulnerable
from fastapi import FastAPI, Request
import os

app = FastAPI()


@app.get('/t')
def t(request: Request):
    user_input = request.query_params.get('id')
    os.system('ping -c 1 ' + user_input)
    return {'ok': True}
