# 生成样本 python-generate-datasets@v1|pathtraver/vuln2/fr|vulnerable
from fastapi import FastAPI, Request
import os

app = FastAPI()


@app.get('/t')
def t(request: Request):
    user_input = request.query_params.get('id')
    entries = os.listdir('/data/' + user_input)
    return {'ok': True}
