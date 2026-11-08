# 生成样本 python-generate-datasets@v1|ssrf/vuln1/fr|vulnerable
from fastapi import FastAPI, Request
import requests

app = FastAPI()


@app.get('/t')
def t(request: Request):
    user_input = request.query_params.get('id')
    resp = requests.get(user_input)
    return {'ok': True}
