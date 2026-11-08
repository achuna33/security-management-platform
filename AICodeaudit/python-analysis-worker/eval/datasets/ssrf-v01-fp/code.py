# 生成样本 python-generate-datasets@v1|ssrf/vuln1/fp|vulnerable
from fastapi import FastAPI
import requests

app = FastAPI()


@app.get('/t')
def t(q: str = None):
    user_input = q
    resp = requests.get(user_input)
    return {'ok': True}
