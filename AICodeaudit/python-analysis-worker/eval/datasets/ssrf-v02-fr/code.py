# 生成样本 python-generate-datasets@v1|ssrf/vuln2/fr|vulnerable
from fastapi import FastAPI, Request
import urllib.request

app = FastAPI()


@app.get('/t')
def t(request: Request):
    user_input = request.query_params.get('id')
    resp = urllib.request.urlopen(user_input)
    return {'ok': True}
