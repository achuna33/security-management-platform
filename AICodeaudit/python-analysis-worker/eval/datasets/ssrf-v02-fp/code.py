# 生成样本 python-generate-datasets@v1|ssrf/vuln2/fp|vulnerable
from fastapi import FastAPI
import urllib.request

app = FastAPI()


@app.get('/t')
def t(q: str = None):
    user_input = q
    resp = urllib.request.urlopen(user_input)
    return {'ok': True}
