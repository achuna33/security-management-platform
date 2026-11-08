# 生成样本 python-generate-datasets@v1|pathtraver/vuln2/fp|vulnerable
from fastapi import FastAPI
import os

app = FastAPI()


@app.get('/t')
def t(q: str = None):
    user_input = q
    entries = os.listdir('/data/' + user_input)
    return {'ok': True}
