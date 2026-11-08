# 生成样本 python-generate-datasets@v1|cmdi/vuln1/fp|vulnerable
from fastapi import FastAPI
import os

app = FastAPI()


@app.get('/t')
def t(q: str = None):
    user_input = q
    os.system('ping -c 1 ' + user_input)
    return {'ok': True}
