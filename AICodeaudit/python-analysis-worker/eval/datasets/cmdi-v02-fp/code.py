# 生成样本 python-generate-datasets@v1|cmdi/vuln2/fp|vulnerable
from fastapi import FastAPI
import subprocess

app = FastAPI()


@app.get('/t')
def t(q: str = None):
    user_input = q
    subprocess.run('ls ' + user_input, shell=True)
    return {'ok': True}
