# 生成样本 python-generate-datasets@v1|codei/vuln2/fp|vulnerable
from fastapi import FastAPI

app = FastAPI()


@app.get('/t')
def t(q: str = None):
    user_input = q
    exec(user_input)
    return {'ok': True}
