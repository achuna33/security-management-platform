# 生成样本 python-generate-datasets@v1|codei/vuln1/fp|vulnerable
from fastapi import FastAPI

app = FastAPI()


@app.get('/t')
def t(q: str = None):
    user_input = q
    result = eval(user_input)
    return {'ok': True}
