# 生成样本 python-generate-datasets@v1|pathtraver/vuln1/fp|vulnerable
from fastapi import FastAPI

app = FastAPI()


@app.get('/t')
def t(q: str = None):
    user_input = q
    content = open('/data/' + user_input).read()
    return {'ok': True}
