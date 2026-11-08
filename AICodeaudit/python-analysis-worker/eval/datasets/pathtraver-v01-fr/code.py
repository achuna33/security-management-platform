# 生成样本 python-generate-datasets@v1|pathtraver/vuln1/fr|vulnerable
from fastapi import FastAPI, Request

app = FastAPI()


@app.get('/t')
def t(request: Request):
    user_input = request.query_params.get('id')
    content = open('/data/' + user_input).read()
    return {'ok': True}
