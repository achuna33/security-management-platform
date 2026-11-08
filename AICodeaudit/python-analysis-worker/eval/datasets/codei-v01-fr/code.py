# 生成样本 python-generate-datasets@v1|codei/vuln1/fr|vulnerable
from fastapi import FastAPI, Request

app = FastAPI()


@app.get('/t')
def t(request: Request):
    user_input = request.query_params.get('id')
    result = eval(user_input)
    return {'ok': True}
