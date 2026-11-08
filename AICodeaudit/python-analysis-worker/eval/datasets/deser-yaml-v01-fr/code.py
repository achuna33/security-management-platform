# 生成样本 python-generate-datasets@v1|deser-yaml/vuln1/fr|vulnerable
from fastapi import FastAPI, Request
import yaml

app = FastAPI()


@app.get('/t')
def t(request: Request):
    user_input = request.query_params.get('id')
    data = yaml.load(user_input)
    return {'ok': True}
