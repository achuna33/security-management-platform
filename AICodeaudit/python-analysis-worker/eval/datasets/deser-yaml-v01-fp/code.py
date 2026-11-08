# 生成样本 python-generate-datasets@v1|deser-yaml/vuln1/fp|vulnerable
from fastapi import FastAPI
import yaml

app = FastAPI()


@app.get('/t')
def t(q: str = None):
    user_input = q
    data = yaml.load(user_input)
    return {'ok': True}
