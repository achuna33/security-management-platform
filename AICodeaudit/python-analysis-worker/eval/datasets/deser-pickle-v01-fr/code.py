# 生成样本 python-generate-datasets@v1|deser-pickle/vuln1/fr|vulnerable
from fastapi import FastAPI, Request
import pickle

app = FastAPI()


@app.get('/t')
def t(request: Request):
    user_input = request.query_params.get('id')
    data = pickle.loads(user_input)
    return {'ok': True}
