# 生成样本 python-generate-datasets@v1|deser-pickle/vuln1/fp|vulnerable
from fastapi import FastAPI
import pickle

app = FastAPI()


@app.get('/t')
def t(q: str = None):
    user_input = q
    data = pickle.loads(user_input)
    return {'ok': True}
