"""FastAPI 反序列化正例：请求体直入 pickle.loads。"""
import pickle
from fastapi import FastAPI, Request

app = FastAPI()


@app.post('/import')
async def import_data(request: Request):
    session = pickle.loads(await request.body())
    return str(session)
