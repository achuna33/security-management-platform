"""FastAPI 路径穿越正例：query_params 拼接路径后 open。"""
import os
from fastapi import FastAPI, Request

app = FastAPI()


@app.get('/download')
def download_report(request: Request):
    filename = request.query_params.get('filename', '')
    path = os.path.join('/data/reports', filename)
    with open(path) as handle:
        return handle.read()
