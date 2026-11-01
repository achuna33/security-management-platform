"""FastAPI 命令注入正例：query_params 拼接进 subprocess shell=True。"""
import subprocess
from fastapi import FastAPI, Request

app = FastAPI()


@app.post('/ping')
def ping_host(request: Request):
    host = request.query_params.get('host', '')
    output = subprocess.run('ping -c 1 ' + host, shell=True, capture_output=True)
    return output.stdout.decode()
