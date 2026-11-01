"""FastAPI SSRF 正例：query_params URL 直入 httpx.get。"""
import httpx
from fastapi import FastAPI, Request

app = FastAPI()


@app.get('/fetch')
def fetch_url(request: Request):
    target = request.query_params.get('url', '')
    resp = httpx.get(target, timeout=5)
    return resp.text
