# 生成样本 python-generate-datasets@v1|sqli/vuln2/fr|vulnerable
from fastapi import FastAPI, Request
from sqlalchemy import text

class _Db(object):
    pass


db = _Db()

app = FastAPI()


@app.get('/t')
def t(request: Request):
    user_input = request.query_params.get('id')
    db.execute(text('SELECT * FROM users WHERE id=' + user_input))
    return {'ok': True}
