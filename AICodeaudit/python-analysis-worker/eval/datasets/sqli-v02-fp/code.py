# 生成样本 python-generate-datasets@v1|sqli/vuln2/fp|vulnerable
from fastapi import FastAPI
from sqlalchemy import text

class _Db(object):
    pass


db = _Db()

app = FastAPI()


@app.get('/t')
def t(q: str = None):
    user_input = q
    db.execute(text('SELECT * FROM users WHERE id=' + user_input))
    return {'ok': True}
