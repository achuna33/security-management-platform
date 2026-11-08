# 生成样本 python-generate-datasets@v1|graphql/strawberry-vuln|vulnerable
import strawberry
import sqlite3

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


@strawberry.type
class Query:
    @strawberry.field
    def user(self, info: strawberry.Info, name: str) -> str:
        cursor.execute('SELECT * FROM users WHERE name=' + name)
        return 'ok'


schema = strawberry.Schema(Query)
