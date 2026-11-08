# 生成样本 python-generate-datasets@v1|graphql/strawberry-safe-param|safe
import strawberry
import sqlite3

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


@strawberry.type
class Query:
    @strawberry.field
    def user(self, info: strawberry.Info, name: str) -> str:
        cursor.execute('SELECT * FROM users WHERE name=%s', (name,))
        return 'ok'


schema = strawberry.Schema(Query)
