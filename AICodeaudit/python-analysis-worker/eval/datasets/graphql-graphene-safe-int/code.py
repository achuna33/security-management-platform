# 生成样本 python-generate-datasets@v1|graphql/graphene-safe-int|safe
import graphene
import sqlite3

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


class Query(graphene.ObjectType):
    user = graphene.String(name=graphene.String())

    def resolve_user(self, info, name):
        cursor.execute('SELECT * FROM users WHERE id=%d' % int(name))
        return 'ok'


schema = graphene.Schema(query=Query)
