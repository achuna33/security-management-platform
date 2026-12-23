# pyctx GraphQL resolver 入口 safe：SQL 参数化
import graphene
import sqlite3

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


class Query(graphene.ObjectType):
    user = graphene.String(name=graphene.String())

    def resolve_user(self, info, name):
        cursor.execute('SELECT * FROM users WHERE name = ?', (name,))
        return 'ok'


schema = graphene.Schema(query=Query)
