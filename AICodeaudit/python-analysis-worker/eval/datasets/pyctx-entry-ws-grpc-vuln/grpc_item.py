# pyctx gRPC servicer 入口：request 源 → sink
import sqlite3
import item_pb2_grpc

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


class ItemServicer(item_pb2_grpc.ItemServicer):

    def GetItem(self, request, context):
        cursor.execute('SELECT * FROM items WHERE id = ' + request.item_id)
        return context
