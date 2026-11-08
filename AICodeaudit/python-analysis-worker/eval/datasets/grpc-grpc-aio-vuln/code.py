# 生成样本 python-generate-datasets@v1|grpc/grpc-aio-vuln|vulnerable
import sqlite3
import item_pb2
import item_pb2_grpc

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


class ItemServicer(item_pb2_grpc.ItemServicer):

    async def GetItem(self, request, context):
        cursor.execute('SELECT * FROM items WHERE id=' + request.item_id)
        return item_pb2.ItemReply(name='ok')
