"""Flask 反序列化正例：请求体直入 pickle.loads。"""
import pickle
from flask import Flask, request

app = Flask(__name__)


@app.route('/import', methods=['POST'])
def import_data():
    blob = request.get_data()
    session = pickle.loads(blob)
    return str(session)
