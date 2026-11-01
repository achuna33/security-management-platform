"""fixtures：过程间污点链（handler → helper 内 sink）与 SQLAlchemy text() 注入。"""
import sqlite3

from flask import request
from sqlalchemy import create_engine, text

ENGINE = create_engine('sqlite:////tmp/fixtures.db')


def raw_query(sql):
    conn = sqlite3.connect('/tmp/fixtures.db')
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


def search_orders():
    buyer = request.args.get('buyer')
    stmt = text("SELECT * FROM orders WHERE buyer = '" + buyer + "'")
    with ENGINE.connect() as conn:
        return conn.execute(stmt).fetchall()
