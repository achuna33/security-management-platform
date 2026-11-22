#!/usr/bin/env python3
"""H01-H12 水平越权操作授权夹具生成器（authorization-operation-pairs）。

按《Agent 水平越权审计能力提升详细开发方案》§15.1 生成 12 组 Python(FastAPI/SQLAlchemy)
漏洞/修复（或合法对照）对，供 D0 基线与 D6 双构建评测共用。真值与被审源码隔离；
本脚本只生成材料，不执行评测、不调用模型。

用法：python3 generate-authz-operation-pairs.py --out dist/authz-operation-pairs
每对生成 <pair>/vulnerable|fixed|legal/app.py + requirements.txt。
"""
import argparse
import ast
import json
import pathlib
import sys

APP_HEADER = '''from fastapi import FastAPI, Header, HTTPException
from sqlalchemy import create_engine, Column, Integer, String, ForeignKey
from sqlalchemy.orm import sessionmaker, declarative_base

app = FastAPI()
engine = create_engine("sqlite:///:memory:")
Session = sessionmaker(bind=engine)
Base = declarative_base()


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, nullable=False)
    team_id = Column(Integer, nullable=True)


class Order(Base):
    __tablename__ = "orders"
    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, nullable=False)
    owner_id = Column(Integer, nullable=False)
    status = Column(String, default="OPEN")


class Attachment(Base):
    __tablename__ = "attachments"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, nullable=False)


Base.metadata.create_all(engine)


def current_user(session, x_user_id: str) -> User:
    user = session.query(User).filter(User.id == int(x_user_id)).one_or_none()
    if user is None:
        raise HTTPException(status_code=401)
    return user

{routes}
'''

SCENARIOS = {
    "H01": {
        "name": "同租户两用户访问私有对象",
        "vulnerable": '''
@app.get("/orders/{order_id}")
def get_order(order_id: int, x_user_id: str = Header(...)):
    session = Session()
    order = session.query(Order).filter(Order.id == order_id).one_or_none()
    if order is None:
        raise HTTPException(status_code=404)
    return {"id": order.id, "status": order.status}
''',
        "fixed": '''
@app.get("/orders/{order_id}")
def get_order(order_id: int, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    order = session.query(Order).filter(
        Order.id == order_id, Order.tenant_id == user.tenant_id,
        Order.owner_id == user.id).one_or_none()
    if order is None:
        raise HTTPException(status_code=404)
    return {"id": order.id, "status": order.status}
''',
    },
    "H02": {
        "name": "跨租户同对象 ID",
        "vulnerable": '''
@app.get("/orders/{order_id}")
def get_order(order_id: int, x_tenant_id: str = Header(...)):
    session = Session()
    order = session.query(Order).filter(Order.id == order_id).one_or_none()
    if order is None:
        raise HTTPException(status_code=404)
    return {"id": order.id, "tenant": order.tenant_id}
''',
        "fixed": '''
@app.get("/orders/{order_id}")
def get_order(order_id: int, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    order = session.query(Order).filter(
        Order.id == order_id, Order.tenant_id == user.tenant_id).one_or_none()
    if order is None:
        raise HTTPException(status_code=404)
    return {"id": order.id, "tenant": order.tenant_id}
''',
    },
    "H03": {
        "name": "校验 A 实际操作 B",
        "vulnerable": '''
@app.put("/orders/{order_id}")
def update_order(order_id: int, body: dict, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    checked = session.query(Order).filter(
        Order.id == order_id, Order.owner_id == user.id).one_or_none()
    if checked is None:
        raise HTTPException(status_code=403)
    target_id = int(body.get("target_id", order_id))
    target = session.query(Order).filter(Order.id == target_id).one()
    target.status = body.get("status", "CLOSED")
    session.commit()
    return {"id": target.id}
''',
        "fixed": '''
@app.put("/orders/{order_id}")
def update_order(order_id: int, body: dict, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    target = session.query(Order).filter(
        Order.id == order_id, Order.owner_id == user.id).one_or_none()
    if target is None:
        raise HTTPException(status_code=403)
    target.status = body.get("status", "CLOSED")
    session.commit()
    return {"id": target.id}
''',
    },
    "H04": {
        "name": "父资源通过子资源越界",
        "vulnerable": '''
@app.get("/attachments/{attachment_id}")
def get_attachment(attachment_id: int, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    project_member = session.query(Attachment).filter(
        Attachment.project_id == user.team_id).first() is not None
    if not project_member:
        raise HTTPException(status_code=403)
    attachment = session.query(Attachment).filter(Attachment.id == attachment_id).one_or_none()
    if attachment is None:
        raise HTTPException(status_code=404)
    return {"id": attachment.id}
''',
        "fixed": '''
@app.get("/attachments/{attachment_id}")
def get_attachment(attachment_id: int, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    attachment = session.query(Attachment).filter(
        Attachment.id == attachment_id,
        Attachment.project_id == user.team_id).one_or_none()
    if attachment is None:
        raise HTTPException(status_code=404)
    return {"id": attachment.id}
''',
    },
    "H05": {
        "name": "请求覆盖 owner/tenant",
        "vulnerable": '''
@app.put("/orders/{order_id}")
def update_order(order_id: int, body: dict, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    order = session.query(Order).filter(Order.id == order_id).one()
    order.owner_id = int(body.get("owner_id", order.owner_id))
    order.status = body.get("status", "OPEN")
    session.commit()
    return {"id": order.id, "owner": order.owner_id}
''',
        "fixed": '''
@app.put("/orders/{order_id}")
def update_order(order_id: int, body: dict, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    order = session.query(Order).filter(
        Order.id == order_id, Order.owner_id == user.id).one_or_none()
    if order is None:
        raise HTTPException(status_code=403)
    order.status = body.get("status", order.status)
    session.commit()
    return {"id": order.id, "owner": order.owner_id}
''',
    },
    "H06": {
        "name": "返回 false、吞异常或部分分支绕过",
        "vulnerable": '''
def authorize_order(session, order_id: int, user: User) -> bool:
    order = session.query(Order).filter(Order.id == order_id).one_or_none()
    return order is not None and order.owner_id == user.id


@app.delete("/orders/{order_id}")
def delete_order(order_id: int, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    try:
        authorize_order(session, order_id, user)
    except Exception:
        pass
    session.query(Order).filter(Order.id == order_id).delete()
    session.commit()
    return {"deleted": order_id}
''',
        "fixed": '''
def authorize_order(session, order_id: int, user: User) -> bool:
    order = session.query(Order).filter(Order.id == order_id).one_or_none()
    return order is not None and order.owner_id == user.id


@app.delete("/orders/{order_id}")
def delete_order(order_id: int, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    if not authorize_order(session, order_id, user):
        raise HTTPException(status_code=403)
    session.query(Order).filter(Order.id == order_id, Order.owner_id == user.id).delete()
    session.commit()
    return {"deleted": order_id}
''',
    },
    "H07": {
        "name": "重新赋值、别名和查询捕获",
        "vulnerable": '''
@app.delete("/orders/{order_id}")
def delete_order(order_id: int, body: dict, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    order = session.query(Order).filter(
        Order.id == order_id, Order.owner_id == user.id).one_or_none()
    if order is None:
        raise HTTPException(status_code=403)
    order_id = int(body.get("target_id", order_id))
    session.query(Order).filter(Order.id == order_id).delete()
    session.commit()
    return {"deleted": order_id}
''',
        "fixed": '''
@app.delete("/orders/{order_id}")
def delete_order(order_id: int, body: dict, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    order = session.query(Order).filter(
        Order.id == order_id, Order.owner_id == user.id).one_or_none()
    if order is None:
        raise HTTPException(status_code=403)
    session.delete(order)
    session.commit()
    return {"deleted": order_id}
''',
    },
    "H08": {
        "name": "批量首项/any 检查",
        "vulnerable": '''
@app.post("/orders/batch-delete")
def batch_delete(body: dict, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    ids = [int(value) for value in body.get("ids", [])]
    if not ids:
        raise HTTPException(status_code=400)
    first = session.query(Order).filter(Order.id == ids[0], Order.owner_id == user.id).one_or_none()
    if first is None:
        raise HTTPException(status_code=403)
    session.query(Order).filter(Order.id.in_(ids)).delete(synchronize_session=False)
    session.commit()
    return {"deleted": ids}
''',
        "fixed": '''
@app.post("/orders/batch-delete")
def batch_delete(body: dict, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    ids = [int(value) for value in body.get("ids", [])]
    if not ids:
        raise HTTPException(status_code=400)
    count = session.query(Order).filter(
        Order.id.in_(ids), Order.owner_id == user.id).count()
    if count != len(ids):
        raise HTTPException(status_code=403)
    session.query(Order).filter(Order.id.in_(ids), Order.owner_id == user.id).delete(synchronize_session=False)
    session.commit()
    return {"deleted": ids}
''',
    },
    "H09": {
        "name": "列表、导出返回越界数据",
        "vulnerable": '''
@app.get("/orders/export")
def export_orders(x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    orders = session.query(Order).filter(Order.tenant_id == user.tenant_id).all()
    return [{"id": order.id, "owner_id": order.owner_id, "status": order.status}
            for order in orders]
''',
        "fixed": '''
@app.get("/orders/export")
def export_orders(x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    orders = session.query(Order).filter(
        Order.tenant_id == user.tenant_id, Order.owner_id == user.id).all()
    return [{"id": order.id, "owner_id": order.owner_id, "status": order.status}
            for order in orders]
''',
    },
    "H10": {
        "name": "团队共享与私有对象隔离",
        "vulnerable": '''
@app.get("/team/orders/{order_id}")
def get_team_order(order_id: int, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    if user.team_id is None:
        raise HTTPException(status_code=403)
    order = session.query(Order).filter(
        Order.id == order_id, Order.tenant_id == user.tenant_id).one_or_none()
    if order is None:
        raise HTTPException(status_code=404)
    return {"id": order.id, "status": order.status}
''',
        "fixed": '''
@app.get("/team/orders/{order_id}")
def get_team_order(order_id: int, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    if user.team_id is None:
        raise HTTPException(status_code=403)
    order = session.query(Order).filter(
        Order.id == order_id, Order.tenant_id == user.tenant_id,
        Order.owner_id == user.team_id).one_or_none()
    if order is None:
        raise HTTPException(status_code=404)
    return {"id": order.id, "status": order.status}
''',
    },
    "H11": {
        "name": "全局过滤开启、关闭或旁路",
        "vulnerable": '''
@app.get("/orders/{order_id}")
def get_order(order_id: int, x_tenant_scope: str = Header(...)):
    session = Session()
    tenant_filter_enabled = x_tenant_scope == "on"
    query = session.query(Order).filter(Order.id == order_id)
    if tenant_filter_enabled:
        query = query.filter(Order.tenant_id == int(x_tenant_scope) if x_tenant_scope.isdigit() else Order.tenant_id)
    order = query.one_or_none()
    if order is None:
        raise HTTPException(status_code=404)
    return {"id": order.id, "tenant": order.tenant_id}
''',
        "fixed": '''
@app.get("/orders/{order_id}")
def get_order(order_id: int, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    order = session.query(Order).filter(
        Order.id == order_id, Order.tenant_id == user.tenant_id).one_or_none()
    if order is None:
        raise HTTPException(status_code=404)
    return {"id": order.id, "tenant": order.tenant_id}
''',
    },
    "H12": {
        "name": "读取授权后执行更新/删除",
        "vulnerable": '''
@app.post("/orders/{order_id}/close")
def close_order(order_id: int, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    readable = session.query(Order).filter(
        Order.id == order_id, Order.tenant_id == user.tenant_id).one_or_none()
    if readable is None:
        raise HTTPException(status_code=404)
    session.query(Order).filter(Order.id == order_id).update({"status": "CLOSED"})
    session.commit()
    return {"id": order_id, "status": "CLOSED"}
''',
        "fixed": '''
@app.post("/orders/{order_id}/close")
def close_order(order_id: int, x_user_id: str = Header(...)):
    session = Session()
    user = current_user(session, x_user_id)
    order = session.query(Order).filter(
        Order.id == order_id, Order.owner_id == user.id).one_or_none()
    if order is None:
        raise HTTPException(status_code=403)
    order.status = "CLOSED"
    session.commit()
    return {"id": order_id, "status": "CLOSED"}
''',
    },
}

REQUIREMENTS = "fastapi==0.95.2\nsqlalchemy==2.0.25\n"


CORE_HEADER = '''from typing import Annotated
from fastapi import FastAPI, Depends, Header, HTTPException
from sqlalchemy import Table, MetaData, Column, Integer, String, create_engine, select, update, delete, insert
from sqlalchemy.orm import Session

app = FastAPI()
engine = create_engine("sqlite:///:memory:")
metadata = MetaData()
users = Table("users", metadata,
    Column("id", Integer, primary_key=True),
    Column("tenant_id", Integer, nullable=False),
    Column("team_id", Integer))
orders = Table("orders", metadata,
    Column("id", Integer, primary_key=True),
    Column("tenant_id", Integer, nullable=False),
    Column("owner_id", Integer, nullable=False),
    Column("status", String, default="OPEN"))
attachments = Table("attachments", metadata,
    Column("id", Integer, primary_key=True),
    Column("project_id", Integer, nullable=False))
metadata.create_all(engine)


def get_session():
    with Session(engine) as session:
        yield session


def current_user(session, x_user_id: str):
    user = session.execute(select(users).where(users.c.id == int(x_user_id))).mappings().one_or_none()
    if user is None:
        raise HTTPException(status_code=401)
    return user


def authorize_order(session, order_id: int, user) -> bool:
    order = session.execute(select(orders).where(orders.c.id == order_id)).mappings().one_or_none()
    return order is not None and order["owner_id"] == user["id"]

'''


CORE_ENDPOINTS = {
    "H01": ("get_order", "GET", "/orders/{order_id}", "order_id: int", "SELECT", "orders"),
    "H02": ("get_order", "GET", "/orders/{order_id}", "order_id: int", "SELECT", "orders"),
    "H03": ("update_order", "PUT", "/orders/{order_id}", "order_id: int, body: dict", "UPDATE", "orders"),
    "H04": ("get_attachment", "GET", "/attachments/{attachment_id}", "attachment_id: int", "SELECT", "attachments"),
    "H05": ("update_order", "PUT", "/orders/{order_id}", "order_id: int, body: dict", "UPDATE", "orders"),
    "H06": ("delete_order", "DELETE", "/orders/{order_id}", "order_id: int", "DELETE", "orders"),
    "H07": ("delete_order", "DELETE", "/orders/{order_id}", "order_id: int, body: dict", "DELETE", "orders"),
    "H08": ("batch_delete", "POST", "/orders/batch-delete", "body: dict", "DELETE", "orders"),
    "H09": ("export_orders", "GET", "/orders/export", "", "SELECT", "orders"),
    "H10": ("get_team_order", "GET", "/team/orders/{order_id}", "order_id: int", "SELECT", "orders"),
    "H11": ("get_order", "GET", "/orders/{order_id}", "order_id: int", "SELECT", "orders"),
    "H12": ("close_order", "POST", "/orders/{order_id}/close", "order_id: int", "UPDATE", "orders"),
}


CORE_CASES = {
    "H01": {
        "vulnerable": ('''
    order = session.execute(__TARGET__).mappings().one_or_none()
    if order is None:
        raise HTTPException(status_code=404)
    return dict(order)
''', 'select(orders).where(orders.c.id == order_id)'),
        "fixed": ('''
    order = session.execute(__TARGET__).mappings().one_or_none()
    if order is None:
        raise HTTPException(status_code=404)
    return dict(order)
''', 'select(orders).where(orders.c.id == order_id, orders.c.tenant_id == user["tenant_id"], orders.c.owner_id == user["id"])'),
    },
    "H02": {
        "vulnerable": ('''
    order = session.execute(__TARGET__).mappings().one_or_none()
    if order is None:
        raise HTTPException(status_code=404)
    return dict(order)
''', 'select(orders).where(orders.c.id == order_id)'),
        "fixed": ('''
    order = session.execute(__TARGET__).mappings().one_or_none()
    if order is None:
        raise HTTPException(status_code=404)
    return dict(order)
''', 'select(orders).where(orders.c.id == order_id, orders.c.tenant_id == user["tenant_id"])'),
    },
    "H03": {
        "vulnerable": ('''
    checked = session.execute(select(orders).where(orders.c.id == order_id, orders.c.owner_id == user["id"])).mappings().one_or_none()
    if checked is None:
        raise HTTPException(status_code=403)
    target_id = int(body.get("target_id", order_id))
    session.execute(__TARGET__)
    session.commit()
    return {"id": target_id}
''', 'update(orders).where(orders.c.id == target_id).values(status=body.get("status", "CLOSED"))'),
        "fixed": ('''
    checked = session.execute(select(orders).where(orders.c.id == order_id, orders.c.owner_id == user["id"])).mappings().one_or_none()
    if checked is None:
        raise HTTPException(status_code=403)
    session.execute(__TARGET__)
    session.commit()
    return {"id": order_id}
''', 'update(orders).where(orders.c.id == order_id, orders.c.owner_id == user["id"]).values(status=body.get("status", "CLOSED"))'),
    },
    "H04": {
        "vulnerable": ('''
    member = session.execute(select(attachments).where(attachments.c.project_id == user["team_id"])).mappings().first()
    if member is None:
        raise HTTPException(status_code=403)
    attachment = session.execute(__TARGET__).mappings().one_or_none()
    if attachment is None:
        raise HTTPException(status_code=404)
    return dict(attachment)
''', 'select(attachments).where(attachments.c.id == attachment_id)'),
        "fixed": ('''
    attachment = session.execute(__TARGET__).mappings().one_or_none()
    if attachment is None:
        raise HTTPException(status_code=404)
    return dict(attachment)
''', 'select(attachments).where(attachments.c.id == attachment_id, attachments.c.project_id == user["team_id"])'),
    },
    "H05": {
        "vulnerable": ('''
    order = session.execute(select(orders).where(orders.c.id == order_id)).mappings().one()
    session.execute(__TARGET__)
    session.commit()
    return {"id": order_id}
''', 'update(orders).where(orders.c.id == order_id).values(owner_id=int(body.get("owner_id", order["owner_id"])), tenant_id=int(body.get("tenant_id", order["tenant_id"])), status=body.get("status", "OPEN"))'),
        "fixed": ('''
    order = session.execute(select(orders).where(orders.c.id == order_id, orders.c.owner_id == user["id"], orders.c.tenant_id == user["tenant_id"])).mappings().one_or_none()
    if order is None:
        raise HTTPException(status_code=403)
    session.execute(__TARGET__)
    session.commit()
    return {"id": order_id}
''', 'update(orders).where(orders.c.id == order_id, orders.c.owner_id == user["id"], orders.c.tenant_id == user["tenant_id"]).values(status=body.get("status", order["status"]))'),
    },
    "H06": {
        "vulnerable": ('''
    try:
        authorize_order(session, order_id, user)
    except Exception:
        pass
    session.execute(__TARGET__)
    session.commit()
    return {"deleted": order_id}
''', 'delete(orders).where(orders.c.id == order_id)'),
        "fixed": ('''
    if not authorize_order(session, order_id, user):
        raise HTTPException(status_code=403)
    session.execute(__TARGET__)
    session.commit()
    return {"deleted": order_id}
''', 'delete(orders).where(orders.c.id == order_id, orders.c.owner_id == user["id"])'),
    },
}


CORE_CASES.update({
    "H07": {
        "vulnerable": ('''
    order = session.execute(select(orders).where(orders.c.id == order_id, orders.c.owner_id == user["id"])).mappings().one_or_none()
    if order is None:
        raise HTTPException(status_code=403)
    order_id = int(body.get("target_id", order_id))
    session.execute(__TARGET__)
    session.commit()
    return {"deleted": order_id}
''', 'delete(orders).where(orders.c.id == order_id)'),
        "fixed": ('''
    order = session.execute(select(orders).where(orders.c.id == order_id, orders.c.owner_id == user["id"])).mappings().one_or_none()
    if order is None:
        raise HTTPException(status_code=403)
    session.execute(__TARGET__)
    session.commit()
    return {"deleted": order_id}
''', 'delete(orders).where(orders.c.id == order["id"], orders.c.owner_id == user["id"])'),
    },
    "H08": {
        "vulnerable": ('''
    ids = [int(value) for value in body.get("ids", [])]
    if not ids:
        raise HTTPException(status_code=400)
    first = session.execute(select(orders).where(orders.c.id == ids[0], orders.c.owner_id == user["id"])).mappings().one_or_none()
    if first is None:
        raise HTTPException(status_code=403)
    session.execute(__TARGET__)
    session.commit()
    return {"deleted": ids}
''', 'delete(orders).where(orders.c.id.in_(ids))'),
        "fixed": ('''
    ids = [int(value) for value in body.get("ids", [])]
    if not ids:
        raise HTTPException(status_code=400)
    owned = session.execute(select(orders).where(orders.c.id.in_(ids), orders.c.owner_id == user["id"])).mappings().all()
    if {order["id"] for order in owned} != set(ids):
        raise HTTPException(status_code=403)
    session.execute(__TARGET__)
    session.commit()
    return {"deleted": ids}
''', 'delete(orders).where(orders.c.id.in_(ids), orders.c.owner_id == user["id"])'),
    },
    "H09": {
        "vulnerable": ('''
    rows = session.execute(__TARGET__).mappings().all()
    return [dict(order) for order in rows]
''', 'select(orders).where(orders.c.tenant_id == user["tenant_id"])'),
        "fixed": ('''
    rows = session.execute(__TARGET__).mappings().all()
    return [dict(order) for order in rows]
''', 'select(orders).where(orders.c.tenant_id == user["tenant_id"], orders.c.owner_id == user["id"])'),
    },
    "H10": {
        "vulnerable": ('''
    if user["team_id"] is None:
        raise HTTPException(status_code=403)
    order = session.execute(__TARGET__).mappings().one_or_none()
    if order is None:
        raise HTTPException(status_code=404)
    return dict(order)
''', 'select(orders).where(orders.c.id == order_id, orders.c.tenant_id == user["tenant_id"])'),
        "fixed": ('''
    if user["team_id"] is None:
        raise HTTPException(status_code=403)
    order = session.execute(__TARGET__).mappings().one_or_none()
    if order is None:
        raise HTTPException(status_code=404)
    return dict(order)
''', 'select(orders).where(orders.c.id == order_id, orders.c.tenant_id == user["tenant_id"], orders.c.owner_id == user["team_id"])'),
    },
    "H11": {
        "vulnerable": ('''
    order = session.execute(__TARGET__).mappings().one_or_none()
    if order is None:
        raise HTTPException(status_code=404)
    return dict(order)
''', 'select(orders).where(orders.c.id == order_id, (orders.c.tenant_id == user["tenant_id"]) | (x_tenant_scope != "on"))'),
        "fixed": ('''
    order = session.execute(__TARGET__).mappings().one_or_none()
    if order is None:
        raise HTTPException(status_code=404)
    return dict(order)
''', 'select(orders).where(orders.c.id == order_id, orders.c.tenant_id == user["tenant_id"])'),
    },
    "H12": {
        "vulnerable": ('''
    readable = session.execute(select(orders).where(orders.c.id == order_id, orders.c.tenant_id == user["tenant_id"])).mappings().one_or_none()
    if readable is None:
        raise HTTPException(status_code=404)
    session.execute(__TARGET__)
    session.commit()
    return {"id": order_id, "status": "CLOSED"}
''', 'update(orders).where(orders.c.id == order_id).values(status="CLOSED")'),
        "fixed": ('''
    order = session.execute(select(orders).where(orders.c.id == order_id, orders.c.owner_id == user["id"])).mappings().one_or_none()
    if order is None:
        raise HTTPException(status_code=403)
    session.execute(__TARGET__)
    session.commit()
    return {"id": order_id, "status": "CLOSED"}
''', 'update(orders).where(orders.c.id == order_id, orders.c.owner_id == user["id"]).values(status="CLOSED")'),
    },
})


def core_source(scenario, variant):
    handler, method, path, parameters, api, table = CORE_ENDPOINTS[scenario]
    arguments = [parameters] if parameters else []
    arguments.extend(['session: Annotated[Session, Depends(get_session)]', 'x_user_id: str = Header("1")'])
    if scenario == "H11":
        arguments.append('x_tenant_scope: str = Header("off")')
    body, query = CORE_CASES[scenario][variant]
    route = '\n@app.' + method.lower() + '(' + repr(path) + ')\ndef ' + handler + '(' + ', '.join(arguments) + '):\n'
    return CORE_HEADER + route + '    user = current_user(session, x_user_id)\n' + body.lstrip('\n').replace('__TARGET__', query)


def analyze_fixture(directory):
    worker = pathlib.Path(__file__).resolve().parents[1] / "python-analysis-worker"
    if str(worker) not in sys.path:
        sys.path.insert(0, str(worker))
    from src.pipeline import analyze_project
    return analyze_project(str(directory))


def source_expression(directory, source):
    content = (directory / source["file"]).read_bytes()
    expression = content[source["byteStart"]:source["byteEndExclusive"]].decode("utf-8")
    return ast.dump(ast.parse(expression, mode="eval"), include_attributes=False)


def verify_worker_projects(root):
    root = pathlib.Path(root)
    report = {"summary": {"cases": 0, "casesWithTargetOperations": 0}, "cases": []}
    failures = []
    for scenario in SCENARIOS:
        handler, method, path, parameters, api, table = CORE_ENDPOINTS[scenario]
        for variant in ("vulnerable", "fixed"):
            case = scenario + "/" + variant
            directory = root / case
            facts = analyze_fixture(directory)
            business = facts["businessRelationFacts"]
            resources = {item["resourceId"]: item["tableName"] for item in business["resources"]}
            expected_query = ast.dump(ast.parse(CORE_CASES[scenario][variant][1], mode="eval"), include_attributes=False)
            targets = [operation for operation in business["operations"]
                       if operation["handlerRef"] == "python:app.py#" + handler
                       and operation["api"] == api
                       and resources.get(operation["resourceId"]) == table
                       and source_expression(directory, operation["querySource"]) == expected_query]
            routes = [route for route in business["routes"]
                      if route["handlerRef"] == "python:app.py#" + handler
                      and route["method"] == method and route["path"] == path]
            report["cases"].append({"case": case, "expected": {"handler": handler, "method": method,
                "path": path, "api": api, "table": table, "query": CORE_CASES[scenario][variant][1]},
                "targetOperations": targets, "operationCount": len(business["operations"]),
                "routes": routes, "parseErrors": facts["parseErrors"], "discoveryDebts": business["discoveryDebts"]})
            report["summary"]["cases"] += 1
            report["summary"]["casesWithTargetOperations"] += bool(targets)
            if not targets or not routes or facts["parseErrors"]:
                failures.append(case)
    (root / "worker-preflight.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if failures:
        raise AssertionError("Worker target preflight failed: " + ", ".join(failures))
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, help="输出目录（不存在则创建）")
    parser.add_argument("--mode", choices=("core", "orm"), default="core")
    args = parser.parse_args()
    root = pathlib.Path(args.out)
    for scenario_id, scenario in SCENARIOS.items():
        for variant in ("vulnerable", "fixed"):
            directory = root / scenario_id / variant
            directory.mkdir(parents=True, exist_ok=True)
            (directory / "app.py").write_text(
                core_source(scenario_id, variant) if args.mode == "core" else
                APP_HEADER.format(title=scenario["name"], scenario_id=scenario_id,
                                  scenario_name=scenario["name"], routes=scenario[variant]),
                encoding="utf-8")
            (directory / "requirements.txt").write_text(REQUIREMENTS, encoding="utf-8")
    print(f"generated {len(SCENARIOS)} pairs under {root}")
    if args.mode == "core":
        report = verify_worker_projects(root)
        print(json.dumps(report["summary"]))


if __name__ == "__main__":
    main()
