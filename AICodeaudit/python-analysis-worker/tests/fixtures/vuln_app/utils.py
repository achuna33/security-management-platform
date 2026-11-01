"""fixtures：yaml/xxe/弱加密/硬编码密钥（非 handler 场景与模块级配置）。"""
import hashlib
import os
import xml.dom.minidom

import yaml
from flask import request

AWS_SECRET_ACCESS_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
STRIPE_API_KEY = 'sk_live_51H8xQz2eZvKyLp4fC2yWq9XmTnVbGa'


def load_config():
    raw = request.get_data()
    return yaml.load(raw)  # 未指定 SafeLoader


def parse_feed():
    body = request.get_data()
    return xml.dom.minidom.parseString(body)


def legacy_digest(password):
    return hashlib.md5(password.encode()).hexdigest()


def hash_new_legacy(data):
    return hashlib.new('md5', data).hexdigest()


def hash_non_security(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()
