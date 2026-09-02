#!/usr/bin/env python3
"""
测试漏洞报告导出功能，验证所有漏洞都能正确显示问题描述和修复建议
"""

import requests
import json
import os
import tempfile
import zipfile

# 配置测试参数
BASE_URL = "http://localhost:8881"
SYSTEM_NAME = "test_system"
SYSTEM_VERSION = "1.0"

# 测试用户登录
def login():
    login_url = f"{BASE_URL}/api/auth/login"
    login_data = {
        "username": "admin",
        "password": "123456"
    }
    
    response = requests.post(login_url, json=login_data)
    if response.status_code == 200:
        return response.json().get("token")
    else:
        print(f"登录失败: {response.status_code} {response.text}")
        return None

# 创建测试报告
def create_test_report(token):
    report_url = f"{BASE_URL}/api/reports"
    headers = {"Authorization": f"Bearer {token}"}
    
    report_data = {
        "name": "测试报告",
        "description": "用于测试漏洞描述和修复建议的报告",
        "status": "completed",
        "severity": "high",
        "systemName": SYSTEM_NAME,
        "systemVersion": SYSTEM_VERSION
    }
    
    response = requests.post(report_url, json=report_data, headers=headers)
    if response.status_code == 201:
        return response.json().get("id")
    else:
        print(f"创建报告失败: {response.status_code} {response.text}")
        return None

# 创建测试漏洞
def create_test_vulnerabilities(token, report_id):
    vulnerabilities_url = f"{BASE_URL}/api/vulnerabilities"
    headers = {"Authorization": f"Bearer {token}"}
    
    # 不同类型的漏洞，确保覆盖多种OWASP类型
    vulnerability_types = ["SQL注入", "XSS跨站脚本", "敏感数据泄露"]
    
    created_vulnerabilities = []
    
    for i, vuln_type in enumerate(vulnerability_types):
        vuln_data = {
                "name": f"测试漏洞_{i+1}",
                "systemName": SYSTEM_NAME,
                "systemVersion": SYSTEM_VERSION,
                "type": vuln_type,
                "fixStatus": "unfixed",
                "vulContent": f"这是{vuln_type}的测试内容",
                "severity": "high",
                "discoveryDate": "2026年01月08日",  # 使用中文日期格式
                "discoveredBy": 1,
                "reportId": report_id
            }
        
        response = requests.post(vulnerabilities_url, json=vuln_data, headers=headers)
        if response.status_code == 201:
            created_vulnerabilities.append(response.json())
            print(f"创建漏洞成功: {vuln_type}")
        else:
            print(f"创建漏洞失败 {vuln_type}: {response.status_code} {response.text}")
    
    return created_vulnerabilities

# 导出报告
def export_report(token):
    export_url = f"{BASE_URL}/api/reports/export"
    headers = {"Authorization": f"Bearer {token}"}
    
    # 使用GET方法和查询参数，而不是POST和JSON请求体
    params = {
        "systemName": SYSTEM_NAME,
        "systemVersion": SYSTEM_VERSION
    }
    
    response = requests.get(export_url, params=params, headers=headers, stream=True)
    if response.status_code == 200:
        # 保存报告到临时文件
        with tempfile.NamedTemporaryFile(suffix=".docx", delete=False) as f:
            for chunk in response.iter_content(chunk_size=1024):
                if chunk:
                    f.write(chunk)
            temp_file_path = f.name
        
        print(f"报告导出成功，保存到: {temp_file_path}")
        return temp_file_path
    else:
        print(f"报告导出失败: {response.status_code} {response.text}")
        return None

# 清理测试数据
def cleanup_test_data(token, report_id, vulnerabilities):
    headers = {"Authorization": f"Bearer {token}"}
    
    # 删除漏洞
    for vuln in vulnerabilities:
        vuln_id = vuln.get("id")
        if vuln_id:
            requests.delete(f"{BASE_URL}/api/vulnerabilities/{vuln_id}", headers=headers)
    
    # 删除报告
    if report_id:
        requests.delete(f"{BASE_URL}/api/reports/{report_id}", headers=headers)

# 主测试函数
def main():
    print("开始测试漏洞报告导出功能...")
    
    # 1. 登录获取令牌
    token = login()
    if not token:
        return
    
    report_id = None
    vulnerabilities = []
    
    try:
        # 2. 创建测试报告
        report_id = create_test_report(token)
        if not report_id:
            return
        
        print(f"创建测试报告成功，报告ID: {report_id}")
        
        # 3. 创建测试漏洞
        vulnerabilities = create_test_vulnerabilities(token, report_id)
        if not vulnerabilities:
            print("没有创建任何漏洞，测试结束")
            return
        
        # 4. 导出报告
        report_path = export_report(token)
        if not report_path:
            return
        
        print("\n测试完成!")
        print("\n验证步骤:")
        print("1. 打开导出的Word文档")
        print("2. 检查每个漏洞部分")
        print("3. 确认所有漏洞都包含'问题描述'和'修复建议'字段")
        print("4. 确认这些字段包含正确的OWASP Top 10相关内容")
        
        print(f"\n导出的报告路径: {report_path}")
        print("\n请手动验证报告内容...")
        
    finally:
        # 5. 清理测试数据
        cleanup_test_data(token, report_id, vulnerabilities)
        print("\n测试数据已清理")

if __name__ == "__main__":
    main()