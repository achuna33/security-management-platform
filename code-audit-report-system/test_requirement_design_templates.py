import requests
import json

# 基础URL
BASE_URL = "http://localhost:8080/api/requirement-design-templates"

# 测试数据
test_template = {
    "category": "测试类别",
    "subCategory": "测试子类",
    "details": "测试详情",
    "projectType": "Web应用",
    "accessType": "内部访问",
    "clientType": "浏览器",
    "applicationFunction": "用户管理",
    "securityLevel": "中",
    "securityDesign": "测试安全设计"
}

def test_create_template():
    """测试创建模板接口"""
    print("\n=== 测试创建模板接口 ===")
    response = requests.post(BASE_URL, json=test_template, headers={"Content-Type": "application/json"})
    print(f"状态码: {response.status_code}")
    print(f"响应内容: {json.dumps(response.json(), ensure_ascii=False, indent=2)}")
    return response.json().get("id")

def test_get_all_templates():
    """测试获取所有模板接口"""
    print("\n=== 测试获取所有模板接口 ===")
    response = requests.get(BASE_URL)
    print(f"状态码: {response.status_code}")
    print(f"响应内容: {json.dumps(response.json(), ensure_ascii=False, indent=2)}")

def test_get_template_by_id(template_id):
    """测试根据ID获取模板接口"""
    print(f"\n=== 测试根据ID获取模板接口 (ID: {template_id}) ===")
    response = requests.get(f"{BASE_URL}/{template_id}")
    print(f"状态码: {response.status_code}")
    print(f"响应内容: {json.dumps(response.json(), ensure_ascii=False, indent=2)}")

def test_get_templates_by_category():
    """测试根据类别获取模板接口"""
    print(f"\n=== 测试根据类别获取模板接口 (类别: {test_template['category']}) ===")
    response = requests.get(f"{BASE_URL}/category/{test_template['category']}")
    print(f"状态码: {response.status_code}")
    print(f"响应内容: {json.dumps(response.json(), ensure_ascii=False, indent=2)}")

def test_update_template(template_id):
    """测试更新模板接口"""
    print(f"\n=== 测试更新模板接口 (ID: {template_id}) ===")
    updated_template = test_template.copy()
    updated_template["details"] = "更新后的测试详情"
    response = requests.put(f"{BASE_URL}/{template_id}", json=updated_template, headers={"Content-Type": "application/json"})
    print(f"状态码: {response.status_code}")
    print(f"响应内容: {json.dumps(response.json(), ensure_ascii=False, indent=2)}")

def test_delete_template(template_id):
    """测试删除模板接口"""
    print(f"\n=== 测试删除模板接口 (ID: {template_id}) ===")
    response = requests.delete(f"{BASE_URL}/{template_id}")
    print(f"状态码: {response.status_code}")
    print(f"响应内容: {response.text}")

if __name__ == "__main__":
    # 运行所有测试
    template_id = test_create_template()
    test_get_all_templates()
    test_get_template_by_id(template_id)
    test_get_templates_by_category()
    test_update_template(template_id)
    test_delete_template(template_id)
    test_get_all_templates()  # 再次获取所有模板，验证删除是否成功