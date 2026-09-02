import requests
import json
import os

# 创建Session对象，自动处理Cookie
with requests.Session() as session:
    # 设置请求URL
    login_url = "http://coding.devops.lottery.cn/api/v2/account/login1"

    # 登录数据
    login_data = {
        "enterprise_key": "coding",
        "account": "LOTTERY\\gaoyi",
        "password": "356a192b7913b04c54574d18c28d46e6395428ab",
        "remember_me": "false",
        "j_captcha": "",
        "feie_password": "UmViZXlvbmRAMjAyNg=="
    }

    # 使用Session发送POST请求
    login_response = session.post(login_url, data=login_data)

    # 打印响应状态码
    print(f"Login Response Status Code: {login_response.status_code}")

    # 解析响应体
    if login_response.status_code == 200:
        try:
            login_response_data = login_response.json()
            print(f"Login Response Data: {json.dumps(login_response_data, indent=2, ensure_ascii=False)}")
            
            # 检查登录是否成功
            if login_response_data.get("code") == 0:
                print("\n登录成功！Session已自动保存Cookie")
                
                # 发送带有JSON数据的下一个请求
                next_url = "http://coding.devops.lottery.cn/agile/api/team-view/issues"  # 假设这是任务列表接口
                
                # 用户提供的请求内容
                next_request_data = {
                    "page": 1,
                    "pageSize": 200,
                    "content": {
                        "sort": {
                            "key": "CREATED_AT",
                            "value": "DESC"
                        },
                        "conditions": [
                            {
                                "key": "ASSIGNEE",
                                "customFieldId": None,
                                "value": [2391],
                                "fixed": True,
                                "validInfo": [
                                    {
                                        "avatar": "",
                                        "id": 2391,
                                        "name": "高艺"
                                    }
                                ]
                            },
                            {
                                "key": "STATUS_TYPE",
                                "customFieldId": None,
                                "value": ["TODO", "PROCESSING", "COMPLETED"],
                                "fixed": True,
                                "constValue": []
                            }
                        ]
                    }
                }
                
                # 设置请求头，指定content-type为json
                headers = {
                    "Content-Type": "application/json"
                }
                
                # 发送POST请求，使用json参数自动序列化并设置content-type
                next_response = session.post(next_url, json=next_request_data, headers=headers)
                
                # 打印下一个请求的响应信息
                print(f"\nNext Request Response Status Code: {next_response.status_code}")
                
                # 将响应内容写入文件
                if next_response.status_code == 200:
                    try:
                        task_data = next_response.json()
                        # 使用绝对路径确保文件写入到正确位置
                        file_path = os.path.join(os.path.dirname(__file__), "coding_task.json")
                        print(f"将响应内容写入到 {file_path} 文件中...")
                        with open(file_path, "w", encoding="utf-8") as f:
                            json.dump(task_data, f, ensure_ascii=False, indent=2)
                        print("文件写入成功！")
                    except json.JSONDecodeError:
                        print("响应内容不是有效的JSON格式，无法写入文件")
                        print(f"响应内容: {next_response.text}")
                else:
                    print(f"请求失败，无法获取任务数据，状态码: {next_response.status_code}")
            else:
                print(f"\n登录失败，错误码: {login_response_data.get('code')}")
                print(f"错误信息: {login_response_data.get('msg', '')}")
        except json.JSONDecodeError:
            print("\n响应体不是有效的JSON格式")
            print(f"响应内容: {login_response.text}")
    else:
        print("\n登录请求失败")
        print(f"响应内容: {login_response.text}")