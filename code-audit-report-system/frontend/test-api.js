// 测试API调用的脚本
const API_BASE_URL = 'http://localhost:8080/api';

// 测试创建漏洞
async function testCreateVulnerability() {
  try {
    console.log('开始测试创建漏洞...');
    
    const response = await fetch(`${API_BASE_URL}/owasp-top10`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        // 如果需要认证，可以在这里添加token
        'Authorization': 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiIsImV4cCI6MTc2NjQ4NDI4NywiaWF0IjoxNzY1ODc5NDg3LCJqdGkiOiIxIn0.VILUqB6yCygNWkQj8UDL65TqL1kFsrGGMTgER5x6KlU'
      },
      body: JSON.stringify({
        category: 'A12',
        name: '测试漏洞',
        description: '这是一个测试漏洞',
        severity: 'HIGH',
        remediation: '修复方法',
        attackExample: '攻击示例'
      })
    });
    
    console.log('响应状态:', response.status);
    const data = await response.json();
    console.log('响应数据:', data);
    
    console.log('测试创建漏洞成功！');
    return data;
  } catch (error) {
    console.error('测试创建漏洞失败:', error);
    throw error;
  }
}

// 运行测试
testCreateVulnerability();