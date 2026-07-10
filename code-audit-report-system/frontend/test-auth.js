// 测试前端认证状态
console.log('Testing authentication status...');

// 检查localStorage中的token
const token = localStorage.getItem('token');
console.log('Token in localStorage:', token ? 'Found' : 'Not found');

// 如果有token，测试API请求
if (token) {
  console.log('Testing API request with token...');
  
  fetch('/api/requirements', {
    headers: {
      'Authorization': `Bearer ${token}`,
      'Content-Type': 'application/json'
    }
  })
  .then(response => {
    console.log('API response status:', response.status);
    if (response.ok) {
      return response.json();
    } else {
      throw new Error('API request failed');
    }
  })
  .then(data => {
    console.log('API response data:', data.length > 0 ? `Found ${data.length} items` : 'Empty');
  })
  .catch(error => {
    console.error('API request error:', error);
  });
} else {
  console.log('No token found, please login first.');
}
