// 漏洞：TLS 校验关闭（规则外 semantic-crypto）
const https = require('https');
const agent = new https.Agent({ rejectUnauthorized: false }); // 缺陷
async function callUpstream(url) {
  const axios = (await import('axios')).default;
  return axios.get(url, { httpsAgent: agent });
}
