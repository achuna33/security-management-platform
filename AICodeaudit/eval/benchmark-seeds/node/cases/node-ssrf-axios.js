// 漏洞：SSRF——用户可控 URL 服务端请求（规则内 taint）
const axios = require('axios');
async function fetchPreview(req, res) {
  const url = req.query.url;
  const resp = await axios.get(url); // 未限制协议/内网地址
  res.send(resp.data);
}
