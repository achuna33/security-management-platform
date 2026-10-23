// 漏洞：路径穿越——用户输入 path.join 未归一校验（规则内 taint）
const fs = require('fs');
const path = require('path');
function download(req, res) {
  const name = req.query.name;
  res.sendFile(path.join(__dirname, 'uploads', name)); // ../ 可逃逸
}
