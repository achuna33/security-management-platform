// 漏洞：命令注入——用户输入进 exec（规则内 taint）
const { exec } = require('child_process');
function convert(req, res) {
  const file = req.body.file;
  exec(`convert ${file} -resize 50x50 out.png`, (err) => {
    if (err) return res.status(500).end();
    res.end('ok');
  });
}
