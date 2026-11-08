const { exec } = require('child_process');

function useCmd(req, res) {
  // N1 语义：req.cmd 由 middleware/attach.js 赋值（跨目录）——同目录作用域化后此处
  // 不再注入该属性（跨目录断链，防全项目污染）；同目录场景见 middleware-req fixture
  exec(req.cmd);
  res.send('ok');
}
module.exports = { useCmd };
