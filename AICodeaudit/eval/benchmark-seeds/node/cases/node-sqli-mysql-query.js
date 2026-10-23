// 漏洞：SQL 注入——req.query 直接拼接（规则内 taint）
const mysql = require('mysql2');
function listUsers(req, res, pool) {
  const name = req.query.name;
  pool.query("SELECT * FROM users WHERE name = '" + name + "'", (err, rows) => {
    if (err) return res.status(500).end();
    res.json(rows);
  });
}
