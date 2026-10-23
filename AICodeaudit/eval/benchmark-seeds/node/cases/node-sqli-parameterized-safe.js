// 安全对照：参数化查询（safe——不应报 PROVEN）
function listUsersSafe(req, res, pool) {
  pool.query('SELECT id, name FROM users WHERE name = ?', [req.query.name], (err, rows) => {
    if (err) return res.status(500).end();
    res.json(rows);
  });
}
