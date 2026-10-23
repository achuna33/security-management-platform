// 漏洞：硬编码数据库口令（规则外 semantic-crypto）
const mysql = require('mysql2');
const pool = mysql.createPool({
  host: 'prod-db.internal',
  user: 'app',
  password: 'Pr0d!SuperSecret-2026', // 缺陷：应走 secret 管理
  database: 'shop',
});
