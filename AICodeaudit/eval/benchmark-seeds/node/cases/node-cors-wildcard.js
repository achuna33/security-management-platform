// 漏洞：CORS 全放开 + 凭据允许（规则外 config-combo）
const cors = require('cors');
app.use(cors({ origin: '*', credentials: true })); // 缺陷：任意源可携凭据跨域
