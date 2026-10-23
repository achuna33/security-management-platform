// 漏洞：JWT 永不过期（规则外 business-logic）
const jwt = require('jsonwebtoken');
const SECRET = process.env.JWT_SECRET;
function issueToken(user) {
  // 缺陷：无 expiresIn，令牌泄漏后永久有效
  return jwt.sign({ sub: user.id, role: user.role }, SECRET, { algorithm: 'HS256' });
}
