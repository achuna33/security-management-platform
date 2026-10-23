// 漏洞：弱哈希——MD5 存口令（规则外 semantic-crypto）
const crypto = require('crypto');
function hashPassword(password) {
  return crypto.createHash('md5').update(password).digest('hex'); // 应 bcrypt/argon2
}
