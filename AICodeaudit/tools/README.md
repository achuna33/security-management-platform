# tools 工具目录

本目录包含与 AICodeaudit 配套使用的离线/辅助工具。当前主要工具：**License 签发器**（`license-generator/`）。

---

## License 签发工具（license-generator）

用于在**厂商侧离线**为客户生成 `.lic` 授权文件。应用运行时仅内置 **公钥** 验签；**私钥** 不得进入 Git、Docker 镜像或客户环境。

### 前置条件

- 已安装 **OpenSSL**（生成密钥对）
- 已安装 **JDK 8+**（运行签发脚本）
- 本机 Maven 已解析过 `fastjson2` 依赖（首次可执行一次）：

```bash
mvn -f backend/pom.xml dependency:resolve
```

### 一、首次：生成密钥对

在仓库根目录执行（路径可按需调整）：

```bash
mkdir -p tools/license-generator/keys

# 生成私钥（2048 位；生产环境建议使用 4096）
openssl genrsa -out tools/license-generator/keys/private.pem 2048

# 导出公钥并放入后端（与验签逻辑配对）
openssl rsa -in tools/license-generator/keys/private.pem -pubout \
  -out backend/src/main/resources/license/public.pem
```

**安全要求**

- `tools/license-generator/keys/private.pem` 已加入 `.gitignore`，**禁止提交私钥**
- 私钥仅保存在厂商签发机或 HSM，客户部署包中只含公钥

更换密钥对后，须重新构建/发布后端，并为客户重新签发全部 `.lic` 文件。

### 二、签发 .lic 文件

进入签发脚本目录并执行：

```bash
chmod +x tools/license-generator/generate.sh

./tools/license-generator/generate.sh \
  <私钥路径> \
  "<客户名称>" \
  <到期日YYYY-MM-DD> \
  <输出.lic路径>
```

**参数说明**

| 参数 | 必填 | 说明 |
|------|------|------|
| 私钥路径 | 是 | 如 `tools/license-generator/keys/private.pem` |
| 客户名称 | 是 | 写入 license，用于管理识别 |
| 到期日 | 是 | 本地日期，格式 `YYYY-MM-DD`（UTC 当日 23:59:59 到期） |
| 输出路径 | 否 | 默认写入仓库根目录 `license.lic` |

**示例**

```bash
./tools/license-generator/generate.sh \
  tools/license-generator/keys/private.pem \
  "某某科技有限公司" \
  2027-12-31 \
  ./customer-acme.lic
```

成功后会输出 `licenseId`、`expiresAt` 等信息；将生成的 `.lic` 文件交付客户即可。

### 三、脚本原理（generate.sh）

1. 使用 `~/.m2` 中的 `fastjson2` 与 `GenerateLicense.java` 编译临时 class
2. 构造业务 payload（`product=AICodeaudit`、客户名、签发/到期时间等）
3. 对 payload 的 Base64 字节做 **RSA-SHA256** 签名，输出 JSON 信封文件

也可直接调用 Java（需自行配置 classpath）：

```bash
java -cp "tools/license-generator/build:<fastjson2.jar>" GenerateLicense \
  tools/license-generator/keys/private.pem \
  "客户名称" \
  2027-12-31 \
  customer.lic
```

### 四、客户侧激活流程

1. 浏览器打开系统 **`/license`** 页面（**无需登录**）
2. 上传厂商提供的 `.lic` 文件
3. 提示授权成功后，访问 **`/login`**，使用超级管理员账号登录
4. 授权到期后无法登录，需再次在 `/license` 上传新证（或由已登录超级管理员在 **系统设置 → 授权许可** 中更换）

### 五、可选配置（部署侧）

| 配置项 | 说明 |
|--------|------|
| `license.enforcement.enabled` | 本地开发可 `false`；`docker` / 生产 profile **强制开启** |
| `license.bootstrap.secret` | 若配置，bootstrap 上传需请求头 `X-License-Bootstrap-Secret` |
| `license.bootstrap.upload-rate-limit-per-hour` | 无 license 时免登录上传的 IP 限流（默认 10 次/小时） |

### 六、常见问题

**Q：`Private key not found`**

确认私钥路径正确，且未将私钥误删；按「一、生成密钥对」重新生成（需同步更新公钥并重新签发 license）。

**Q：`Run: mvn -f backend/pom.xml dependency:resolve`**

本机 Maven 仓库缺少 fastjson2，在仓库根目录执行上述命令后再运行 `generate.sh`。

**Q：客户上传后提示 `INVALID_SIGNATURE`**

- 签发所用私钥与当前后端 `public.pem` 不匹配（换过密钥未重新签发）
- `.lic` 文件被编辑或损坏，需重新导出原始文件

**Q：客户上传后提示 `EXPIRED`**

到期日已过，使用新的到期日重新签发。

**Q：开发环境不想每次上传 license**

在 `application.properties` 设置 `license.enforcement.enabled=false`（仅非 docker/prod profile 生效）。

---

更多实现细节见 [`license-generator/README.md`](license-generator/README.md) 与 [`backend/README.md`](../backend/README.md) 中的「商业授权」章节。
