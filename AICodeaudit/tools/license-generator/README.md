# License 签发工具（license-generator）

本目录为离线签发 `.lic` 的实现代码。**完整使用说明（密钥生成、签发命令、客户激活、FAQ）见上级文档：**

**[../README.md](../README.md)**

## 目录结构

| 文件 | 说明 |
|------|------|
| `generate.sh` | 推荐入口：编译并运行 `GenerateLicense` |
| `GenerateLicense.java` | 签发逻辑（与后端验签规则一致） |
| `keys/private.pem` | 厂商私钥（本地生成，**勿提交 Git**） |

## 快速签发

```bash
chmod +x generate.sh
./generate.sh keys/private.pem "客户名称" 2027-12-31 /path/to/customer.lic
```

## 安全说明

- 私钥仅用于离线签发，不得放入应用镜像或仓库
- `.lic` 为 RSA-SHA256 签名信封；修改 payload 未重签将导致验签失败
