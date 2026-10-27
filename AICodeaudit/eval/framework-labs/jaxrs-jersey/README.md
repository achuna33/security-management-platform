# jaxrs-jersey（JAX-RS 靶场）

JAX-RS（Jersey 2.x）资源工程：`@Path` 类/方法路由 + JAX-RS 绑定注解（@QueryParam/@FormParam/@PathParam）。依赖仅声明，SCA 会照常识别 jersey 组件。

## 结构

| 文件 | 形态 | 期望 |
|---|---|---|
| `resource/ToolResource.java` | @GET + @QueryParam → Runtime.exec | **COMMAND_INJECTION 命中** |
| `resource/UserResource.java` | @POST + @FormParam → Statement 拼接 | **SQL_INJECTION 命中** |
| `resource/OrderResource.java` | @PathParam/@QueryParam → PreparedStatement | 反例：不报 |

## 使用

打源码 zip 上传扫描（语言 JAVA 源码，默认 INTERNAL 引擎），核对 `expected-findings.md`。
