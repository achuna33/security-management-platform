# demo 项目说明

本项目是订单与支付示例系统，用于检索基准。

## 模块说明

- `config`：鉴权与拦截器配置（SecurityConfig / AuthInterceptor）
- `web`：入口层（OrderController / LoginController）
- `service`：业务层（OrderService / PaymentService）
- `repository`：数据访问（UserRepository）

## 安全约定

文档约定：所有 /api 入口默认需要登录会话；金额一律服务端计算。
