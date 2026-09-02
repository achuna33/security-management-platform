// package com.codeaudit.code_audit_backend.utils;

// import java.util.Map;

// public class DifyClientTestMain {

//     private static final String DIFY_API_KEY = "app-bklu8TTPbPAtETmmoqmauhOd";
//     private static final String DIFY_API_URL = "http://localhost/v1/chat-messages";

//     public static void main(String[] args) {
//         // 创建 DifyClient 实例
//         DifyClient difyClient = new DifyClient(DIFY_API_KEY, DIFY_API_URL);

//         // 构建测试消息
//         String message = "## 输入信息\n" +
//                 "1. 疑似漏洞类型：SQL注入\n" +
//                 "2. 漏洞核心Sink点：PreparedStatement.execute()\n" +
//                 "3. 调用栈完整数据：api.java→userService.java→dbUtils.java:25\n" +
//                 "4. 审计代码为： ···String sql = \"SELECT * FROM users WHERE id = \" + userId; PreparedStatement stmt = conn.prepareStatement(sql); stmt.execute();···";

//         // 发送消息
//         Map<String, Object> response = difyClient.sendMessage(message);

//         // 打印响应
//         System.out.println("Dify response: " + response);

//         // 验证响应
//         if (response != null) {
//             System.out.println("测试成功：消息发送成功");
//         } else {
//             System.out.println("测试失败：消息发送失败");
//         }

//         // 测试带用户 ID 的消息发送
//         String messageWithUserId = "## 输入信息\n" +
//                 "1. 疑似漏洞类型：XSS\n" +
//                 "2. 漏洞核心Sink点：response.getWriter().println()\n" +
//                 "3. 调用栈完整数据：controller.java→service.java→view.java:15\n" +
//                 "4. 审计代码为： ···String userInput = request.getParameter(\"name\"); response.getWriter().println(\"Hello, \" + userInput);···";

//         Map<String, Object> responseWithUserId = difyClient.sendMessage(messageWithUserId, "test-user-123");
//         System.out.println("Dify response with user ID: " + responseWithUserId);

//         if (responseWithUserId != null) {
//             System.out.println("测试成功：带用户 ID 的消息发送成功");
//         } else {
//             System.out.println("测试失败：带用户 ID 的消息发送失败");
//         }
//     }
// }