// package com.codeaudit.code_audit_backend.utils;

// import org.junit.jupiter.api.Test;

// import java.util.Map;

// public class DifyClientTest {

//     private static final String DIFY_API_KEY = "app-bklu8TTPbPAtETmmoqmauhOd";
//     private static final String DIFY_API_URL = "http://localhost/v1/chat-messages";

//     @Test
//     public void testSendMessage() {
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
//         assert response != null;
//     }

//     @Test
//     public void testSendMessageWithUserId() {
//         // 创建 DifyClient 实例
//         DifyClient difyClient = new DifyClient(DIFY_API_KEY, DIFY_API_URL);

//         // 构建测试消息
//         String message = "## 输入信息\n" +
//                 "1. 疑似漏洞类型：XSS\n" +
//                 "2. 漏洞核心Sink点：response.getWriter().println()\n" +
//                 "3. 调用栈完整数据：controller.java→service.java→view.java:15\n" +
//                 "4. 审计代码为： ···String userInput = request.getParameter(\"name\"); response.getWriter().println(\"Hello, \" + userInput);···";

//         // 发送消息，指定用户 ID
//         Map<String, Object> response = difyClient.sendMessage(message, "test-user-123");

//         // 打印响应
//         System.out.println("Dify response with user ID: " + response);

//         // 验证响应
//         assert response != null;
//     }
// }