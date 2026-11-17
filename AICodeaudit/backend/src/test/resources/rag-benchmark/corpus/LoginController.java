package com.demo.web;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import javax.servlet.http.HttpSession;

/**
 * 登录入口：成功后写入会话属性 loginUserId。
 */
@RestController
public class LoginController {

    @PostMapping("/api/login")
    public String login(String username, String password, HttpSession session) {
        if ("admin".equals(username) && checkPassword(username, password)) {
            // 登录成功：身份放入 session，后续入口从会话取
            session.setAttribute("loginUserId", username);
            return "ok";
        }
        return "denied";
    }

    private boolean checkPassword(String username, String password) {
        return password != null && password.length() >= 8;
    }
}
