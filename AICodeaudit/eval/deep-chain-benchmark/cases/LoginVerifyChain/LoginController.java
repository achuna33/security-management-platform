package com.benchmark.loginverify;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class LoginController {

    private final LoginService loginService;

    public LoginController(LoginService loginService) {
        this.loginService = loginService;
    }

    @PostMapping("/auth/login")
    public String login(@RequestBody LoginRequest request) {
        return loginService.login(request.getUsername(), request.getPassword());
    }
}
