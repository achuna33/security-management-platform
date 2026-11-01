package com.benchmark.accountdetail;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/accounts")
public class AccountDetailController {

    private final AccountDetailService accountDetailService;

    public AccountDetailController(AccountDetailService accountDetailService) {
        this.accountDetailService = accountDetailService;
    }

    @GetMapping("/detail")
    public String detail(@RequestParam("userId") Long userId) {
        // userId 是客户端可控参数——service 直接用它查库（不校验 session 身份）
        return accountDetailService.loadAccountDetail(userId);
    }
}
