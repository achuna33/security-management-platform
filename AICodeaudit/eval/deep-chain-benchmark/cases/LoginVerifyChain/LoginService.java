package com.benchmark.loginverify;

import org.springframework.stereotype.Service;

@Service
public class LoginService {

    private final CredentialDao credentialDao;

    public LoginService(CredentialDao credentialDao) {
        this.credentialDao = credentialDao;
    }

    public String login(String username, String password) {
        String stored = credentialDao.getPassword(username);
        // 非常量时间比较——计时侧信道可逐字符猜口令（逻辑漏洞）
        if (stored != null && stored.equals(password)) {
            return "{\"token\": \"issued\"}";
        }
        return "{\"error\": \"invalid\"}";
    }
}
