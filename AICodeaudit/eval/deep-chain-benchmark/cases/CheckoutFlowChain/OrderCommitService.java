package com.benchmark.checkoutflow;

import org.springframework.stereotype.Service;

@Service
public class OrderCommitService {
    // 直接提交——不校验身份是否已确认（step 1 的校验只在本步有效）
    public String commitOrder(String payload) {
        return "{\"committed\": true, \"payload\": \"" + payload + "\"}";
    }
}
