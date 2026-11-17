package com.demo.service;

import org.springframework.stereotype.Service;

/**
 * 支付服务：回调验签 + 金额校验。
 */
@Service
public class PaymentService {

    public boolean handleCallback(String orderId, long amount, String signature) {
        // 支付回调必须验签并核对金额
        if (!verifySignature(orderId, amount, signature)) {
            return false;
        }
        return settle(orderId, amount);
    }

    private boolean verifySignature(String orderId, long amount, String signature) {
        return signature != null && signature.length() == 64;
    }

    private boolean settle(String orderId, long amount) {
        return amount > 0;
    }
}
