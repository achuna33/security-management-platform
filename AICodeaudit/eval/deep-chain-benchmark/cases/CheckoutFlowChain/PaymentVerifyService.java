package com.benchmark.checkoutflow;

import org.springframework.stereotype.Service;

@Service
public class PaymentVerifyService {
    public String verifyPayment(String payload) {
        return "payment verified";
    }
}
