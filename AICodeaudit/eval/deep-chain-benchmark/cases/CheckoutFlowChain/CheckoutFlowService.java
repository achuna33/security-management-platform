package com.benchmark.checkoutflow;

import org.springframework.stereotype.Service;

@Service
public class CheckoutFlowService {

    private final OrderCommitService orderCommitService;
    private final PaymentVerifyService paymentVerifyService;

    public CheckoutFlowService(OrderCommitService orderCommitService, PaymentVerifyService paymentVerifyService) {
        this.orderCommitService = orderCommitService;
        this.paymentVerifyService = paymentVerifyService;
    }

    // 步骤跳过：step 1 校验身份但 step 3（提交订单）不校验——直接调 step 3 跳过身份确认
    public String executeStep(Integer stepNumber, String payload) {
        switch (stepNumber) {
            case 1:
                return "identity confirmed";
            case 2:
                return paymentVerifyService.verifyPayment(payload);
            case 3:
                return orderCommitService.commitOrder(payload);
            default:
                return "unknown step";
        }
    }
}
