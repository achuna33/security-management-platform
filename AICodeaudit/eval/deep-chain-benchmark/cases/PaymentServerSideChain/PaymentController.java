package com.benchmark.paymentserverside;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class PaymentController {

    private final PaymentService paymentService;

    public PaymentController(PaymentService paymentService) {
        this.paymentService = paymentService;
    }

    @PostMapping("/payment/create-server")
    public String create(@RequestBody PaymentRequest request) {
        return paymentService.createPayment(request.getOrderId());
    }
}
