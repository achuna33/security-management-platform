package com.benchmark.checkoutflow;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/checkout")
public class CheckoutController {

    private final CheckoutFlowService checkoutFlowService;

    public CheckoutController(CheckoutFlowService checkoutFlowService) {
        this.checkoutFlowService = checkoutFlowService;
    }

    @PostMapping("/step")
    public String step(@RequestBody StepRequest request) {
        return checkoutFlowService.executeStep(request.getStepNumber(), request.getPayload());
    }
}
