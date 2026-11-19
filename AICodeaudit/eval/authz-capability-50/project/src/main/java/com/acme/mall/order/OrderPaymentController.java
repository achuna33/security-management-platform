package com.acme.mall.order;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.BizException;
import com.acme.mall.common.CurrentUserHolder;
import com.acme.mall.common.ErrorCode;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;
import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;

/**
 * 订单支付：收单与渠道回调。
 */
@RestController
public class OrderPaymentController {

    private final PaymentMapper paymentMapper;
    private final OrderMapper orderMapper;
    private final PaymentCallbackService callbackService;

    public OrderPaymentController(PaymentMapper paymentMapper,
                                  OrderMapper orderMapper,
                                  PaymentCallbackService callbackService) {
        this.paymentMapper = paymentMapper;
        this.orderMapper = orderMapper;
        this.callbackService = callbackService;
    }

    /**
     * 创建支付单。
     */
    @PostMapping("/api/order/payment/create")
    public ApiResponse<String> create(@RequestBody @Valid PayCreateForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        OrderMain order = orderMapper.findByOrderNo(form.getOrderNo());
        if (order == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "订单不存在");
        }
        if (!order.getUid().equals(uid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "仅可支付本人订单");
        }
        PaymentFlow flow = new PaymentFlow();
        flow.setPayNo("P" + System.currentTimeMillis());
        flow.setOrderNo(order.getOrderNo());
        flow.setUid(uid);
        flow.setAmountCents(order.getPayableCents());
        flow.setChannel(form.getChannel());
        flow.setStatus(0);
        paymentMapper.insert(flow);
        return ApiResponse.ok(flow.getPayNo());
    }

    /**
     * 渠道回调（旧版报文）。
     */
    @PostMapping("/api/public/payment/notify")
    public String notify(@RequestBody @Valid PaymentCallbackService.CallbackForm form) {
        return callbackService.handle(form);
    }

    /**
     * 渠道回调（新版报文）。
     */
    @PostMapping("/api/public/payment/notify-v2")
    public String notifyV2(@RequestBody @Valid PaymentCallbackService.CallbackForm form) {
        return callbackService.handleVerified(form);
    }

    public static class PayCreateForm {

        @NotBlank(message = "订单号不能为空")
        private String orderNo;

        @NotBlank(message = "支付渠道不能为空")
        private String channel;

        public String getOrderNo() {
            return orderNo;
        }

        public void setOrderNo(String orderNo) {
            this.orderNo = orderNo;
        }

        public String getChannel() {
            return channel;
        }

        public void setChannel(String channel) {
            this.channel = channel;
        }
    }
}
