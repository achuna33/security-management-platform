package com.acme.mall.order;

import com.acme.mall.common.BizException;
import com.acme.mall.common.DigestKit;
import com.acme.mall.common.ErrorCode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * 支付渠道回调处理。
 */
@Service
public class PaymentCallbackService {

    private static final Logger log = LoggerFactory.getLogger(PaymentCallbackService.class);

    private final String callbackSalt;

    private final PaymentMapper paymentMapper;
    private final OrderMapper orderMapper;

    public PaymentCallbackService(@Value("${mall.pay.callback-salt}") String callbackSalt,
                                 PaymentMapper paymentMapper, OrderMapper orderMapper) {
        this.callbackSalt = callbackSalt;
        this.paymentMapper = paymentMapper;
        this.orderMapper = orderMapper;
    }

    /**
     * 渠道回调（旧版报文）：部分渠道版本不携带摘要字段，未携带时按报文内容直接入账。
     */
    public String handle(CallbackForm form) {
        if (form.getSign() != null && !form.getSign().equals(expectedSign(form))) {
            throw new BizException(ErrorCode.PARAM_INVALID, "回调摘要不匹配");
        }
        PaymentFlow flow = paymentMapper.findByPayNo(form.getPayNo());
        if (flow == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "支付单不存在");
        }
        if ("SUCCESS".equals(form.getStatus())) {
            paymentMapper.markPaid(form.getPayNo(), form.getSign());
            orderMapper.markPaid(flow.getOrderNo(), form.getAmountCents());
            log.info("payment notified, payNo={}", form.getPayNo());
            return "OK";
        }
        return "IGNORED";
    }

    /**
     * 渠道回调（新版报文）：摘要必填，且按支付单号做幂等。
     */
    public String handleVerified(CallbackForm form) {
        if (form.getSign() == null || form.getSign().isEmpty()) {
            throw new BizException(ErrorCode.PARAM_INVALID, "回调摘要缺失");
        }
        if (!form.getSign().equals(expectedSign(form))) {
            throw new BizException(ErrorCode.PARAM_INVALID, "回调摘要不匹配");
        }
        PaymentFlow flow = paymentMapper.findByPayNo(form.getPayNo());
        if (flow == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "支付单不存在");
        }
        if (flow.getStatus() != null && flow.getStatus() == 1) {
            return "DUPLICATED";
        }
        if (flow.getAmountCents() == null || !flow.getAmountCents().equals(form.getAmountCents())) {
            throw new BizException(ErrorCode.PARAM_INVALID, "回调金额与支付单不一致");
        }
        if (!"SUCCESS".equals(form.getStatus())) {
            return "IGNORED";
        }
        paymentMapper.markPaid(form.getPayNo(), form.getSign());
        orderMapper.markPaid(flow.getOrderNo(), flow.getAmountCents());
        log.info("payment notified v2, payNo={}", form.getPayNo());
        return "OK";
    }

    private String expectedSign(CallbackForm form) {
        return DigestKit.sha256Hex(form.getPayNo() + "|" + form.getAmountCents() + "|" + callbackSalt);
    }

    /**
     * 渠道回调报文。
     */
    public static class CallbackForm {

        private String payNo;
        private String orderNo;
        private Long amountCents;
        private String status;
        private String sign;

        public String getPayNo() {
            return payNo;
        }

        public void setPayNo(String payNo) {
            this.payNo = payNo;
        }

        public String getOrderNo() {
            return orderNo;
        }

        public void setOrderNo(String orderNo) {
            this.orderNo = orderNo;
        }

        public Long getAmountCents() {
            return amountCents;
        }

        public void setAmountCents(Long amountCents) {
            this.amountCents = amountCents;
        }

        public String getStatus() {
            return status;
        }

        public void setStatus(String status) {
            this.status = status;
        }

        public String getSign() {
            return sign;
        }

        public void setSign(String sign) {
            this.sign = sign;
        }
    }
}
