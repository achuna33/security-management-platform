package com.benchmark.priceoverride;

import org.springframework.stereotype.Service;

@Service
public class PaymentService {

    private final OrderPriceDao orderPriceDao;
    private final PaymentDao paymentDao;

    public PaymentService(OrderPriceDao orderPriceDao, PaymentDao paymentDao) {
        this.orderPriceDao = orderPriceDao;
        this.paymentDao = paymentDao;
    }

    // 客户端可控金额直接入库——不与订单实际价格比对（客户端信任逻辑漏洞）
    public String createPayment(Long orderId, Double amount) {
        Double serverPrice = orderPriceDao.getOrderPrice(orderId);
        paymentDao.create(orderId, amount);
        return "{\"paymentId\": \"created\", \"amount\": " + amount + "}";
    }
}
