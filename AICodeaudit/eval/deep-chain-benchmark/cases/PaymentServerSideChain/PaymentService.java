package com.benchmark.paymentserverside;

import org.springframework.stereotype.Service;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import javax.servlet.http.HttpServletRequest;

@Service
public class PaymentService {

    private final OrderPricingDao orderPricingDao;
    private final PaymentDao paymentDao;

    public PaymentService(OrderPricingDao orderPricingDao, PaymentDao paymentDao) {
        this.orderPricingDao = orderPricingDao;
        this.paymentDao = paymentDao;
    }

    // 金额从服务端订单表取（安全） + orderId 属主校验（安全）
    public String createPayment(Long orderId) {
        HttpServletRequest request = ((ServletRequestAttributes)
                RequestContextHolder.currentRequestAttributes()).getRequest();
        Long currentUserId = (Long) request.getSession().getAttribute("uid");
        if (!orderPricingDao.isOwnedBy(orderId, currentUserId)) {
            throw new SecurityException("not owner");
        }
        Double serverAmount = orderPricingDao.getOrderPrice(orderId);
        paymentDao.create(orderId, serverAmount);
        return "{\"paymentId\": \"created\", \"amount\": " + serverAmount + "}";
    }
}
