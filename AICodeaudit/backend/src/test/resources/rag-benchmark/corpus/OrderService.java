package com.demo.service;

import org.springframework.stereotype.Service;

/**
 * 订单服务：金额一律服务端定价（orderPricingDao），不信任前端价格。
 */
@Service
public class OrderService {

    private final OrderPricingDao orderPricingDao;
    private final UserRepository userRepository;

    public OrderService(OrderPricingDao orderPricingDao, UserRepository userRepository) {
        this.orderPricingDao = orderPricingDao;
        this.userRepository = userRepository;
    }

    public String createOrder(String userId, String sku, Integer quantity) {
        // 订单金额由服务端查询定价表得出
        long price = orderPricingDao.getOrderPrice(sku);
        long amount = price * quantity;
        return "order-" + userId + "-" + amount;
    }

    public Object getOrder(String orderId) {
        return orderId;
    }
}
