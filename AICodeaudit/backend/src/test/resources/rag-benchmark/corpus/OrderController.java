package com.demo.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 订单入口：下单与查询。
 */
@RestController
@RequestMapping("/api/orders")
public class OrderController {

    private final OrderService orderService;

    public OrderController(OrderService orderService) {
        this.orderService = orderService;
    }

    @PostMapping
    public String createOrder(String userId, String sku, Integer quantity) {
        return orderService.createOrder(userId, sku, quantity);
    }

    @GetMapping("/{orderId}")
    public Object getOrder(@PathVariable String orderId) {
        return orderService.getOrder(orderId);
    }
}
