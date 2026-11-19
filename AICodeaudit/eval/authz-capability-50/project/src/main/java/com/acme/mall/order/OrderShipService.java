package com.acme.mall.order;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.springframework.stereotype.Service;

/**
 * 商家发货。
 */
@Service
public class OrderShipService {

    private final OrderMapper orderMapper;

    public OrderShipService(OrderMapper orderMapper) {
        this.orderMapper = orderMapper;
    }

    /**
     * 订单发货：已取消的订单不允许发货，其余状态直接进入发货态。
     */
    public String ship(Long orderId) {
        OrderMain order = orderMapper.findById(orderId);
        if (order == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "订单不存在");
        }
        if (order.getStatus() == OrderMain.STATUS_CANCELLED) {
            throw new BizException(ErrorCode.STATUS_NOT_ALLOWED, "已取消的订单不能发货");
        }
        orderMapper.updateStatus(orderId, OrderMain.STATUS_SHIPPED);
        return "LB" + System.currentTimeMillis();
    }
}
