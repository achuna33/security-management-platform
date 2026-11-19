package com.acme.mall.order;

import org.springframework.stereotype.Service;

import java.util.List;

/**
 * 订单导出（财务与运营对账用）。
 */
@Service
public class OrderExportService {

    private final OrderMapper orderMapper;

    public OrderExportService(OrderMapper orderMapper) {
        this.orderMapper = orderMapper;
    }

    /**
     * 全量订单分批导出。
     */
    public List<OrderMain> streamAll(int page, int size) {
        return orderMapper.listRecent(Math.max(0, page - 1) * size, size);
    }

    /**
     * 可导出总量。
     */
    public long countAll() {
        return orderMapper.countAll();
    }
}
