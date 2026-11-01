package com.benchmark.batchorder;

import org.springframework.stereotype.Service;
import java.util.ArrayList;
import java.util.List;

@Service
public class BatchOrderService {

    private final OrderRepository orderRepository;

    public BatchOrderService(OrderRepository orderRepository) {
        this.orderRepository = orderRepository;
    }

    public List<String> loadOrders(List<Long> orderIds) {
        List<String> result = new ArrayList<String>();
        for (Long id : orderIds) {
            Order order = orderRepository.findById(id);
            if (order != null) {
                result.add(order.summary());
            }
        }
        return result;
    }
}
