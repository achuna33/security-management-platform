package com.benchmark.batchorder;

import org.springframework.stereotype.Repository;
import java.util.HashMap;
import java.util.Map;

@Repository
public class OrderRepository {

    private final Map<Long, Order> store = new HashMap<Long, Order>();

    public Order findById(Long id) { return store.get(id); }
}
