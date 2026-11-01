package com.benchmark.priceoverride;

import org.springframework.stereotype.Repository;
import java.util.HashMap;
import java.util.Map;

@Repository
public class OrderPriceDao {
    private final Map<Long, Double> prices = new HashMap<Long, Double>();
    public Double getOrderPrice(Long orderId) { return prices.getOrDefault(orderId, 0.0); }
}
