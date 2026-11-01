package com.benchmark.paymentserverside;

import org.springframework.stereotype.Repository;
import java.util.HashMap;
import java.util.Map;

@Repository
public class OrderPricingDao {
    private final Map<Long, Double> prices = new HashMap<Long, Double>();
    private final Map<Long, Long> owners = new HashMap<Long, Long>();

    public Double getOrderPrice(Long orderId) { return prices.getOrDefault(orderId, 0.0); }
    public boolean isOwnedBy(Long orderId, Long userId) {
        return userId != null && userId.equals(owners.get(orderId));
    }
}
