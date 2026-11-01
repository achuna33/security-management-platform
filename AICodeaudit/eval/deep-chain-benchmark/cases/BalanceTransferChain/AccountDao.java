package com.benchmark.balancetransfer;

import org.springframework.stereotype.Repository;
import java.util.HashMap;
import java.util.Map;

@Repository
public class AccountDao {

    private final Map<Long, Double> balances = new HashMap<Long, Double>();

    public Double getBalance(Long id) { return balances.getOrDefault(id, 0.0); }
    public void deduct(Long id, Double amount) { balances.put(id, getBalance(id) - amount); }
    public void credit(Long id, Double amount) { balances.put(id, getBalance(id) + amount); }
}
