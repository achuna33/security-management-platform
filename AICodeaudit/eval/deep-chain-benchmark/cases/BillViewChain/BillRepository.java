package com.benchmark.bill;

import org.springframework.stereotype.Repository;
import java.util.HashMap;
import java.util.Map;

@Repository
public class BillRepository {

    private final Map<Long, Bill> store = new HashMap<Long, Bill>();

    public Bill findById(Long id) {
        return store.get(id);
    }
}
