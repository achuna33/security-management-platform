package com.benchmark.invoice;

import org.springframework.stereotype.Repository;
import java.util.HashMap;
import java.util.Map;

@Repository
public class InvoiceRepository {

    private final Map<Long, Invoice> store = new HashMap<Long, Invoice>();

    public Invoice findById(Long id) {
        return store.get(id);
    }
}
