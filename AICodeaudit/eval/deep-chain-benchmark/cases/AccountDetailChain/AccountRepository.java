package com.benchmark.accountdetail;

import org.springframework.stereotype.Repository;
import java.util.HashMap;
import java.util.Map;

@Repository
public class AccountRepository {

    private final Map<Long, Account> store = new HashMap<Long, Account>();

    public Account findById(Long id) {
        return store.get(id);
    }
}
