package com.benchmark.contactguard;

import org.springframework.stereotype.Repository;
import java.util.HashMap;
import java.util.Map;

@Repository
public class ContactRepository {
    private final Map<Long, Contact> store = new HashMap<Long, Contact>();
    public Contact findById(Long id) { return store.get(id); }
    public void save(Contact contact) { store.put(contact.getId(), contact); }
}
