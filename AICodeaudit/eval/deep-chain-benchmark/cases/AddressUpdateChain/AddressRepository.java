package com.benchmark.addressupdate;

import org.springframework.stereotype.Repository;
import java.util.HashMap;
import java.util.Map;

@Repository
public class AddressRepository {

    private final Map<Long, Address> store = new HashMap<Long, Address>();

    public Address findById(Long id) { return store.get(id); }
    public void save(Address address) { store.put(address.getId(), address); }
}
