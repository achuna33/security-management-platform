package com.benchmark.securityconfig;

import org.springframework.stereotype.Repository;
import java.util.ArrayList;
import java.util.List;

@Repository
public class UserRepository {

    public List<String> findAllUsernames() {
        List<String> names = new ArrayList<String>();
        names.add("alice");
        names.add("bob");
        names.add("charlie");
        return names;
    }
}
