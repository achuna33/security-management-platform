package com.benchmark.rolefilter;

import java.util.HashMap;
import java.util.Map;

public class ConfigStore {

    private final Map<String, String> store = new HashMap<String, String>();

    public void save(String key, String value) {
        store.put(key, value);
    }
}
