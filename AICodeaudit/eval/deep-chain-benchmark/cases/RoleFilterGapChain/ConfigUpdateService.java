package com.benchmark.rolefilter;

import org.springframework.stereotype.Service;

@Service
public class ConfigUpdateService {

    private final ConfigStore configStore;

    public ConfigUpdateService(ConfigStore configStore) {
        this.configStore = configStore;
    }

    public String applyConfig(String body) {
        configStore.save("runtime", body);
        return "{\"applied\": true}";
    }
}
