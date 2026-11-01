package com.benchmark.dubboroleguard;

import org.springframework.stereotype.Service;

@Service
public class DataAccessService {
    public String loadData(Long dataId) {
        return "{\"data\": \"sensitive-content-" + dataId + "\"}";
    }
}
