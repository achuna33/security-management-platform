package com.benchmark.dubbotrust;

import java.util.HashMap;
import java.util.Map;

public class ProfileDao {

    public String loadFullProfile(Long userId) {
        return "{\"id\":" + userId + ",\"email\":\"...\",\"phone\":\"...\",\"idcard\":\"...\"}";
    }

    public String loadPublicProfile(Long userId) {
        return "{\"id\":" + userId + ",\"name\":\"user\"}";
    }
}
