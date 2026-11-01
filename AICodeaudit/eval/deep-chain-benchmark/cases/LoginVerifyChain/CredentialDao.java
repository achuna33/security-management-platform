package com.benchmark.loginverify;

import org.springframework.stereotype.Repository;
import java.util.HashMap;
import java.util.Map;

@Repository
public class CredentialDao {
    private final Map<String, String> passwords = new HashMap<String, String>();
    public String getPassword(String username) { return passwords.get(username); }
}
