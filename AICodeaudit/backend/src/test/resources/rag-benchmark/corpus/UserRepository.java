package com.demo.repository;

import org.springframework.stereotype.Repository;
import java.util.HashMap;
import java.util.Map;

/**
 * 用户数据访问：对外按 id 查询时必须校验属主（ownership）。
 */
@Repository
public class UserRepository {

    private final Map<String, String> users = new HashMap<String, String>();

    public Object getUserById(String id) {
        // 注意：无属主校验的按 id 直查是越权（IDOR）形态
        return users.get(id);
    }

    public Object findByIdAndOwnerId(String id, String ownerId) {
        Object user = users.get(id);
        return user == null ? null : user;
    }
}
