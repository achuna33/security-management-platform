package com.lab.war.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

/**
 * 对照（安全）：注解 Controller 使用参数化查询，@RequestParam 仅进占位符。
 * 期望：不报 SQL_INJECTION。
 */
@RestController
public class SafeQueryController {

    @GetMapping("/api/user")
    public String findUser(@RequestParam("id") String id) throws Exception {
        Connection connection = DriverManager.getConnection("jdbc:mysql://localhost/lab");
        PreparedStatement statement = connection.prepareStatement("select * from users where id = ?");
        statement.setString(1, id);
        ResultSet resultSet = statement.executeQuery();
        return resultSet.next() ? resultSet.getString(2) : "none";
    }
}
