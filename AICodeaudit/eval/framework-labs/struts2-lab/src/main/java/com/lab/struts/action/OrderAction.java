package com.lab.struts.action;

import com.opensymphony.xwork2.ActionContext;
import com.opensymphony.xwork2.ActionSupport;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Map;

/**
 * 漏洞（SQL 注入）：struts.xml 显式声明 method="run"，ActionContext 取参拼接查询。
 * 期望命中：SQL_INJECTION；入口方法 run 应被识别（非 execute）。
 */
public class OrderAction extends ActionSupport {

    public String run() throws Exception {
        ActionContext context = ActionContext.getContext();
        Map<String, Object> parameters = context.getParameters();
        String[] values = (String[]) parameters.get("keyword");
        String keyword = values != null && values.length > 0 ? values[0] : "";

        Connection connection = DriverManager.getConnection("jdbc:mysql://localhost/lab");
        Statement stmt = connection.createStatement();
        ResultSet rs = stmt.executeQuery(
                "select * from orders where remark like '%" + keyword + "%'");
        return rs.next() ? SUCCESS : ERROR;
    }
}
