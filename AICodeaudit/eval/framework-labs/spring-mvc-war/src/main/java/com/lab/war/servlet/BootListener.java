package com.lab.war.servlet;

import javax.servlet.ServletContextEvent;
import javax.servlet.ServletContextListener;

/** web.xml listener 声明：全局上下文采集会登记 listener 类（部署事实，无漏洞）。 */
public class BootListener implements ServletContextListener {

    @Override
    public void contextInitialized(ServletContextEvent sce) {
        sce.getServletContext().setInitParameter("lab", "spring-mvc-war");
    }

    @Override
    public void contextDestroyed(ServletContextEvent sce) {
    }
}
