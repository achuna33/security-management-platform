package com.lab.struts.action;

import com.opensymphony.xwork2.ActionSupport;

/**
 * 漏洞（命令注入，dvja 形态）：params 拦截器将请求参数 ip 经 setter 注入字段，
 * execute 中经 getter 拼接进 Runtime.exec。期望命中：COMMAND_INJECTION。
 */
public class PingAction extends ActionSupport {

    private String ip;

    public void setIp(String ip) {
        this.ip = ip;
    }

    public String getIp() {
        return ip;
    }

    @Override
    public String execute() throws Exception {
        String[] command = {"/bin/bash", "-c", "ping -c 1 " + getIp()};
        Runtime runtime = Runtime.getRuntime();
        runtime.exec(command);
        return SUCCESS;
    }
}
