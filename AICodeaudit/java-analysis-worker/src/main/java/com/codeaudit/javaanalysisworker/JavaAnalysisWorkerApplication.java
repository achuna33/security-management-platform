package com.codeaudit.javaanalysisworker;

import com.codeaudit.javaanalysisworker.cli.ScanCli;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class JavaAnalysisWorkerApplication {

    public static void main(String[] args) {
        // --cli：独立扫描模式，不启动 Spring 容器（无 HTTP/心跳，进程内直跑一次分析后退出）
        if (args != null && args.length > 0 && "--cli".equals(args[0])) {
            System.exit(ScanCli.run(args));
        }
        SpringApplication.run(JavaAnalysisWorkerApplication.class, args);
    }
}
