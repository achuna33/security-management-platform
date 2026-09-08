package com.codeaudit.scanorch;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration;
import org.springframework.boot.autoconfigure.orm.jpa.HibernateJpaAutoConfiguration;
import org.springframework.boot.autoconfigure.data.jpa.JpaRepositoriesAutoConfiguration;
import org.springframework.boot.autoconfigure.data.neo4j.Neo4jDataAutoConfiguration;
import org.springframework.boot.autoconfigure.data.neo4j.Neo4jRepositoriesAutoConfiguration;
import org.springframework.context.annotation.ComponentScan;

/**
 * scan-orchestrator 服务入口（微服务改造 M1·观测灰度形态）。
 *
 * <p>M1 灰度期本进程 = 事件消费循环（消费组 scan-orch 独占 evt.scan.requested，
 * 对账计数不执行）+ health 端点，故只装配 eventbus 基建（backend-common 下
 * com.codeaudit.code_audit_backend.eventbus）与本模块 handler——**最小装配**。
 * scan 域 bean（引擎/流水线/台账/webhook 执行）在 M1 过渡期由 backend 主进程
 * 全量装配（唯一执行方）；scan-orch-app 的执行接管随切流开关逐步放开，
 * 届时再开 JPA/Neo4j 装配与域根扫描（application.properties 的数据面配置已预置）。
 *
 * <p>根包 com.codeaudit.scanorch 与域包错开：backend 主进程扫描域根包时
 * 不会命中本类（双启动类免疫）。
 */
@SpringBootApplication(exclude = {
        DataSourceAutoConfiguration.class,
        HibernateJpaAutoConfiguration.class,
        JpaRepositoriesAutoConfiguration.class,
        Neo4jDataAutoConfiguration.class,
        Neo4jRepositoriesAutoConfiguration.class,
        org.springframework.boot.autoconfigure.data.neo4j.Neo4jReactiveDataAutoConfiguration.class})
@ComponentScan(basePackages = {
        "com.codeaudit.scanorch",
        "com.codeaudit.code_audit_backend.eventbus"})
public class ScanOrchApplication {

    public static void main(String[] args) {
        SpringApplication.run(ScanOrchApplication.class, args);
    }
}
