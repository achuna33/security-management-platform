package com.codeaudit.code_audit_backend;

import com.codeaudit.code_audit_backend.audit.cpg.CPGGraph;
import com.codeaudit.code_audit_backend.audit.cpg.CPGBuilder;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.neo4j.service.CPGNeo4jService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest
public class TestDataFlowNeo4j {
    
    @Autowired
    private CPGNeo4jService cpgNeo4jService;
    
    @Test
    public void testDataFlowToNeo4j() {
        try {
            // 创建代码解析器
            DefaultCodeParser parser = new DefaultCodeParser();
            
            // 解析测试文件
            CodeParser.ParseResult parseResult = parser.parseSourceFile("/Users/ayahaoe/Documents/trae_projects/AICodeaudit/test/TestDataFlow.java");
            
            // 构建CPG图
            CPGBuilder builder = new CPGBuilder();
            CPGGraph cpgGraph = builder.buildCPG(parseResult, 1L);
            
            // 打印CPG图信息
            System.out.println("CPG Graph Info:");
            System.out.println("Nodes: " + cpgGraph.getNodeCount());
            System.out.println("Edges: " + cpgGraph.getEdgeCount());
            
            // 保存到Neo4j
            cpgNeo4jService.saveCPGToNeo4j(cpgGraph, 1L);
            
            System.out.println("CPG saved to Neo4j successfully!");
            
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}