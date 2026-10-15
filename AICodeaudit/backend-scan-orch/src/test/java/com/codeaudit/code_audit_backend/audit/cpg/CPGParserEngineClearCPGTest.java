package com.codeaudit.code_audit_backend.audit.cpg;

import com.codeaudit.code_audit_backend.neo4j.repository.PhpSemanticGraphRepository;
import com.codeaudit.code_audit_backend.neo4j.service.CPGNeo4jService;
import com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.mockito.Mockito.verify;

/**
 * 根因修复回归：clearCPG 此前只清 Method 图与 CPGNode，PHP 语义层
 * （PhpFile/PhpClass/PhpRoute）在删项目 / 清图入口会整层残留。
 */
@ExtendWith(MockitoExtension.class)
class CPGParserEngineClearCPGTest {

    @Mock
    private MethodCallGraphService methodCallGraphService;
    @Mock
    private CPGNeo4jService cpgNeo4jService;
    @Mock
    private PhpSemanticGraphRepository phpSemanticGraphRepository;

    @Test
    void clearCPGPurgesMethodGraphCpgNodesAndPhpSemanticLayer() {
        CPGParserEngine engine = new CPGParserEngine(
                methodCallGraphService, cpgNeo4jService, phpSemanticGraphRepository);

        engine.clearCPG(7L);

        verify(methodCallGraphService).deleteMethodCallGraphByProjectId(7L);
        verify(cpgNeo4jService).deleteCPGByProjectId(7L);
        verify(phpSemanticGraphRepository).deleteAllByProjectId(7L);
    }
}
