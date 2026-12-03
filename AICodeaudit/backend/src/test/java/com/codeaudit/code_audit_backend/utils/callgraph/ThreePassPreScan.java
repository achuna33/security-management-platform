package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 测试夹具：按生产顺序跑完三遍预扫描。
 *
 * <p>预扫描自提交 488cb096 起分三遍（见 {@code MethodCallGraphService#preScanAllDeclarations} 与
 * {@code CallGraphParseService}）：第一遍只登记类型，第二遍补类型间的继承 / 实现关系，第三遍登记源码方法声明。
 * 单测若只调 {@code preScanDeclarations}，方法声明不进索引，"接口 → 实现类"补边就拿不到目标方法。
 * 这里记住第一遍见过的每个源文件，在第一次取索引时按生产顺序补跑后两遍，测试本身不必逐处改写。</p>
 */
public final class ThreePassPreScan extends MethodCallGraphGenerator {

    private final List<byte[]> sources = new ArrayList<byte[]>();
    private final List<String> classNames = new ArrayList<String>();
    /** 后两遍已经跑到第几个源文件。 */
    private int completed;

    @Override
    public void preScanDeclarations(byte[] fileBytes, String className) {
        if (fileBytes != null) {
            sources.add(fileBytes);
            classNames.add(className);
        }
        super.preScanDeclarations(fileBytes, className);
    }

    @Override
    public void preScanDeclarations(String sourceCode, String className) {
        if (sourceCode != null && !sourceCode.isEmpty()) {
            sources.add(sourceCode.getBytes(StandardCharsets.UTF_8));
            classNames.add(className);
        }
        super.preScanDeclarations(sourceCode, className);
    }

    @Override
    public Map<String, String> getGlobalDeclarationIndex() {
        // 与生产一致：全部源文件的类型关系补完之后，再登记方法声明
        for (int i = completed; i < sources.size(); i++) {
            preScanSourceTypeRelations(sources.get(i), classNames.get(i));
        }
        for (int i = completed; i < sources.size(); i++) {
            preScanSourceMethodDeclarations(sources.get(i), classNames.get(i));
        }
        completed = sources.size();
        return super.getGlobalDeclarationIndex();
    }
}
