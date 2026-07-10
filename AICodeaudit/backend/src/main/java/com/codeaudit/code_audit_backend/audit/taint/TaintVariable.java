package com.codeaudit.code_audit_backend.audit.taint;

import lombok.Builder;
import lombok.Data;

import java.util.List;

/**
 * 污点变量
 * 表示被标记为污点的变量
 */
@Data
@Builder
public class TaintVariable {
    /**
     * 变量名
     */
    private String name;

    /**
     * 变量类型
     */
    private String type;

    /**
     * 是否被污染
     */
    private boolean tainted;

    /**
     * 污点来源
     */
    private TaintSource source;

    /**
     * 代码位置
     */
    private CodeLocation location;

    /**
     * 传播路径
     */
    private List<TaintPath> path;

    /**
     * 变量作用域
     */
    private Scope scope;

    /**
     * 变量作用域枚举
     */
    public enum Scope {
        /**
         * 局部变量
         */
        LOCAL,
        /**
         * 实例变量
         */
        INSTANCE,
        /**
         * 静态变量
         */
        STATIC,
        /**
         * 参数变量
         */
        PARAMETER
    }

    /**
     * 添加传播路径
     * @param path 传播路径
     */
    public void addPath(TaintPath path) {
        if (this.path == null) {
            this.path = new java.util.ArrayList<>();
        }
        this.path.add(path);
    }

    /**
     * 标记为污点
     * @param source 污点来源
     */
    public void markAsTainted(TaintSource source) {
        this.tainted = true;
        this.source = source;
    }
}
