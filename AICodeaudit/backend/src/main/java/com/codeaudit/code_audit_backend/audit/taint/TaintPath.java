package com.codeaudit.code_audit_backend.audit.taint;

import lombok.Builder;
import lombok.Data;

import java.util.List;

/**
 * 污点路径
 * 表示污点变量的传播路径
 */
@Data
@Builder
public class TaintPath {
    /**
     * 路径ID
     */
    private String id;

    /**
     * 起始位置
     */
    private CodeLocation startLocation;

    /**
     * 结束位置
     */
    private CodeLocation endLocation;

    /**
     * 传播步骤
     */
    private List<PropagationStep> steps;

    /**
     * 路径长度
     */
    private int length;

    /**
     * 传播步骤
     */
    @Data
    @Builder
    public static class PropagationStep {
        /**
         * 步骤类型
         */
        private StepType type;

        /**
         * 变量名
         */
        private String variableName;

        /**
         * 操作
         */
        private String operation;

        /**
         * 位置
         */
        private CodeLocation location;

        /**
         * 步骤类型枚举
         */
        public enum StepType {
            /**
             * 变量赋值
             */
            ASSIGNMENT,
            /**
             * 方法调用
             */
            METHOD_CALL,
            /**
             * 字段访问
             */
            FIELD_ACCESS,
            /**
             * 数组访问
             */
            ARRAY_ACCESS,
            /**
             * 条件分支
             */
            CONDITIONAL,
            /**
             * 循环
             */
            LOOP,
            /**
             * 其他操作
             */
            OTHER
        }
    }
}
