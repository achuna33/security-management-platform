package com.codeaudit.code_audit_backend.utils.callgraph;

/** 反射解析：目标类 FQN */
final class ReflectiveClassTarget {
    final String classFqn;

    ReflectiveClassTarget(String classFqn) {
        this.classFqn = classFqn;
    }
}

/** 反射解析：目标实例方法 */
final class ReflectiveMethodTarget {
    final String classFqn;
    final String methodName;
    final String paramJvmDesc;

    ReflectiveMethodTarget(String classFqn, String methodName, String paramJvmDesc) {
        this.classFqn = classFqn;
        this.methodName = methodName;
        this.paramJvmDesc = paramJvmDesc;
    }
}

/** 反射解析：目标构造器 */
final class ReflectiveCtorTarget {
    final String classFqn;
    final String paramJvmDesc;

    ReflectiveCtorTarget(String classFqn, String paramJvmDesc) {
        this.classFqn = classFqn;
        this.paramJvmDesc = paramJvmDesc;
    }
}
