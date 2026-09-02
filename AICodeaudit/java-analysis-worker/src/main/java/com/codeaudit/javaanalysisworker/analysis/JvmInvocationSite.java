package com.codeaudit.javaanalysisworker.analysis;

/** Exact invocation metadata read from a class file instruction. */
public final class JvmInvocationSite {

    private final String callerOwner;
    private final String callerName;
    private final String callerDescriptor;
    private final int line;
    private final int opcode;
    private final String targetOwner;
    private final String targetName;
    private final String targetDescriptor;
    private final boolean interfaceCall;

    JvmInvocationSite(String callerOwner,
                      String callerName,
                      String callerDescriptor,
                      int line,
                      int opcode,
                      String targetOwner,
                      String targetName,
                      String targetDescriptor,
                      boolean interfaceCall) {
        this.callerOwner = callerOwner;
        this.callerName = callerName;
        this.callerDescriptor = callerDescriptor;
        this.line = line;
        this.opcode = opcode;
        this.targetOwner = targetOwner;
        this.targetName = targetName;
        this.targetDescriptor = targetDescriptor;
        this.interfaceCall = interfaceCall;
    }

    public String getCallerOwner() {
        return callerOwner;
    }

    public String getCallerName() {
        return callerName;
    }

    public String getCallerDescriptor() {
        return callerDescriptor;
    }

    public int getLine() {
        return line;
    }

    public int getOpcode() {
        return opcode;
    }

    public String getTargetOwner() {
        return targetOwner;
    }

    public String getTargetName() {
        return targetName;
    }

    public String getTargetDescriptor() {
        return targetDescriptor;
    }

    public boolean isInterfaceCall() {
        return interfaceCall;
    }
}
