package com.codeaudit.javaanalysisworker.analysis;

public interface CancellationSignal {

    CancellationSignal NONE = new CancellationSignal() {
        @Override
        public boolean isCancelled() {
            return false;
        }
    };

    boolean isCancelled();
}
