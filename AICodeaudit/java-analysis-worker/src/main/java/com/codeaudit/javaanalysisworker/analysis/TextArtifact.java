package com.codeaudit.javaanalysisworker.analysis;

import java.util.List;
import java.util.Arrays;
import java.nio.charset.StandardCharsets;

public class TextArtifact {

    private final String path;
    private final List<String> lines;
    private final byte[] sourceBytes;
    private final boolean sourceComplete;

    public TextArtifact(String path, List<String> lines) {
        this.path = path;
        this.lines = lines;
        this.sourceBytes = null;
        this.sourceComplete = false;
    }

    public TextArtifact(String path, byte[] sourceBytes, boolean sourceComplete) {
        this.path = path;
        this.sourceBytes = sourceBytes.clone();
        this.sourceComplete = sourceComplete;
        this.lines = new java.util.ArrayList<String>(Arrays.asList(new String(sourceBytes, StandardCharsets.UTF_8).split("\\R", -1)));
    }

    public byte[] getSourceBytes() {
        return sourceBytes == null ? null : sourceBytes.clone();
    }

    public boolean isSourceComplete() {
        return sourceComplete;
    }

    public String getPath() {
        return path;
    }

    public List<String> getLines() {
        return lines;
    }
}
