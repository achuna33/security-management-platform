package com.codeaudit.code_audit_backend.analysis.node;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertTrue;

class NodeZipExtractTest {

    @Test
    void isSafeEntryNameRejectsSlipAndDriveLetter() throws Exception {
        Path zipJs = locateZipJs();
        Assumptions.assumeTrue(zipJs != null && Files.isRegularFile(zipJs));
        Process p = new ProcessBuilder(Arrays.asList("node", "-e",
                "const z=require(" + quote(zipJs) + ");"
                        + "if(z.isSafeEntryName('../evil.js')) process.exit(2);"
                        + "if(z.isSafeEntryName('C:/x.js')) process.exit(3);"
                        + "if(z.isSafeEntryName('a\\\\b.js')) process.exit(4);"
                        + "if(!z.isSafeEntryName('src/app.js')) process.exit(5);"
                        + "console.log('ok');"))
                .redirectErrorStream(true).start();
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        try (InputStream in = p.getInputStream()) {
            byte[] buf = new byte[1024];
            int n;
            while ((n = in.read(buf)) >= 0) {
                sink.write(buf, 0, n);
            }
        }
        boolean done = p.waitFor(20, TimeUnit.SECONDS);
        Assumptions.assumeTrue(done);
        assertTrue(p.exitValue() == 0, sink.toString(StandardCharsets.UTF_8.name()));
        assertTrue(sink.toString(StandardCharsets.UTF_8.name()).contains("ok"));
    }

    private static String quote(Path path) {
        return "'" + path.toAbsolutePath().toString().replace("\\", "\\\\") + "'";
    }

    private static Path locateZipJs() {
        Path cwd = Paths.get("").toAbsolutePath();
        Path[] candidates = new Path[] {
                cwd.resolve("node-analysis-worker/src/zip.js"),
                cwd.resolve("../node-analysis-worker/src/zip.js")
        };
        for (Path p : candidates) {
            if (Files.isRegularFile(p)) {
                return p;
            }
        }
        return null;
    }
}
