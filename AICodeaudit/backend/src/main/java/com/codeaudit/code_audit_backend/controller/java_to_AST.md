```angular2html
/*
 * Decompiled with CFR 0.152.
 */
package com.example.vuln.service;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import org.springframework.stereotype.Service;

@Service
public class CommandExecutionService {
    public String executeCommand(String command) {
        StringBuilder output = new StringBuilder();
        try {
            String line;
            Process process = Runtime.getRuntime().exec(command);
            BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()));
            while ((line = reader.readLine()) != null) {
                output.append(line).append("\n");
            }
            BufferedReader errorReader = new BufferedReader(new InputStreamReader(process.getErrorStream()));
            while ((line = errorReader.readLine()) != null) {
                output.append("ERROR: " + line).append("\n");
            }
            int exitCode = process.waitFor();
            output.append("Exit code: " + exitCode);
        }
        catch (IOException | InterruptedException e) {
            output.append("Execution failed: " + e.getMessage());
        }
        return output.toString();
    }

    public String executeCommandWithParams(String command, String params) {
        StringBuilder output = new StringBuilder();
        try {
            String line;
            String fullCommand = command + " " + params;
            Process process = Runtime.getRuntime().exec(fullCommand);
            BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()));
            while ((line = reader.readLine()) != null) {
                output.append(line).append("\n");
            }
            BufferedReader errorReader = new BufferedReader(new InputStreamReader(process.getErrorStream()));
            while ((line = errorReader.readLine()) != null) {
                output.append("ERROR: " + line).append("\n");
            }
            int exitCode = process.waitFor();
            output.append("Exit code: " + exitCode);
        }
        catch (IOException | InterruptedException e) {
            output.append("Execution failed: " + e.getMessage());
        }
        return output.toString();
    }
}
```
上面是java源代码，起class文件转换成的AST 内容为
```angular2html
Class: com/example/vuln/service/CommandExecutionService
  Super: java/lang/Object
  Method: <init> ()V
    Line: 10
    VarInsn: 25 0
    MethodInsn: 183 java.lang.Object.<init> ()V
    Insn: 177
    Method: executeCommand (Ljava/lang/String;)Ljava/lang/String;
      Line: 19
      Insn: 89
      MethodInsn: 183 java.lang.StringBuilder.<init> ()V
      VarInsn: 58 2
      Line: 24
      MethodInsn: 184 java.lang.Runtime.getRuntime ()Ljava/lang/Runtime;
      VarInsn: 25 1
      MethodInsn: 182 java.lang.Runtime.exec (Ljava/lang/String;)Ljava/lang/Process;
      VarInsn: 58 3
      Line: 27
      Insn: 89
      Insn: 89
      VarInsn: 25 3
      Line: 28
      MethodInsn: 182 java.lang.Process.getInputStream ()Ljava/io/InputStream;
      MethodInsn: 183 java.io.InputStreamReader.<init> (Ljava/io/InputStream;)V
      MethodInsn: 183 java.io.BufferedReader.<init> (Ljava/io/Reader;)V
      VarInsn: 58 4
      Line: 31
      VarInsn: 25 4
      MethodInsn: 182 java.io.BufferedReader.readLine ()Ljava/lang/String;
      Insn: 89
      VarInsn: 58 5
      Line: 32
      VarInsn: 25 2
      VarInsn: 25 5
      MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
      LdcInsn: 

      MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
      Insn: 87
      Line: 36
      Insn: 89
      Insn: 89
      VarInsn: 25 3
      Line: 37
      MethodInsn: 182 java.lang.Process.getErrorStream ()Ljava/io/InputStream;
      MethodInsn: 183 java.io.InputStreamReader.<init> (Ljava/io/InputStream;)V
      MethodInsn: 183 java.io.BufferedReader.<init> (Ljava/io/Reader;)V
      VarInsn: 58 6
      Line: 39
      VarInsn: 25 6
      MethodInsn: 182 java.io.BufferedReader.readLine ()Ljava/lang/String;
      Insn: 89
      VarInsn: 58 5
      Line: 40
      VarInsn: 25 2
      Insn: 89
      MethodInsn: 183 java.lang.StringBuilder.<init> ()V
      LdcInsn: ERROR: 
      MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
      VarInsn: 25 5
      MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
      MethodInsn: 182 java.lang.StringBuilder.toString ()Ljava/lang/String;
      MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
      LdcInsn: 

      MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
      Insn: 87
      Line: 44
      VarInsn: 25 3
      MethodInsn: 182 java.lang.Process.waitFor ()I
      VarInsn: 54 7
      Line: 45
      VarInsn: 25 2
      Insn: 89
      MethodInsn: 183 java.lang.StringBuilder.<init> ()V
      LdcInsn: Exit code: 
      MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
      VarInsn: 21 7
      MethodInsn: 182 java.lang.StringBuilder.append (I)Ljava/lang/StringBuilder;
      MethodInsn: 182 java.lang.StringBuilder.toString ()Ljava/lang/String;
      MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
      Insn: 87
      Line: 50
      Line: 47
      VarInsn: 58 3
      Line: 49
      VarInsn: 25 2
      Insn: 89
      MethodInsn: 183 java.lang.StringBuilder.<init> ()V
      LdcInsn: Execution failed: 
      MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
      VarInsn: 25 3
      MethodInsn: 182 java.lang.Exception.getMessage ()Ljava/lang/String;
      MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
      MethodInsn: 182 java.lang.StringBuilder.toString ()Ljava/lang/String;
      MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
      Insn: 87
      Line: 52
      VarInsn: 25 2
      MethodInsn: 182 java.lang.StringBuilder.toString ()Ljava/lang/String;
      Insn: 176
      Method: executeCommandWithParams (Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;
        Line: 61
        Insn: 89
        MethodInsn: 183 java.lang.StringBuilder.<init> ()V
        VarInsn: 58 3
        Line: 65
        Insn: 89
        MethodInsn: 183 java.lang.StringBuilder.<init> ()V
        VarInsn: 25 1
        MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
        LdcInsn:  
        MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
        VarInsn: 25 2
        MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
        MethodInsn: 182 java.lang.StringBuilder.toString ()Ljava/lang/String;
        VarInsn: 58 4
        Line: 66
        MethodInsn: 184 java.lang.Runtime.getRuntime ()Ljava/lang/Runtime;
        VarInsn: 25 4
        MethodInsn: 182 java.lang.Runtime.exec (Ljava/lang/String;)Ljava/lang/Process;
        VarInsn: 58 5
        Line: 69
        Insn: 89
        Insn: 89
        VarInsn: 25 5
        Line: 70
        MethodInsn: 182 java.lang.Process.getInputStream ()Ljava/io/InputStream;
        MethodInsn: 183 java.io.InputStreamReader.<init> (Ljava/io/InputStream;)V
        MethodInsn: 183 java.io.BufferedReader.<init> (Ljava/io/Reader;)V
        VarInsn: 58 6
        Line: 73
        VarInsn: 25 6
        MethodInsn: 182 java.io.BufferedReader.readLine ()Ljava/lang/String;
        Insn: 89
        VarInsn: 58 7
        Line: 74
        VarInsn: 25 3
        VarInsn: 25 7
        MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
        LdcInsn: 

        MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
        Insn: 87
        Line: 78
        Insn: 89
        Insn: 89
        VarInsn: 25 5
        Line: 79
        MethodInsn: 182 java.lang.Process.getErrorStream ()Ljava/io/InputStream;
        MethodInsn: 183 java.io.InputStreamReader.<init> (Ljava/io/InputStream;)V
        MethodInsn: 183 java.io.BufferedReader.<init> (Ljava/io/Reader;)V
        VarInsn: 58 8
        Line: 81
        VarInsn: 25 8
        MethodInsn: 182 java.io.BufferedReader.readLine ()Ljava/lang/String;
        Insn: 89
        VarInsn: 58 7
        Line: 82
        VarInsn: 25 3
        Insn: 89
        MethodInsn: 183 java.lang.StringBuilder.<init> ()V
        LdcInsn: ERROR: 
        MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
        VarInsn: 25 7
        MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
        MethodInsn: 182 java.lang.StringBuilder.toString ()Ljava/lang/String;
        MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
        LdcInsn: 

        MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
        Insn: 87
        Line: 86
        VarInsn: 25 5
        MethodInsn: 182 java.lang.Process.waitFor ()I
        VarInsn: 54 9
        Line: 87
        VarInsn: 25 3
        Insn: 89
        MethodInsn: 183 java.lang.StringBuilder.<init> ()V
        LdcInsn: Exit code: 
        MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
        VarInsn: 21 9
        MethodInsn: 182 java.lang.StringBuilder.append (I)Ljava/lang/StringBuilder;
        MethodInsn: 182 java.lang.StringBuilder.toString ()Ljava/lang/String;
        MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
        Insn: 87
        Line: 91
        Line: 89
        VarInsn: 58 4
        Line: 90
        VarInsn: 25 3
        Insn: 89
        MethodInsn: 183 java.lang.StringBuilder.<init> ()V
        LdcInsn: Execution failed: 
        MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
        VarInsn: 25 4
        MethodInsn: 182 java.lang.Exception.getMessage ()Ljava/lang/String;
        MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
        MethodInsn: 182 java.lang.StringBuilder.toString ()Ljava/lang/String;
        MethodInsn: 182 java.lang.StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
        Insn: 87
        Line: 93
        VarInsn: 25 3
        MethodInsn: 182 java.lang.StringBuilder.toString ()Ljava/lang/String;
        Insn: 176

```


如果不提供class文件下，只提供java 源代码，请生成一个一样的内容。注意：以上代码指示举例子，你需要兼容更多的代码内容。