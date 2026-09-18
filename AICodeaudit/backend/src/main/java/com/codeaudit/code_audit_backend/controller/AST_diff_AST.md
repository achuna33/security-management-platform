AST - 1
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

AST - 2

```angular2html
Class: com/example/vuln/service/CommandExecutionService
  Super: java/lang/Object
  Method: <init> ()V
    Line: 9
    VarInsn: 25 0
    MethodInsn: 183 java/lang/Object.<init> ()V
    Insn: 177
    Method: executeCommand (Ljava/lang/String;)Ljava/lang/String;
      Line: 13
      Line: 19
      Insn: 89
      MethodInsn: 183 java/lang/StringBuilder.<init> ()V
      VarInsn: 58 2
      Line: 24
      MethodInsn: 184 Runtime.getRuntime ()Ljava/lang/Runtime;
      VarInsn: 25 1
      MethodInsn: 182 java/lang/Runtime.exec (Ljava/lang/String;)Ljava/lang/Process;
      VarInsn: 58 3
      Line: 27
      Insn: 89
      Insn: 89
      VarInsn: 25 3
      MethodInsn: 182 java/lang/Process.getInputStream ()Ljava/io/InputStream;
      MethodInsn: 183 java/io/InputStreamReader.<init> (Ljava/io/InputStream;)V
      MethodInsn: 183 java/io/BufferedReader.<init> (Ljava/io/InputStreamReader;)V
      VarInsn: 58 4
      Line: 30
      Line: 31
      VarInsn: 25 4
      MethodInsn: 182 java/io/BufferedReader.readLine ()Ljava/lang/String;
      VarInsn: 58 5
      Insn: 1
      Line: 32
      VarInsn: 25 2
      VarInsn: 25 5
      MethodInsn: 182 java/lang/StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
      LdcInsn: 

      MethodInsn: 182 java/lang/StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
      Insn: 87
      Line: 36
      Insn: 89
      Insn: 89
      VarInsn: 25 3
      MethodInsn: 182 java/lang/Process.getErrorStream ()Ljava/io/InputStream;
      MethodInsn: 183 java/io/InputStreamReader.<init> (Ljava/io/InputStream;)V
      MethodInsn: 183 java/io/BufferedReader.<init> (Ljava/io/InputStreamReader;)V
      VarInsn: 58 6
      Line: 39
      VarInsn: 25 6
      MethodInsn: 182 java/io/BufferedReader.readLine ()Ljava/lang/String;
      VarInsn: 58 5
      Insn: 1
      Line: 40
      VarInsn: 25 2
      LdcInsn: ERROR: 
      VarInsn: 25 5
      MethodInsn: 182 java/lang/StringBuilder.append (Ljava/lang/Object;)Ljava/lang/StringBuilder;
      LdcInsn: 

      MethodInsn: 182 java/lang/StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
      Insn: 87
      Line: 44
      VarInsn: 25 3
      MethodInsn: 182 java/lang/Process.waitFor ()I
      VarInsn: 54 7
      Line: 45
      VarInsn: 25 2
      LdcInsn: Exit code: 
      VarInsn: 21 7
      MethodInsn: 182 java/lang/StringBuilder.append (Ljava/lang/Object;)Ljava/lang/StringBuilder;
      Insn: 87
      Line: 47
      VarInsn: 58 8
      Line: 49
      VarInsn: 25 2
      LdcInsn: Execution failed: 
      VarInsn: 25 8
      MethodInsn: 182 IOException|InterruptedException.getMessage ()Ljava/lang/String;
      MethodInsn: 182 java/lang/StringBuilder.append (Ljava/lang/Object;)Ljava/lang/StringBuilder;
      Insn: 87
      Line: 52
      VarInsn: 25 2
      MethodInsn: 182 java/lang/StringBuilder.toString ()Ljava/lang/String;
      Insn: 176
      Method: executeCommandWithParams (Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;
        Line: 56
        Line: 61
        Insn: 89
        MethodInsn: 183 java/lang/StringBuilder.<init> ()V
        VarInsn: 58 3
        Line: 65
        VarInsn: 25 1
        LdcInsn:  
        VarInsn: 25 2
        VarInsn: 58 4
        Line: 66
        MethodInsn: 184 Runtime.getRuntime ()Ljava/lang/Runtime;
        VarInsn: 25 4
        MethodInsn: 182 java/lang/Runtime.exec (Ljava/lang/String;)Ljava/lang/Process;
        VarInsn: 58 5
        Line: 69
        Insn: 89
        Insn: 89
        VarInsn: 25 5
        MethodInsn: 182 java/lang/Process.getInputStream ()Ljava/io/InputStream;
        MethodInsn: 183 java/io/InputStreamReader.<init> (Ljava/io/InputStream;)V
        MethodInsn: 183 java/io/BufferedReader.<init> (Ljava/io/InputStreamReader;)V
        VarInsn: 58 6
        Line: 72
        Line: 73
        VarInsn: 25 6
        MethodInsn: 182 java/io/BufferedReader.readLine ()Ljava/lang/String;
        VarInsn: 58 7
        Insn: 1
        Line: 74
        VarInsn: 25 3
        VarInsn: 25 7
        MethodInsn: 182 java/lang/StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
        LdcInsn: 

        MethodInsn: 182 java/lang/StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
        Insn: 87
        Line: 78
        Insn: 89
        Insn: 89
        VarInsn: 25 5
        MethodInsn: 182 java/lang/Process.getErrorStream ()Ljava/io/InputStream;
        MethodInsn: 183 java/io/InputStreamReader.<init> (Ljava/io/InputStream;)V
        MethodInsn: 183 java/io/BufferedReader.<init> (Ljava/io/InputStreamReader;)V
        VarInsn: 58 8
        Line: 81
        VarInsn: 25 8
        MethodInsn: 182 java/io/BufferedReader.readLine ()Ljava/lang/String;
        VarInsn: 58 7
        Insn: 1
        Line: 82
        VarInsn: 25 3
        LdcInsn: ERROR: 
        VarInsn: 25 7
        MethodInsn: 182 java/lang/StringBuilder.append (Ljava/lang/Object;)Ljava/lang/StringBuilder;
        LdcInsn: 

        MethodInsn: 182 java/lang/StringBuilder.append (Ljava/lang/String;)Ljava/lang/StringBuilder;
        Insn: 87
        Line: 86
        VarInsn: 25 5
        MethodInsn: 182 java/lang/Process.waitFor ()I
        VarInsn: 54 9
        Line: 87
        VarInsn: 25 3
        LdcInsn: Exit code: 
        VarInsn: 21 9
        MethodInsn: 182 java/lang/StringBuilder.append (Ljava/lang/Object;)Ljava/lang/StringBuilder;
        Insn: 87
        Line: 89
        VarInsn: 58 10
        Line: 90
        VarInsn: 25 3
        LdcInsn: Execution failed: 
        VarInsn: 25 10
        MethodInsn: 182 IOException|InterruptedException.getMessage ()Ljava/lang/String;
        MethodInsn: 182 java/lang/StringBuilder.append (Ljava/lang/Object;)Ljava/lang/StringBuilder;
        Insn: 87
        Line: 93
        VarInsn: 25 3
        MethodInsn: 182 java/lang/StringBuilder.toString ()Ljava/lang/String;
        Insn: 176
```

