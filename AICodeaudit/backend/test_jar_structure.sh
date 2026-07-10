#!/bin/bash

# 测试JAR文件结构
echo "=== 测试1: 检查test.jar的完整内容 ==="
jar tf /Users/ayahaoe/Documents/trae_projects/AICodeaudit/backend/uploads/test.jar

echo ""
echo "=== 测试2: 检查一个更大的JAR文件结构 ==="
jar tf /Users/ayahaoe/Documents/trae_projects/AICodeaudit/backend/uploads/04ce3b28-788a-428e-867c-1df563c0b66b.jar | head -20

echo ""
echo "=== 测试3: 查找特定类 ==="
jar tf /Users/ayahaoe/Documents/trae_projects/AICodeaudit/backend/uploads/04ce3b28-788a-428e-867c-1df563c0b66b.jar | grep -i "Test" | head -10

echo ""
echo "=== 测试4: 模拟类名转换 ==="
echo "entryName: com.example.TestClass -> classPath: $(echo 'com.example.TestClass' | sed 's/\./\//g').class"
echo "entryName: Test -> classPath: $(echo 'Test' | sed 's/\./\//g').class"
