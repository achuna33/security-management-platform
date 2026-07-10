// 测试URL转换逻辑
function convertPathToClassName(entryName) {
  let className = entryName;
  
  // 移除BOOT-INF/classes/前缀
  if (className.startsWith('BOOT-INF/classes/')) {
    className = className.substring('BOOT-INF/classes/'.length);
  }
  
  // 移除.class后缀
  if (className.endsWith('.class')) {
    className = className.substring(0, className.length - '.class'.length);
  }
  
  // 将/替换为.
  className = className.replace(/\//g, '.');
  
  return className;
}

// 测试用例
const testCases = [
  'BOOT-INF/classes/com/example/vuln/controller/InsecureAuthController.class',
  'BOOT-INF/classes/com/example/vuln/service/UserService.class',
  'com/example/Test.class',
  'Test.class'
];

console.log('URL转换测试:');
console.log('=================');

testCases.forEach(testCase => {
  const result = convertPathToClassName(testCase);
  console.log(`输入: ${testCase}`);
  console.log(`输出: ${result}`);
  console.log('---');
});
