const puppeteer = require('puppeteer');

async function testPage() {
  const browser = await puppeteer.launch({
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox']
  });
  
  const page = await browser.newPage();
  
  try {
    // 访问登录页面
    await page.goto('http://localhost:3000/login', { waitUntil: 'networkidle2' });
    console.log('登录页面已加载');
    
    // 输入用户名和密码
    await page.type('input[name="username"]', 'admin');
    await page.type('input[name="password"]', '123456');
    
    // 点击登录按钮
    await page.click('button[type="submit"]');
    await page.waitForNavigation({ waitUntil: 'networkidle2' });
    console.log('登录成功');
    
    // 访问漏洞管理页面
    await page.goto('http://localhost:3000/vulnerabilities', { waitUntil: 'networkidle2' });
    console.log('漏洞管理页面已加载');
    
    // 获取页面标题
    const title = await page.title();
    console.log('页面标题:', title);
    
    // 获取页面内容
    const content = await page.content();
    if (content.includes('漏洞管理')) {
      console.log('页面包含"漏洞管理"文本');
    } else {
      console.log('页面不包含"漏洞管理"文本');
    }
    
    // 截图保存
    await page.screenshot({ path: 'vulnerabilities-page.png' });
    console.log('已保存页面截图');
    
  } catch (error) {
    console.error('测试过程中出错:', error);
  } finally {
    await browser.close();
  }
}

testPage();
