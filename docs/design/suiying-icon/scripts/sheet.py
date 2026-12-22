#!/usr/bin/env python3
"""展示图：主方案大图 + 尺寸阶梯 + 真实界面上下文（浅色/深色皮肤），Chrome 以 2x 截图。

用法: python3 -I sheet.py <主方案.png> <备选.png> <out.png>
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import preview  # 复用其中的上下文页面模板

HERO = '''
<div class="hero">
  <div class="hero-main">
    <img class="hero-icon" src="{icon}">
    <div class="hero-text">
      <div class="eyebrow">APP ICON · 1024 · 连续曲率圆角</div>
      <h1>随影 · 代码审计系统</h1>
      <p>一对代码括号，影随其后。<br>括号：磨砂玻璃，顶光；影：落向右下。<br>底色与品牌蓝 #2563EB 同源。</p>
    </div>
  </div>
  <div class="hero-side">
    <div class="cell"><img src="{alt}" width="160" height="160"><span>备选 · 墨蓝</span></div>
    <div class="cell ladder">{ladder}</div>
  </div>
</div>
<div class="cap" style="margin:4px 2px 10px">在界面中的实际位置</div>
'''

HERO_CSS = '''
  .hero { background: #fff; border-radius: 14px; padding: 28px 32px 24px; margin-bottom: 22px;
           display: flex; gap: 40px; align-items: center; box-shadow: 0 1px 3px rgba(16,24,40,.08); }
  .hero-main { display: flex; align-items: center; gap: 36px; }
  .hero-icon { width: 360px; height: 360px; }
  .hero-text { flex: 1 1 0; min-width: 270px; }
  .hero-side { flex: 0 0 400px; }
  .hero-text h1 { font-size: 28px; margin: 6px 0 10px; letter-spacing: -.4px; color: #172033; }
  .hero-text p { font-size: 14px; line-height: 1.75; color: #647084; margin: 0; }
  .eyebrow { font-size: 11px; letter-spacing: 1.2px; font-weight: 600; color: #2563EB; }
  .hero-side { flex: 1; display: flex; flex-direction: column; gap: 22px; }
  .cell { display: flex; align-items: flex-end; gap: 14px; background: #F7F8FA; border-radius: 12px; padding: 16px 18px; }
  .cell span { font-size: 12px; color: #647084; align-self: center; }
  .cell.ladder img { display: block; }
  .cell.ladder figure { margin: 0; display: flex; flex-direction: column; align-items: center; gap: 8px; }
  .cell.ladder figcaption { font-size: 11px; color: #7C879B; }
'''


def main():
    icon, alt, out = sys.argv[1], sys.argv[2], sys.argv[3]
    ladder = "".join(
        f'<figure><img src="{icon}" width="{s}" height="{s}"><figcaption>{s}</figcaption></figure>'
        for s in (128, 64, 48, 32, 16))
    panel_ladder = "".join(f'<img src="{icon}" width="{s}" height="{s}">' for s in (64, 48, 32, 24, 16))
    html = preview.HTML.format(icon=icon, ladder=panel_ladder)
    html = html.replace("</style>", HERO_CSS + "</style>", 1)
    html = html.replace("<body>", "<body>" + HERO.format(icon=icon, alt=alt, ladder=ladder), 1)
    hp = out.rsplit(".", 1)[0] + ".html"
    open(hp, "w", encoding="utf-8").write(html)
    chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    subprocess.run([chrome, "--headless", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
                    "--force-device-scale-factor=2", "--window-size=1200,1560",
                    f"--screenshot={out}", f"file://{hp}"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(out)


if __name__ == "__main__":
    main()
