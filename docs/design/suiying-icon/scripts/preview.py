#!/usr/bin/env python3
"""上下文预览：把图标放回真实界面位置（侧边栏、登录页、设置页、标签页、移动端抽屉），
按项目皮肤令牌复刻样式，用 Chrome 以 2x 截图。

用法: python3 -I preview.py <icon.png> <out.png> [label]
"""
import subprocess
import sys

HTML = '''<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<style>
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; padding: 28px; background: #E9ECF1;
         font-family: "Inter", "PingFang SC", -apple-system, "Helvetica Neue", Arial, sans-serif;
         -webkit-font-smoothing: antialiased; }}
  .row {{ display: flex; gap: 24px; align-items: stretch; margin-bottom: 24px; }}
  .panel {{ border-radius: 14px; overflow: hidden; box-shadow: 0 1px 3px rgba(16,24,40,.08); }}
  .cap {{ font-size: 12px; color: #647084; margin: 0 0 8px 2px; font-weight: 500; }}

  /* 侧边栏头部（.audit-sidebar__header / .workbench-brand） */
  .side {{ width: 260px; padding: 0 24px; min-height: 88px; display: flex; align-items: center; }}
  .brand {{ display: flex; align-items: center; gap: 11px; }}
  .avatar-sq {{ width: 38px; height: 38px; border-radius: 8px; object-fit: cover; }}
  .avatar-round {{ width: 32px; height: 32px; border-radius: 50%; object-fit: cover; }}
  .brand .name {{ display: block; font-size: 16px; font-weight: 700; letter-spacing: -.3px; line-height: 1.5; }}
  .brand .caption {{ display: block; margin-top: 3px; font-size: 8px; font-weight: 600; letter-spacing: 1px; white-space: nowrap; }}
  .menu {{ padding: 8px 0 18px; }}
  .mi {{ margin: 5px 6px; height: 44px; line-height: 44px; border-radius: 9px; padding: 0 16px; font-size: 14px; display: flex; gap: 10px; align-items: center; }}
  .mi.on {{ }}
  .mi .ic {{ width: 16px; height: 16px; border: 1.5px solid currentColor; border-radius: 4px; opacity: .8; }}

  /* 登录卡片（.workbench-login__card） */
  .login {{ width: 400px; padding: 40px 36px; border-radius: 14px; border: 1px solid; }}
  .login .icon {{ display: block; width: 64px; height: 64px; object-fit: contain; border-radius: 16px; }}
  .login h1 {{ font-size: 22px; font-weight: 700; margin: 18px 0 6px; letter-spacing: -.3px; }}
  .login p {{ font-size: 14px; margin: 0 0 22px; }}
  .field {{ height: 44px; border-radius: 10px; border: 1px solid; margin-bottom: 14px; padding: 0 14px; font-size: 14px; display:flex; align-items:center; }}
  .submit {{ height: 44px; border-radius: 999px; background: #2563EB; color: #fff; font-size: 15px; font-weight: 600; display:flex; align-items:center; justify-content:center; margin-top: 8px; }}

  /* 设置页预览 */
  .settings {{ flex: 1; padding: 22px 26px; border-radius: 14px; border: 1px solid; }}
  .settings .hd {{ display:flex; align-items:center; gap:8px; font-weight:600; font-size:16px; margin-bottom: 6px; }}
  .settings .desc {{ font-size: 14px; margin: 0 0 18px; }}
  .settings .preview {{ display:flex; align-items:center; gap: 22px; }}
  .settings .pv {{ width: 90px; height: 90px; object-fit: contain; }}
  .btn {{ display:inline-flex; align-items:center; gap:8px; height: 40px; padding: 0 16px; border-radius: 10px; font-size: 14px; font-weight: 500; }}
  .btn.p {{ background:#2563EB; color:#fff; }}
  .btn.d {{ border:1px solid; }}

  /* 浏览器标签页 */
  .tabs {{ padding: 8px 10px 0; display:flex; gap: 2px; align-items: flex-end; }}
  .tab {{ display:flex; align-items:center; gap: 8px; height: 34px; padding: 0 12px; border-radius: 8px 8px 0 0; font-size: 12px; min-width: 200px; }}
  .tab img {{ width: 16px; height: 16px; }}
  .tabbar {{ height: 40px; }}
  .x {{ margin-left:auto; opacity:.6; font-size: 14px; }}

  .l {{ background: #FFFFFF; color: #172033; --sub: #647084; --ter: #7C879B; --mut: #F8FAFC; --bd: #E5E9F0; }}
  .d {{ background: #1F2530; color: #E6EBF2; --sub: #A8B3C2; --ter: #7C879B; --mut: #242C38; --bd: rgba(255,255,255,.10); }}
  .side.l {{ border-right: 1px solid #EDF0F4; }}
  .side.d {{ border-right: 1px solid rgba(255,255,255,.07); }}
  .mi {{ color: var(--sub); }}
  .mi.on {{ background: color-mix(in srgb, #2563EB 12%, transparent); color: #2563EB; font-weight: 500; }}
  .d .mi.on {{ background: rgba(74,135,184,.16); color: #4A87B8; }}
  .brand .caption {{ color: var(--ter); }}
  .login {{ background: var(--bg2); border-color: var(--bd); box-shadow: 0 4px 12px rgba(16,24,40,.08); }}
  .login .icon {{ box-shadow: 0 1px 2px rgba(16,24,40,.05); }}
  .d .login .icon {{ box-shadow: 0 1px 2px rgba(0,0,0,.35); }}
  .login p, .settings .desc {{ color: var(--sub); }}
  .field {{ border-color: var(--bd); color: var(--ter); }}
  .l {{ --bg2: #FFFFFF; }} .d {{ --bg2: #1B212B; }}
  .settings {{ background: var(--bg2); border-color: var(--bd); }}
  .d .btn.p {{ background:#4A87B8; }}
  .btn.d {{ border-color: var(--bd); }}
  .tabbar {{ background: var(--mut); }}
  .tab {{ background: var(--bg2); color: var(--sub); }}
  .tab.on {{ color: inherit; }}
</style></head><body>
<div class="row">
  <div class="panel l side">
    <div style="width:100%">
      <div class="brand"><img class="avatar-sq" src="{icon}"><div><span class="name">随影·代码审计系统</span><span class="caption">SECURITY WORKSPACE</span></div></div>
    </div>
  </div>
  <div class="panel l login">
    <img class="icon" src="{icon}">
    <h1>随影·代码审计系统</h1>
    <p>登录以继续你的代码安全审计。</p>
    <div class="field">用户名</div><div class="field">密码</div>
    <div class="submit">登录</div>
  </div>
  <div class="panel l settings">
    <div class="hd">ⓘ 系统名称与图标</div>
    <p class="desc">自定义系统名称与图标，将显示在侧边栏、顶部导航、登录页及浏览器标签页中。</p>
    <div class="preview"><img class="pv" src="{icon}"><span style="color:var(--sub);font-size:14px">当前图标预览</span></div>
    <div style="display:flex;gap:12px;margin-top:8px"><span class="btn p">⤒ 上传图标</span><span class="btn d">恢复默认图标</span></div>
  </div>
</div>
<div class="row">
  <div class="panel d side">
    <div style="width:100%">
      <div class="brand"><img class="avatar-sq" src="{icon}"><div><span class="name">随影·代码审计系统</span><span class="caption">SECURITY WORKSPACE</span></div></div>
      <div class="menu"><div class="mi on"><span class="ic"></span>审计任务</div><div class="mi"><span class="ic"></span>项目管理</div></div>
    </div>
  </div>
  <div class="panel d login">
    <img class="icon" src="{icon}">
    <h1>随影·代码审计系统</h1>
    <p>登录以继续你的代码安全审计。</p>
    <div class="field">用户名</div><div class="field">密码</div>
    <div class="submit">登录</div>
  </div>
  <div class="panel d" style="flex:1;display:flex;flex-direction:column;justify-content:center;padding:22px 26px">
    <div class="cap" style="color:var(--sub)">浏览器标签页（16px）</div>
    <div class="tabs"><div class="tab on"><img src="{icon}">随影·代码审计系统</div><div class="tab"><span style="width:16px;height:16px;border-radius:4px;background:#8A94A6;display:inline-block"></span>其他标签页</div><span class="x">＋</span></div>
    <div class="tabbar"></div>
    <div class="cap" style="color:var(--sub);margin-top:18px">移动端抽屉 与 像素阶梯</div>
    <div class="brand" style="margin-top:14px"><img class="avatar-round" src="{icon}"><span style="font-size:15px;font-weight:600">随影·代码审计系统</span><span style="color:var(--sub);font-size:12px;margin-left:6px">32px，圆形裁切</span></div>
    <div style="display:flex;align-items:flex-end;gap:14px;margin-top:16px">
      {ladder}
    </div>
    </div>
  </div>
</div>
</body></html>
'''


def main():
    icon, out = sys.argv[1], sys.argv[2]
    ladder = "".join(f'<img src="{icon}" width="{s}" height="{s}">' for s in (64, 48, 32, 24, 16))
    html = HTML.format(icon=icon, ladder=ladder)
    hp = out.rsplit(".", 1)[0] + ".html"
    open(hp, "w", encoding="utf-8").write(html)
    chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    subprocess.run([chrome, "--headless", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
                    "--force-device-scale-factor=2", "--window-size=1200,880",
                    f"--screenshot={out}", f"file://{hp}"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(out)


if __name__ == "__main__":
    main()
