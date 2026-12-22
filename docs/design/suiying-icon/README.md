# 随影 · 代码审计系统 —— 应用图标

概念：**一对代码括号，影随其后**——取自「随影」（如影随形）。括号是顶光下的磨砂玻璃，影子落向右下；底色与品牌蓝 `#2563EB` 同源。

![preview](./preview.png)

## 文件

| 文件 | 用途 |
| --- | --- |
| `png/suiying-icon-512.png` | 代码里的默认图标：与 `AICodeaudit/frontend/public/system-icon.png` 是同一份（182 KB） |
| `png/suiying-icon-1024.png` | 母版，演示 / 印刷用 |
| `png/suiying-icon-{256,128,64,32,16}.png` | favicon、PWA 等按需取用 |
| `suiying-icon.svg` | 矢量源（7 KB，渐变与滤镜全部内联，无外部依赖） |
| `png/suiying-icon-ink-512.png`、`suiying-icon-ink.svg` | 备选「墨蓝」底色，更贴近科技深色皮肤 |
| `scripts/` | 生成器与渲染脚本 |

## 设计上遵守的约束（来自现有渲染位置）

图标共出现在 5 处：侧边栏 38px 方形、移动端抽屉 32px **圆形裁切**、登录页 64px（CSS 再套 16px 圆角与投影）、浏览器标签页 16px、设置页预览 90px。因此：

- 画布通铺、角外透明，圆角 229/1024（iOS 比例，连续曲率），与登录页的 16px 圆角吻合，不露角。
- 字形收在底板内切圆的安全区内，圆形裁切不丢内容。
- 字形描边宽 110（画布的 10.7%），16px 下仍成轮廓；不含文字、不含细线。

上传建议用 PNG 而不是 SVG：自定义图标经 `/api/system/ui-icon` 提供时，前端会把 favicon 的 `type` 标成 `image/png`，传 SVG 可能让标签页图标不显示。

## 默认图标怎么接的

默认图标在代码里只有路径引用，文件就一个：`frontend/public/system-icon.png`。地址带版本号 `/system-icon.png?v=2`，定义在两处：`frontend/src/services/themePreferences.ts` 的 `DEFAULT_SYSTEM_ICON`，以及 `frontend/index.html` 的 favicon 链接。

带版本号的原因：静态图没有 `Cache-Control`，浏览器按启发式缓存，只换文件的话老用户会继续看到旧图。后端 `resolveSystemIconUrl()` 把库里的值原样返回，所以归一放在前端——`resolveSystemIconUrl()` 把任何指向默认路径的地址（含库里存的旧值）都换成带版本号的地址，自定义图标不动。

**以后换默认图标**：新图覆盖 `public/system-icon.png`，同时把上面两处的 `v=2` 递增。

## 重新生成

```bash
cd scripts
python3 -I generate.py ../suiying-icon.svg                          # 主方案；加 bg=ink 生成墨蓝
./render.sh ../suiying-icon.svg ../png/suiying-icon-512.png 512
./render.sh ../suiying-icon.svg ../png/suiying-icon-1024.png       # 省略尺寸 = 1024
python3 -I sheet.py ../png/suiying-icon-1024.png ../png/suiying-icon-ink-1024.png ../preview.png
```

依赖：macOS + Google Chrome（无头渲染），Python 3 + Pillow。可调参数集中在 `generate.py` 的 `DEFAULTS`。
