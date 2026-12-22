#!/usr/bin/env python3
"""随影·代码审计系统 —— 应用图标生成器。

图标 = 连续曲率圆角底板（Apple squircle）+ 一对代码括号（磨砂玻璃）+ 紧随其后的投影。
本脚本只负责产出 SVG；栅格化见同目录 render.sh。

用法:
  python3 -I generate.py <out.svg> [key=value ...]
  例: python3 -I generate.py icon.svg bg=ink            # 墨蓝备选
      python3 -I generate.py icon.svg shadow_dy=80       # 影子再拉远一点

几何约定（1024 画布）:
  - 底板通铺整个画布，圆角沿边延伸 350px（= 229 × 1.528，iOS 连续圆角比例），角外透明
  - 字形整体上移 16px，为落向下方的投影留出视觉平衡
"""
import math
import sys

S = 1024.0
CX = CY = S / 2


# ────────────── 连续曲率圆角矩形 ──────────────
def _integrate(L, samples):
    """曲率 κ(s) = (π/L)·sin²(πs/L) 的中点法积分，两端曲率为 0，与直边 G2 连续。"""
    pts = []
    x = y = phi = 0.0
    ds = L / samples
    pts.append((x, y, phi))
    for i in range(samples):
        s = (i + 0.5) * ds
        kappa = (math.pi / L) * math.sin(math.pi * s / L) ** 2
        phi_mid = phi + kappa * ds / 2
        x += math.cos(phi_mid) * ds
        y += math.sin(phi_mid) * ds
        phi += kappa * ds
        pts.append((x, y, phi))
    return pts


def _corner(extent, n_seg, samples=30000):
    """一段 90° 拐角：从 (0, extent) 朝上出发，转到 (extent, 0) 朝右；角点在原点。"""
    lo, hi = 1.0, 20000.0
    for _ in range(60):                       # 二分求弧长，使沿边位移恰为 extent
        mid = (lo + hi) / 2
        if _integrate(mid, samples)[-1][0] < extent:
            lo = mid
        else:
            hi = mid
    L = (lo + hi) / 2
    pts = _integrate(L, samples)
    ds = L / samples

    def at(s):
        return pts[min(int(s / ds + 0.5), samples)]

    segs = []
    for k in range(n_seg):                    # 等弧长切成分段，逐段做 Hermite → Bézier
        x0, y0, p0 = at(L * k / n_seg)
        x1, y1, p1 = at(L * (k + 1) / n_seg)
        if k == n_seg - 1:
            x1, y1, p1 = extent, extent, math.pi / 2
        h = L / n_seg / 3
        to_corner = lambda p: (p[1], extent - p[0])       # 积分坐标 → 角点坐标
        segs.append((to_corner((x0, y0)),
                     to_corner((x0 + math.cos(p0) * h, y0 + math.sin(p0) * h)),
                     to_corner((x1 - math.cos(p1) * h, y1 - math.sin(p1) * h)),
                     to_corner((x1, y1))))
    return segs


def squircle_path(size, radius, n_seg=8):
    """四角对称拼接成闭合路径（顺时针），返回 SVG path d。"""
    extent = radius * 1.528
    segs = _corner(extent, n_seg)
    r = size
    f = lambda v: f"{v:.2f}".rstrip("0").rstrip(".")

    def emit(tr, reverse):
        order = list(reversed(segs)) if reverse else segs
        for p0, c1, c2, p3 in order:
            pts = (p3, c2, c1, p0) if reverse else (p0, c1, c2, p3)
            pts = [tr(p) for p in pts]
            yield "C" + " ".join(f"{f(p[0])} {f(p[1])}" for p in pts[1:])

    d = [f"M0 {f(extent)}"]
    d += emit(lambda p: p, False)                         # 左上：左边 → 上边
    d.append(f"H{f(r - extent)}")
    d += emit(lambda p: (r - p[0], p[1]), True)           # 右上：上边 → 右边
    d.append(f"V{f(r - extent)}")
    d += emit(lambda p: (r - p[0], r - p[1]), False)      # 右下：右边 → 下边
    d.append(f"H{f(extent)}")
    d += emit(lambda p: (p[0], r - p[1]), True)           # 左下：下边 → 左边
    d.append("Z")
    return " ".join(d)


# ────────────── 字形：带独立圆角的实体括号 ──────────────
def _rounded_polygon(verts, radii):
    """闭合多边形逐顶点倒圆角，返回 path d（直线 + 圆弧）。"""
    n = len(verts)
    out = []
    for i in range(n):
        P, V, N = verts[i - 1], verts[i], verts[(i + 1) % n]
        e_in = (V[0] - P[0], V[1] - P[1])
        e_out = (N[0] - V[0], N[1] - V[1])
        l_in, l_out = math.hypot(*e_in), math.hypot(*e_out)
        e_in = (e_in[0] / l_in, e_in[1] / l_in)
        e_out = (e_out[0] / l_out, e_out[1] / l_out)
        cross = e_in[0] * e_out[1] - e_in[1] * e_out[0]
        dot = max(-1.0, min(1.0, e_in[0] * e_out[0] + e_in[1] * e_out[1]))
        psi = math.atan2(cross, dot)                      # 有符号转角，屏幕坐标下正值 = SVG sweep 1
        r = radii[i]
        t = r * math.tan(abs(psi) / 2)
        t = min(t, l_in / 2, l_out / 2)                   # 切点不越过相邻边的中点
        r = t / math.tan(abs(psi) / 2) if abs(psi) > 1e-9 else 0.0
        q1 = (V[0] - e_in[0] * t, V[1] - e_in[1] * t)
        q2 = (V[0] + e_out[0] * t, V[1] + e_out[1] * t)
        out.append(("L", q1))
        out.append(("A", r, 1 if psi > 0 else 0, q2) if r > 0.05 else ("L", q2))

    def cmd(seg):
        if seg[0] == "L":
            return f"L{seg[1][0]:.2f} {seg[1][1]:.2f}"
        _, r, sweep, q2 = seg
        return f"A{r:.2f} {r:.2f} 0 0 {sweep} {q2[0]:.2f} {q2[1]:.2f}"

    start = out[0][1]
    return " ".join([f"M{start[0]:.2f} {start[1]:.2f}"] + [cmd(s) for s in out[1:] + [out[0]]]) + " Z"


def _chevron_outline(tip, end_a, end_b, w, cap_r, join_r, inner_r):
    """以中心线 end_a → tip → end_b 生成宽 w 的实体括号轮廓。

    cap_r：臂端两侧圆角；join_r：尖端外侧圆角；inner_r：内侧凹角的小圆角。
    """
    r = w / 2

    def unit(p, q):
        dx, dy = q[0] - p[0], q[1] - p[1]
        l = math.hypot(dx, dy)
        return dx / l, dy / l

    def inter(p1, d1, p2, d2):
        den = d1[0] * d2[1] - d1[1] * d2[0]
        t = ((p2[0] - p1[0]) * d2[1] - (p2[1] - p1[1]) * d2[0]) / den
        return (p1[0] + d1[0] * t, p1[1] + d1[1] * t)

    u1, u2 = unit(end_a, tip), unit(tip, end_b)
    left1, left2 = (-u1[1], u1[0]), (-u2[1], u2[0])       # 外侧法线
    o1 = (end_a[0] + left1[0] * r, end_a[1] + left1[1] * r)
    o2 = (end_b[0] + left2[0] * r, end_b[1] + left2[1] * r)
    i1 = (end_a[0] - left1[0] * r, end_a[1] - left1[1] * r)
    i2 = (end_b[0] - left2[0] * r, end_b[1] - left2[1] * r)
    verts = [o1, inter(o1, u1, o2, u2), o2, i2, inter(i1, u1, i2, u2), i1]
    return _rounded_polygon(verts, [cap_r, join_r, cap_r, cap_r, inner_r, cap_r])


def chevrons(cx, cy, a, b, gap, w, cap_r, join_r, inner_r):
    """一对左右括号。a：臂的水平投影；b：臂的竖直投影；gap：两括号臂端之间的净间距。"""
    h = (gap + w) / 2
    left = _chevron_outline((cx - h - a, cy), (cx - h, cy - b), (cx - h, cy + b), w, cap_r, join_r, inner_r)
    right = _chevron_outline((cx + h + a, cy), (cx + h, cy - b), (cx + h, cy + b), w, cap_r, join_r, inner_r)
    return [left, right]


# ────────────── 配色 ──────────────
PALETTES = {
    # 深空蓝（主方案）：与品牌蓝 #2563EB 同源，上亮下沉
    "deep": {
        "stops": [(0, "#3A84FF"), (0.40, "#2261F0"), (0.78, "#153FB4"), (1, "#0B2A86")],
        "top": ("#FFFFFF", 0.17), "topR": 0.62,
        "bottom": ("#020B2E", 0.38), "bottomR": 0.78,
    },
    # 墨蓝（备选）：更深更沉，贴近「科技深色」皮肤
    "ink": {
        "stops": [(0, "#2F6FE8"), (0.40, "#1B4ED8"), (0.80, "#1233A6"), (1, "#0A1F6E")],
        "top": ("#CFE2FF", 0.16), "topR": 0.58,
        "bottom": ("#01081F", 0.42), "bottomR": 0.78,
    },
}

TEMPLATE = '''<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="1024" height="1024" viewBox="0 0 1024 1024">
  <title>随影 · 代码审计系统</title>
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">
      {stops}
    </linearGradient>
    <radialGradient id="topLight" cx="0.5" cy="0" r="{topR}">
      <stop offset="0" stop-color="{topC}" stop-opacity="{topO}"/>
      <stop offset="1" stop-color="{topC}" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="bottomShade" cx="0.5" cy="1" r="{bottomR}">
      <stop offset="0" stop-color="{bottomC}" stop-opacity="{bottomO}"/>
      <stop offset="1" stop-color="{bottomC}" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="glass" x1="0" y1="0" x2="0" y2="1" gradientUnits="userSpaceOnUse">
      <stop offset="{gTop}" stop-color="{glassHi}"/>
      <stop offset="{gMid}" stop-color="{glassHi}"/>
      <stop offset="{gBot}" stop-color="{glassLo}"/>
    </linearGradient>
    <linearGradient id="rimFadeTop" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#FFFFFF" stop-opacity="0"/>
      <stop offset="0.26" stop-color="#FFFFFF" stop-opacity="{rimTopO}"/>
      <stop offset="0.74" stop-color="#FFFFFF" stop-opacity="{rimTopO}"/>
      <stop offset="1" stop-color="#FFFFFF" stop-opacity="0"/>
    </linearGradient>
    <linearGradient id="rimFadeBottom" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#03123F" stop-opacity="0"/>
      <stop offset="0.26" stop-color="#03123F" stop-opacity="{rimBotO}"/>
      <stop offset="0.74" stop-color="#03123F" stop-opacity="{rimBotO}"/>
      <stop offset="1" stop-color="#03123F" stop-opacity="0"/>
    </linearGradient>
    <path id="sqd" d="{sq}"/>
    <path id="gl" d="{gl}"/>
    <path id="gr" d="{gr}"/>
    <clipPath id="sq"><use href="#sqd"/></clipPath>

    <filter id="penumbra" x="-60%" y="-60%" width="220%" height="220%">
      <feGaussianBlur stdDeviation="{blurP}"/>
    </filter>
    <filter id="contact" x="-40%" y="-40%" width="180%" height="180%">
      <feGaussianBlur stdDeviation="{blurC}"/>
    </filter>
    <filter id="soft" x="-30%" y="-30%" width="160%" height="160%">
      <feGaussianBlur stdDeviation="{softBlur}"/>
    </filter>
    <filter id="softTop" x="-30%" y="-30%" width="160%" height="160%">
      <feGaussianBlur stdDeviation="{softTopBlur}"/>
    </filter>

    <!-- 字形本体的形状（白色）与用它相减得到的边带 -->
    <mask id="glyphBottom" maskUnits="userSpaceOnUse" x="0" y="0" width="1024" height="1024">
      {whiteMarks}
      <g transform="translate(0 {innerDy})" filter="url(#soft)">{blackMarks}</g>
    </mask>
    <mask id="glyphTop" maskUnits="userSpaceOnUse" x="0" y="0" width="1024" height="1024">
      {whiteMarks}
      <g transform="translate(0 {topDy})" filter="url(#softTop)">{blackMarks}</g>
    </mask>
    <mask id="sqTop" maskUnits="userSpaceOnUse" x="0" y="0" width="1024" height="1024">
      <use href="#sqd" fill="#FFFFFF"/>
      <use href="#sqd" fill="#000000" transform="translate(0 3)" filter="url(#soft)"/>
    </mask>
    <mask id="sqBottom" maskUnits="userSpaceOnUse" x="0" y="0" width="1024" height="1024">
      <use href="#sqd" fill="#FFFFFF"/>
      <use href="#sqd" fill="#000000" transform="translate(0 -4)" filter="url(#soft)"/>
    </mask>
  </defs>

  <g clip-path="url(#sq)">
    <!-- 底板：纵向渐变 + 顶部受光 + 底部压暗 -->
    <rect width="1024" height="1024" fill="url(#bg)"/>
    <rect width="1024" height="1024" fill="url(#topLight)"/>
    <rect width="1024" height="1024" fill="url(#bottomShade)"/>

    <!-- 影：紧随其形，落向右下（外层半影 + 内层接触影） -->
    <g transform="translate({pdx} {pdy})" opacity="{pO}" filter="url(#penumbra)">
      {penumbraMarks}
    </g>
    <g transform="translate({sdx} {sdy})" opacity="{sO}" filter="url(#contact)">
      {contactMarks}
    </g>

    <!-- 形：磨砂玻璃，顶光 -->
    {glassMarks}
    <rect width="1024" height="1024" fill="{innerC}" opacity="{innerO}" mask="url(#glyphBottom)"/>
    <rect width="1024" height="1024" fill="{grC}" opacity="{grO}" mask="url(#glyphTop)"/>

    <!-- 底板边缘光：上亮下暗，左右渐隐 -->
    <rect width="1024" height="1024" fill="url(#rimFadeTop)" mask="url(#sqTop)"/>
    <rect width="1024" height="1024" fill="url(#rimFadeBottom)" mask="url(#sqBottom)"/>
  </g>
</svg>
'''

# 定稿参数
DEFAULTS = dict(
    w=110, a=156, b=164, gap=68,               # 字形：描边宽、臂长、净间距
    capr=20, joinr=46, innerr=10,              # 字形圆角：臂端 / 尖端 / 内侧凹角
    dy=-16,                                    # 字形整体上移，给投影留平衡
    shadow_dx=38, shadow_dy=66,                # 接触影偏移
    shadow_blur=17, shadow_opacity=0.56,       # 接触影模糊与浓度（半影 = 3× 模糊、0.55× 浓度、1.5× 偏移）
    bg="deep",
    radius=229,                                # 底板圆角（22.4%，iOS 比例）
    glass_hi="#F2F6FF", glass_lo="#E1EAFF",    # 玻璃：上色 / 下色
    inner=9, inner_c="#5C8AEF", inner_o=0.46,  # 玻璃底缘厚边
    topd=5, rimo=0.85,                         # 玻璃顶缘高光
    rim_top=0.50, rim_bot=0.30,                # 底板边缘光强度
)


def build(out, **over):
    p = {**DEFAULTS, **over}
    cx, cy = CX, CY + float(p["dy"])
    pal = PALETTES[p["bg"]]
    w = float(p["w"])

    gl, gr = chevrons(cx, cy, float(p["a"]), float(p["b"]), float(p["gap"]), w,
                      float(p["capr"]), float(p["joinr"]), float(p["innerr"]))
    def use(fill):
        return (f'<use xlink:href="#gl" href="#gl" fill="{fill}"/>\n'
                f'      <use xlink:href="#gr" href="#gr" fill="{fill}"/>')

    marks = use

    top = cy - float(p["b"]) - w / 2
    bot = cy + float(p["b"]) + w / 2
    sdx, sdy = float(p["shadow_dx"]), float(p["shadow_dy"])
    svg = TEMPLATE.format(
        sq=squircle_path(S, float(p["radius"])), gl=gl, gr=gr,
        stops="\n      ".join(f'<stop offset="{o}" stop-color="{c}"/>' for o, c in pal["stops"]),
        topR=pal["topR"], topC=pal["top"][0], topO=pal["top"][1],
        bottomR=pal["bottomR"], bottomC=pal["bottom"][0], bottomO=pal["bottom"][1],
        gTop=f"{top / S:.4f}", gMid=f"{(top + (bot - top) * 0.62) / S:.4f}", gBot=f"{bot / S:.4f}",
        glassHi=p["glass_hi"], glassLo=p["glass_lo"],
        rimTopO=p["rim_top"], rimBotO=p["rim_bot"],
        blurC=f"{float(p['shadow_blur']):.1f}", blurP=f"{float(p['shadow_blur']) * 3.0:.1f}",
        softBlur="3.2", softTopBlur="3.6",
        innerDy=-float(p["inner"]), topDy=float(p["topd"]),
        whiteMarks=marks("#FFFFFF"), blackMarks=marks("#000000"),
        pdx=f"{sdx * 1.5:.1f}", pdy=f"{sdy * 1.5:.1f}", pO=f"{float(p['shadow_opacity']) * 0.55:.2f}",
        sdx=f"{sdx:.1f}", sdy=f"{sdy:.1f}", sO=f"{float(p['shadow_opacity']):.2f}",
        penumbraMarks=marks("#061A4D"), contactMarks=marks("#041338"),
        glassMarks=marks("url(#glass)"),
        innerC=p["inner_c"], innerO=p["inner_o"], grC="#FFFFFF", grO=p["rimo"],
    )
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(svg)
    return out


if __name__ == "__main__":
    out = sys.argv[1]
    kv = dict(arg.split("=", 1) for arg in sys.argv[2:])
    print(build(out, **kv))
