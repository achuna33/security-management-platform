<?php
// TODO-205/P1 CLI 输入源族 fixture：$argv / fgets(STDIN) / filter_input 正例 + 普通文件读负例。
// 注：正例刻意裸用（不经 trim/(string) 包裹）——trim 在 SAFE_TRANSFORMS 截断污点是既有
// 标量变换设计（登记为已知边界，不在 P1 范围动语义）。
$db = new PDO('sqlite::memory:');

// 正例 1：$argv 超全局（register_argc_argv）
$db->query("SELECT * FROM users WHERE name='" . $argv[1] . "'");

// 正例 2：fgets(STDIN) 条件源
$db->query("SELECT * FROM users WHERE name='" . fgets(STDIN) . "'");

// 正例 3：filter_input(INPUT_GET, ...)
$db->query("SELECT * FROM users WHERE name='" . filter_input(INPUT_GET, 'name') . "'");

// 负例：fgets($fh) 普通文件读非源（静态可见路径无污点）
$fh = fopen('/data/known.txt', 'r');
$db->query("SELECT * FROM users WHERE name='" . trim((string) fgets($fh)) . "'");

// TODO-205/P2 追加：Laravel json() 直接调用形态（修复前漏判）；$req 短名检出（档位受
// "非 hops 路径无 origin trace"架构限制退 UNKNOWN——登记遗留，见台账 TODO-204）
function p2probe(PDO $db, $request, $req): void {
    $db->query("SELECT * FROM t WHERE j='" . $request->json('name') . "'");
    $db->query("SELECT * FROM t WHERE k='" . $req->input('name') . "'");
}
