package com.codeaudit.code_audit_backend.scan.inventory;

import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Scanner;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * round2 漏检修复（2026-11-17，miss-analysis 台账杠杆 1/2）入口提取器回归：
 *
 * <ul>
 *   <li>TP5 控制器去 Controller 后缀依赖（ShopXO {@code class QrCode extends Common}
 *       应用控制器 0 提取根因）+ 路径段判据排除框架基类 {@code thinkphp/library/think/Controller.php}；</li>
 *   <li>禅道约定（{@code module/<m>/control.php} → {@code /<m>-<action>.html}，zentaopms 入口 0 根因）；</li>
 *   <li>Discuz mod 分发（{@code source/module/<g>/<g>_<m>.php} → {@code /<g>.php?mod=<m>}）；</li>
 *   <li>DedeCMS 过程式（member/plus + 超全局输入 → whole-file 入口，resetpassword 密码重置面）；</li>
 *   <li>Go beego controller（struct 嵌入字段 + 接收者方法，harbor CVE-2019-16097 入口不可达根因）。</li>
 * </ul>
 *
 * <p>双层验证：①内联最小夹具（常驻 CI）；②真实 staging 语料 zip（路径缺省时 assumeTrue 跳过——
 * 本地 round2 会话可复验，见 eval/realworld-corpus/round2-miss-analysis-2026-11.md）。</p>
 */
class Round2EntryExtractorFixTest {

    private static final Path STAGING = Paths.get(System.getProperty("user.home"),
            ".aicodeaudit/realworld-staging");

    private static EntryRecord find(List<EntryRecord> records, String cls, String method) {
        for (EntryRecord r : records) {
            if ((cls == null || cls.equals(r.getClassName())) && method.equals(r.getMethodName())) {
                return r;
            }
        }
        return null;
    }

    // ── ① TP5 无后缀控制器 ─────────────────────────────────────────────────────

    @Test
    void tp5ControllerWithoutSuffixExtracted() {
        String source = "<?php\nnamespace app\\index\\controller;\n"
                + "use think\\Controller;\n"
                + "class QrCode extends Common\n{\n"
                + "    public function Download()\n    {\n"
                + "        $params = input();\n"
                + "        (new \\base\\Qrcode())->Download($params);\n"
                + "    }\n}\n";
        List<EntryRecord> records = PHPSourceEntryExtractor.extract(source,
                "shopxo-2.0.0/application/index/controller/Qrcode.php");
        EntryRecord download = find(records, "QrCode", "Download");
        assertNotNull(download, "TP5 无后缀控制器方法应被提取: " + records);
        assertEquals("thinkphp", download.getFramework());
        assertEquals("/qr_code/Download", download.getRoute());
    }

    @Test
    void frameworkBaseControllerClassNotExtracted() {
        String source = "<?php\nnamespace think;\n"
                + "class Controller\n{\n"
                + "    public function registerMiddleware()\n    {}\n}\n";
        List<EntryRecord> records = PHPSourceEntryExtractor.extract(source,
                "shopxo-2.0.0/thinkphp/library/think/Controller.php");
        assertTrue(records.isEmpty(), "框架基类（路径无 controller 段）不应产生入口: " + records);
    }

    // ── ② 禅道 module/<m>/control.php ────────────────────────────────────────

    @Test
    void zentaoControlMethodsExtracted() {
        String source = "<?php\n"
                + "class file extends control\n{\n"
                + "    public function delete($fileID, $confirm = 'no')\n    {\n"
                + "        $file = $this->file->getById($fileID);\n"
                + "    }\n}\n";
        List<EntryRecord> records = PHPSourceEntryExtractor.extract(source,
                "zentaopms/module/file/control.php");
        EntryRecord delete = find(records, "file", "delete");
        assertNotNull(delete, "禅道 control 方法应被提取: " + records);
        assertEquals("zentao", delete.getFramework());
        assertEquals("/file-delete.html", delete.getRoute());
        assertTrue(delete.getParamProfile().isWriteOperation(), "delete 应判写操作过 floor");
    }

    @Test
    void zentaoExtAndModelNotExtracted() {
        String ext = "<?php\nclass file extends control\n{\n public function delete() {}\n}\n";
        assertTrue(PHPSourceEntryExtractor.extract(ext, "zentaopms/module/file/ext/control/delete.php").isEmpty(),
                "ext/ 扩展目录不在禅道约定内");
        assertTrue(PHPSourceEntryExtractor.extract(ext, "zentaopms/module/file/model.php").isEmpty(),
                "model.php 不在禅道约定内");
    }

    // ── ③ Discuz mod 分发 / ④ DedeCMS 过程式 ─────────────────────────────────

    @Test
    void discuzModuleWholeFileEntry() {
        String source = "<?php\nif(!defined('IN_DISCUZ')) exit('Access Denied');\n"
                + "$uid = $_GET['uid'];\n";
        List<EntryRecord> records = PHPSourceEntryExtractor.extract(source,
                "DiscuzX-v3.4-20211022/upload/source/module/home/home_space.php");
        assertEquals(1, records.size(), "Discuz 模块每文件一入口: " + records);
        assertEquals("discuz", records.get(0).getFramework());
        assertEquals("/home.php?mod=space", records.get(0).getRoute());
        assertTrue(records.get(0).getParamProfile().isTakesExternalId(), "$_GET['uid'] 应触发 externalId 画像");
    }

    @Test
    void dedecmsProceduralEntryWithSuperglobal() {
        // DedeCMS 请求变量经 common.inc.php 全局注入——页面自身只有 $dopost 分发约定
        String source = "<?php\nrequire_once(dirname(__FILE__).'/config.php');\n"
                + "if($dopost == 'safequestion') { $row['safequestion'] == $safequestion; }\n";
        List<EntryRecord> records = PHPSourceEntryExtractor.extract(source,
                "dedecms-gbk-master/member/resetpassword.php");
        assertEquals(1, records.size(), "member/plus 过程式页面每文件一入口（$dopost 约定即输入面）: " + records);
        assertEquals("dedecms", records.get(0).getFramework());
        assertTrue(records.get(0).getRoute().endsWith("/member/resetpassword.php"));
        // 无超全局亦无分发变量的静态页不提
        assertTrue(PHPSourceEntryExtractor.extract("<?php echo 'x'; ?>",
                "dedecms-gbk-master/plus/about.php").isEmpty(), "无输入面不应提入口");
    }

    // ── ⑤ Go beego controller ────────────────────────────────────────────────

    @Test
    void beegoControllerMethodsExtracted() {
        String source = "package api\n\n"
                + "type UserAPI struct {\n"
                + "\tBaseController\n"
                + "\tcurrentUserID int\n"
                + "}\n\n"
                + "func (ua *UserAPI) Prepare() {}\n\n"
                + "func (ua *UserAPI) Post() {\n"
                + "\tua.DecodeJSONReq(&user)\n"
                + "}\n\n"
                + "func (ua *UserAPI) Delete() {}\n";
        List<EntryRecord> records = GoSourceEntryExtractor.extract(source, "src/core/api/user.go");
        assertNotNull(find(records, "UserAPI", "Post"), "beego Post 动词方法应被提取: " + records);
        EntryRecord post = find(records, "UserAPI", "Post");
        assertEquals("beego", post.getFramework());
        assertEquals("POST", post.getHttpMethod());
        // CVE-2019-16097 锚点：Post 名称无 save/update 词根，须靠写动词语义过 floor=3
        assertTrue(post.getParamProfile().isWriteOperation(), "POST 动词应判写操作");
        assertTrue(post.getPriorityScore() >= 3, "Post 优先级应过默认 floor=3: " + post.getPriorityScore());
        assertNotNull(find(records, "UserAPI", "Delete"), "beego Delete 应被提取");
        assertTrue(find(records, "UserAPI", "Prepare") == null, "生命周期 Prepare 应跳过");
    }

    @Test
    void goPlainStructNotController() {
        String source = "package model\n\ntype User struct {\n\tName string\n}\n\n"
                + "func (u *User) Save() {}\n";
        assertTrue(GoSourceEntryExtractor.extract(source, "src/model/user.go").isEmpty(),
                "无嵌入字段的普通 struct 不是 beego controller: ");
    }

    // ── ②' 真实 staging 语料（本地复验；CI 无语料时跳过）────────────────────────

    @Test
    void realWorldStagingArtifactsValidation() throws Exception {
        Path zentao = STAGING.resolve("zentaopms/upload.zip");
        assumeTrue(Files.isRegularFile(zentao), "无 staging 语料，跳过（本地 round2 会话复验用）");

        int zentaoEntries = 0;
        boolean hasFileDelete = false;
        try (ZipFile zip = new ZipFile(zentao.toFile())) {
            java.util.Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                String name = e.getName().replace('\\', '/');
                if (e.isDirectory() || !name.endsWith(".php")) {
                    continue;
                }
                List<EntryRecord> records = PHPSourceEntryExtractor.extract(read(zip, e), name);
                zentaoEntries += records.size();
                for (EntryRecord r : records) {
                    if ("/file-delete.html".equals(r.getRoute())) {
                        hasFileDelete = true;
                    }
                }
            }
        }
        assertTrue(zentaoEntries > 100, "禅道整树入口应数以百计: " + zentaoEntries);
        assertTrue(hasFileDelete, "module/file/control.php delete（CVE-2025-13787 面）应入清单");

        Path harbor = STAGING.resolve("harbor/upload.zip");
        assumeTrue(Files.isRegularFile(harbor), "无 harbor 语料，跳过");
        boolean hasUserApiPost = false;
        try (ZipFile zip = new ZipFile(harbor.toFile())) {
            java.util.Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                String name = e.getName().replace('\\', '/');
                if (e.isDirectory() || !name.endsWith(".go") || name.endsWith("_test.go")) {
                    continue;
                }
                for (EntryRecord r : GoSourceEntryExtractor.extract(read(zip, e), name)) {
                    if ("beego".equals(r.getFramework()) && "UserAPI".equals(r.getClassName())
                            && "Post".equals(r.getMethodName())) {
                        hasUserApiPost = true;
                    }
                }
            }
        }
        assertTrue(hasUserApiPost, "harbor UserAPI#Post（CVE-2019-16097 面）应入清单");
    }

    private static String read(ZipFile zip, ZipEntry entry) throws Exception {
        try (InputStream in = zip.getInputStream(entry);
             Scanner scanner = new Scanner(in, "UTF-8").useDelimiter("\\A")) {
            return scanner.hasNext() ? scanner.next() : "";
        }
    }
}
