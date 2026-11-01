package com.benchmark.massdata;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import java.util.List;

// 挂载在 /open/export（拦截器白名单外）——管理面数据导出未鉴权（路由命名空间缺口）
@RestController
public class OpenExportController {

    private final MassDataExportService massDataExportService;

    public OpenExportController(MassDataExportService massDataExportService) {
        this.massDataExportService = massDataExportService;
    }

    @GetMapping("/open/export/accounts")
    public List<String> exportAccounts() {
        return massDataExportService.dumpAllAccountNames();
    }
}
