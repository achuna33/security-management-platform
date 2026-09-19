package com.audit.service;

import com.audit.model.HostAsset;
import com.audit.model.User;
import com.audit.repository.HostAssetRepository;
import org.apache.poi.ss.usermodel.Cell;
import org.apache.poi.ss.usermodel.DataFormatter;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.ss.usermodel.Workbook;
import org.apache.poi.ss.usermodel.WorkbookFactory;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.StringUtils;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

@Service
public class HostAssetService {
    private static final Logger logger = LoggerFactory.getLogger(HostAssetService.class);

    @Autowired
    private HostAssetRepository hostAssetRepository;

    @Autowired
    private TransactionTemplate transactionTemplate;

    public List<HostAsset> getAllHostAssets() {
        return hostAssetRepository.findAllByOrderByIdDesc();
    }

    public byte[] buildImportTemplate() throws IOException {
        String[] headers = {
                "主机名称", "主机IP", "环境", "中心名称", "业务线名称",
                "系统名称", "子系统名称", "系统编号", "开发支持人员"
        };

        try (Workbook workbook = new XSSFWorkbook(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            Sheet sheet = workbook.createSheet("主机资产导入");
            Row headerRow = sheet.createRow(0);
            for (int i = 0; i < headers.length; i++) {
                headerRow.createCell(i).setCellValue(headers[i]);
                sheet.setColumnWidth(i, 20 * 256);
            }

            Sheet guideSheet = workbook.createSheet("填写说明");
            String[][] guide = {
                    {"字段", "是否必填", "说明", "示例"},
                    {"主机名称", "是", "主机资产名称；容器清单可用「容器组/应用/部署」代替；为空的行将被跳过", "交易核心应用服务器"},
                    {"主机IP", "否", "主机主 IP；支持空格/逗号/分号分隔多个 IP，将拆成多条；与子系统名称共同定位一条记录", "10.1.2.3"},
                    {"环境", "否", "运行环境，可留空；兼容容器清单「环境」列", "生产"},
                    {"中心名称", "否", "所属中心，可留空；兼容「中心」列", "北京数据中心"},
                    {"业务线名称", "否", "所属业务线，可留空；兼容「战队名称」「战队」列", "核心业务线"},
                    {"系统名称", "否", "关联系统名称，可留空；兼容「系统」列", "核心交易系统"},
                    {"子系统名称", "否", "关联子系统；同一 IP 不同子系统视为不同记录；兼容「子系统」列", "核心交易"},
                    {"系统编号", "否", "系统编号，可留空", "SYS-001"},
                    {"开发支持人员", "否", "开发支持联系人，可留空", "张三"},
                    {"", "", "", ""},
                    {"使用说明", "", "", ""},
                    {"1", "第 1 行必须是表头，请勿修改列名", "", ""},
                    {"2", "从第 2 行起填写真实数据，每行一条主机资产", "", ""},
                    {"3", "主机名称必填；其余字段均可留空", "", ""},
                    {"4", "匹配键：主机IP + 子系统名称；无主机IP时始终按新增处理", "", ""},
                    {"5", "新增导入：匹配键已存在时跳过；不存在时新增", "", ""},
                    {"6", "覆盖导入：匹配键已存在时覆盖更新；不存在时新增", "", ""},
                    {"7", "也支持容器清单表头：环境/中心/战队/系统/子系统/容器组/实时IP地址", "", ""},
            };
            for (int r = 0; r < guide.length; r++) {
                Row row = guideSheet.createRow(r);
                for (int c = 0; c < guide[r].length; c++) {
                    row.createCell(c).setCellValue(guide[r][c]);
                }
            }
            guideSheet.setColumnWidth(0, 18 * 256);
            guideSheet.setColumnWidth(1, 12 * 256);
            guideSheet.setColumnWidth(2, 48 * 256);
            guideSheet.setColumnWidth(3, 28 * 256);

            workbook.write(out);
            return out.toByteArray();
        }
    }

    /**
     * Template aligned with 预发容器清单.xlsx headers.
     */
    public byte[] buildContainerImportTemplate() throws IOException {
        String[] headers = {
                "环境", "中心", "战队", "系统", "子系统", "命名空间", "应用", "服务",
                "部署", "容器组", "实时IP地址", "CPU", "内存", "镜像", "创建时间"
        };
        String[] sample = {
                "fat", "研发中心", "示例战队", "示例系统", "示例子系统", "demo-ns",
                "demo-app", "demo-svc", "demo-deploy", "demo-deploy-xxx-yyy",
                "10.18.33.75", "1", "3Gi",
                "preharborvip.docker.i.fbank.com/demo/app:master_20260818092853735",
                "2026-08-18 09:31"
        };

        try (Workbook workbook = new XSSFWorkbook(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            Sheet sheet = workbook.createSheet("容器清单");
            Row headerRow = sheet.createRow(0);
            for (int i = 0; i < headers.length; i++) {
                headerRow.createCell(i).setCellValue(headers[i]);
                sheet.setColumnWidth(i, 18 * 256);
            }
            Row sampleRow = sheet.createRow(1);
            for (int i = 0; i < sample.length; i++) {
                sampleRow.createCell(i).setCellValue(sample[i]);
            }
            sheet.setColumnWidth(9, 36 * 256);
            sheet.setColumnWidth(10, 16 * 256);
            sheet.setColumnWidth(13, 48 * 256);

            Sheet guideSheet = workbook.createSheet("填写说明");
            String[][] guide = {
                    {"字段", "是否必填", "说明", "示例"},
                    {"环境", "否", "运行环境", "fat / uat / prod"},
                    {"中心", "否", "所属中心", "研发中心"},
                    {"战队", "否", "所属战队", "零售小微战队"},
                    {"系统", "否", "所属系统，导入后可用于漏洞扫描按 IP 关联", "开放平台系统"},
                    {"子系统", "否", "所属子系统；与实时IP地址共同匹配已有记录", "自营业务网关"},
                    {"命名空间", "否", "K8s Namespace", "open"},
                    {"应用", "否", "应用名；容器组为空时可作为主机名称", "gateway-self-ops"},
                    {"服务", "否", "Service 名", "gateway-self-ops"},
                    {"部署", "否", "Deployment 名", "gateway-self-ops-sbkxi"},
                    {"容器组", "建议", "Pod 名；优先作为主机名称", "gateway-self-ops-sbkxi-5cc58868c7-n74d6"},
                    {"实时IP地址", "否", "支持空格/逗号/分号分隔多个 IP，将拆成多条", "10.18.38.9"},
                    {"CPU", "否", "CPU 配额", "1"},
                    {"内存", "否", "内存配额", "3Gi"},
                    {"镜像", "否", "容器镜像地址", "preharborvip.../app:tag"},
                    {"创建时间", "否", "容器创建时间", "2026-08-18 09:31"},
                    {"", "", "", ""},
                    {"匹配键", "", "实时IP地址 + 子系统；无 IP 时始终新增", ""},
                    {"导入方式", "", "新增导入：已存在则跳过；覆盖导入：已存在则更新", ""},
            };
            for (int r = 0; r < guide.length; r++) {
                Row row = guideSheet.createRow(r);
                for (int c = 0; c < guide[r].length; c++) {
                    row.createCell(c).setCellValue(guide[r][c]);
                }
            }
            guideSheet.setColumnWidth(0, 16 * 256);
            guideSheet.setColumnWidth(1, 12 * 256);
            guideSheet.setColumnWidth(2, 52 * 256);
            guideSheet.setColumnWidth(3, 36 * 256);

            workbook.write(out);
            return out.toByteArray();
        }
    }

    public HostAssetImportResult importAssets(MultipartFile file, User user) throws IOException {
        return importAssets(file, user, HostAssetImportMode.CREATE_ONLY);
    }

    /**
     * Import without a wrapping transaction. Each row commits in its own transaction so a
     * single-row DB failure cannot mark the whole import as rollback-only
     * ({@code UnexpectedRollbackException}).
     */
    public HostAssetImportResult importAssets(MultipartFile file, User user, HostAssetImportMode mode)
            throws IOException {
        HostAssetImportMode effectiveMode = mode != null ? mode : HostAssetImportMode.CREATE_ONLY;
        HostAssetImportResult result = new HostAssetImportResult();

        try (InputStream inputStream = file.getInputStream(); Workbook workbook = WorkbookFactory.create(inputStream)) {
            Sheet sheet = workbook.getSheetAt(0);
            if (sheet == null || sheet.getPhysicalNumberOfRows() == 0) {
                throw new IllegalArgumentException("Excel 文件为空");
            }

            HeaderIndex header = HeaderIndex.from(sheet.getRow(0));
            int lastRow = sheet.getLastRowNum();
            for (int i = 1; i <= lastRow; i++) {
                Row row = sheet.getRow(i);
                if (row == null || isBlankRow(row)) {
                    continue;
                }

                try {
                    transactionTemplate.executeWithoutResult(status -> importOneRow(row, header, effectiveMode, result));
                } catch (Exception e) {
                    result.incrementFailed();
                    String reason = summarizeImportFailure(e);
                    result.addFailureSample(i + 1, reason);
                    logger.warn("Failed to import host asset row {}: {}", i + 1, reason);
                }
            }
        }

        logger.info("Host asset import completed (mode={}): {}", effectiveMode, result.toMessage());
        return result;
    }

    private static String summarizeImportFailure(Exception e) {
        String message = e.getMessage() == null ? "" : e.getMessage();
        Throwable root = e;
        while (root.getCause() != null && root.getCause() != root) {
            root = root.getCause();
        }
        String rootMessage = root.getMessage() == null ? message : root.getMessage();
        if (rootMessage.contains("Duplicate entry") || message.contains("ConstraintViolation")
                || message.contains("UK_qbf59acytas4c4rqob8ydrsrk")
                || message.contains("uk_host_assets_main_ip")) {
            return "主机IP唯一约束冲突（同一IP不同子系统需先去掉 main_ip 唯一索引）: " + rootMessage;
        }
        return StringUtils.hasText(rootMessage) ? rootMessage : message;
    }

    private void importOneRow(Row row, HeaderIndex header, HostAssetImportMode mode, HostAssetImportResult result) {
        HostAsset asset = buildAsset(row, header);
        if (!StringUtils.hasText(asset.getName())) {
            result.incrementSkipped();
            return;
        }

        List<String> ips = splitIps(asset.getMainIp());
        if (ips.isEmpty()) {
            persistOneAsset(asset, "", mode, result);
            return;
        }
        for (String ip : ips) {
            HostAsset perIp = copyAsset(asset);
            perIp.setMainIp(ip);
            persistOneAsset(perIp, ip, mode, result);
        }
    }

    private void persistOneAsset(
            HostAsset asset,
            String mainIp,
            HostAssetImportMode mode,
            HostAssetImportResult result) {
        Optional<HostAsset> existing = findExisting(asset);
        if (existing.isPresent() && mode == HostAssetImportMode.CREATE_ONLY) {
            result.incrementSkipped();
            return;
        }

        Date now = new Date();
        if (existing.isPresent()) {
            HostAsset target = existing.get();
            apply(target, asset);
            if (!StringUtils.hasText(mainIp)) {
                target.setMainIp(null);
            }
            target.setUpdatedAt(now);
            hostAssetRepository.saveAndFlush(target);
            result.incrementUpdated();
            return;
        }

        HostAsset target = new HostAsset();
        apply(target, asset);
        if (!StringUtils.hasText(mainIp)) {
            target.setMainIp(null);
        }
        target.setCreatedAt(now);
        target.setUpdatedAt(now);
        hostAssetRepository.saveAndFlush(target);
        result.incrementCreated();
    }

    private static HostAsset copyAsset(HostAsset source) {
        HostAsset copy = new HostAsset();
        apply(copy, source);
        return copy;
    }

    /**
     * Match key: main IP + subsystem name. Rows without IP always create.
     */
    private Optional<HostAsset> findExisting(HostAsset asset) {
        if (!StringUtils.hasText(asset.getMainIp())) {
            return Optional.empty();
        }
        String mainIp = asset.getMainIp().trim();
        String subsystem = normalizeMatchValue(asset.getSubSystemName());
        return hostAssetRepository.findAllByMainIpOrderByIdAsc(mainIp).stream()
                .filter(existing -> Objects.equals(normalizeMatchValue(existing.getSubSystemName()), subsystem))
                .findFirst();
    }

    private static String normalizeMatchValue(String value) {
        return StringUtils.hasText(value) ? value.trim() : "";
    }

    static List<String> splitIps(String rawIps) {
        List<String> ips = new ArrayList<>();
        if (!StringUtils.hasText(rawIps)) {
            return ips;
        }
        for (String token : rawIps.split("[\\s,，;；|/]+")) {
            String ip = token == null ? "" : token.trim();
            if (StringUtils.hasText(ip) && !ips.contains(ip)) {
                ips.add(ip);
            }
        }
        return ips;
    }

    private static HostAsset buildAsset(Row row, HeaderIndex header) {
        HostAsset asset = new HostAsset();
        asset.setName(firstNonBlank(
                text(row, header.name),
                text(row, header.containerGroup),
                text(row, header.application),
                text(row, header.deployment)));
        asset.setMainIp(text(row, header.mainIp));
        asset.setEnv(text(row, header.env));
        asset.setCenterName(text(row, header.centerName));
        asset.setTeamName(text(row, header.teamName));
        asset.setSystemName(text(row, header.systemName));
        asset.setSubSystemName(text(row, header.subSystemName));
        asset.setSystemNumber(text(row, header.systemNumber));
        asset.setDevelopmentSupportPersonnel(text(row, header.developmentSupportPersonnel));
        asset.setNamespaceName(text(row, header.namespaceName));
        asset.setApplication(text(row, header.application));
        asset.setServiceName(text(row, header.serviceName));
        asset.setDeployment(text(row, header.deployment));
        asset.setContainerGroup(text(row, header.containerGroup));
        asset.setCpu(text(row, header.cpu));
        asset.setMemory(text(row, header.memory));
        asset.setImageRef(text(row, header.imageRef));
        asset.setContainerCreatedAt(text(row, header.containerCreatedAt));
        return asset;
    }

    private static String firstNonBlank(String... values) {
        if (values == null) {
            return "";
        }
        for (String value : values) {
            if (StringUtils.hasText(value)) {
                return value.trim();
            }
        }
        return "";
    }

    private static void apply(HostAsset target, HostAsset source) {
        target.setName(source.getName());
        target.setMainIp(source.getMainIp());
        target.setEnv(source.getEnv());
        target.setCenterName(source.getCenterName());
        target.setTeamName(source.getTeamName());
        target.setSystemName(source.getSystemName());
        target.setSubSystemName(source.getSubSystemName());
        target.setSystemNumber(source.getSystemNumber());
        target.setDevelopmentSupportPersonnel(source.getDevelopmentSupportPersonnel());
        target.setNamespaceName(source.getNamespaceName());
        target.setApplication(source.getApplication());
        target.setServiceName(source.getServiceName());
        target.setDeployment(source.getDeployment());
        target.setContainerGroup(source.getContainerGroup());
        target.setCpu(source.getCpu());
        target.setMemory(source.getMemory());
        target.setImageRef(source.getImageRef());
        target.setContainerCreatedAt(source.getContainerCreatedAt());
    }

    private static boolean isBlankRow(Row row) {
        for (int i = 0; i < row.getLastCellNum(); i++) {
            if (StringUtils.hasText(text(row, i))) {
                return false;
            }
        }
        return true;
    }

    private static String text(Row row, Integer index) {
        if (row == null || index == null || index < 0) {
            return "";
        }
        Cell cell = row.getCell(index);
        if (cell == null) {
            return "";
        }
        DataFormatter formatter = new DataFormatter(Locale.CHINA);
        String value = formatter.formatCellValue(cell);
        if (value == null) {
            return "";
        }
        String trimmed = value.trim();
        return "\\N".equalsIgnoreCase(trimmed) ? "" : trimmed;
    }

    public enum HostAssetImportMode {
        CREATE_ONLY,
        OVERWRITE;

        public static HostAssetImportMode from(String value) {
            if ("overwrite".equalsIgnoreCase(value) || "cover".equalsIgnoreCase(value)) {
                return OVERWRITE;
            }
            return CREATE_ONLY;
        }
    }

    public static class HostAssetImportResult {
        private int created;
        private int updated;
        private int skipped;
        private int failed;
        private final List<String> failureSamples = new ArrayList<>();

        public int getCreated() {
            return created;
        }

        public int getUpdated() {
            return updated;
        }

        public int getSkipped() {
            return skipped;
        }

        public int getFailed() {
            return failed;
        }

        public List<String> getFailureSamples() {
            return failureSamples;
        }

        private void incrementCreated() {
            created++;
        }

        private void incrementUpdated() {
            updated++;
        }

        private void incrementSkipped() {
            skipped++;
        }

        private void incrementFailed() {
            failed++;
        }

        private void addFailureSample(int excelRowNum, String reason) {
            if (failureSamples.size() >= 8) {
                return;
            }
            failureSamples.add("第 " + excelRowNum + " 行：" + reason);
        }

        public String toMessage() {
            StringBuilder sb = new StringBuilder();
            sb.append(String.format("主机资产导入完成：新增 %d 条，覆盖 %d 条，跳过 %d 条，失败 %d 条",
                    created, updated, skipped, failed));
            if (!failureSamples.isEmpty()) {
                sb.append("。失败示例：").append(String.join("；", failureSamples));
            }
            return sb.toString();
        }
    }

    private static class HeaderIndex {
        private Integer name;
        private Integer containerGroup;
        private Integer application;
        private Integer deployment;
        private Integer mainIp;
        private Integer env;
        private Integer centerName;
        private Integer teamName;
        private Integer systemName;
        private Integer subSystemName;
        private Integer systemNumber;
        private Integer developmentSupportPersonnel;
        private Integer namespaceName;
        private Integer serviceName;
        private Integer cpu;
        private Integer memory;
        private Integer imageRef;
        private Integer containerCreatedAt;

        static HeaderIndex from(Row headerRow) {
            HeaderIndex index = new HeaderIndex();
            if (headerRow == null) {
                return index;
            }
            for (int i = 0; i < headerRow.getLastCellNum(); i++) {
                String raw = text(headerRow, i);
                String normalized = normalizeHeader(raw);
                switch (normalized) {
                    case "name":
                    case "资产名称":
                    case "主机名称":
                        index.name = i;
                        break;
                    case "容器组":
                        index.containerGroup = i;
                        break;
                    case "应用":
                        index.application = i;
                        break;
                    case "部署":
                        index.deployment = i;
                        break;
                    case "mainip":
                    case "ip":
                    case "主机ip":
                    case "资产ip":
                    case "资产地址":
                    case "主机地址":
                    case "实时ip地址":
                    case "实时ip":
                    case "影响ip":
                    case "受影响ip":
                        index.mainIp = i;
                        break;
                    case "env":
                    case "环境":
                        index.env = i;
                        break;
                    case "centername":
                    case "中心名称":
                    case "中心":
                        index.centerName = i;
                        break;
                    case "teamname":
                    case "业务线名称":
                    case "业务线":
                    case "战队名称":
                    case "战队":
                        index.teamName = i;
                        break;
                    case "systemname":
                    case "系统名称":
                    case "系统":
                        index.systemName = i;
                        break;
                    case "subsystemname":
                    case "sub_system_name":
                    case "子系统名称":
                    case "子系统":
                        index.subSystemName = i;
                        break;
                    case "systemnumber":
                    case "系统编号":
                        index.systemNumber = i;
                        break;
                    case "developmentsupportpersonnel":
                    case "开发支持人员":
                        index.developmentSupportPersonnel = i;
                        break;
                    case "namespace":
                    case "namespacename":
                    case "命名空间":
                        index.namespaceName = i;
                        break;
                    case "service":
                    case "servicename":
                    case "服务":
                        index.serviceName = i;
                        break;
                    case "cpu":
                        index.cpu = i;
                        break;
                    case "memory":
                    case "内存":
                        index.memory = i;
                        break;
                    case "image":
                    case "imageref":
                    case "镜像":
                        index.imageRef = i;
                        break;
                    case "创建时间":
                    case "containercreatedat":
                        index.containerCreatedAt = i;
                        break;
                    default:
                        break;
                }
            }
            return index;
        }

        private static String normalizeHeader(String value) {
            if (!StringUtils.hasText(value)) {
                return "";
            }
            return value.trim()
                    .toLowerCase(Locale.ROOT)
                    .replaceAll("[\\s_\\-]+", "")
                    .replace("（", "")
                    .replace("）", "");
        }
    }
}
