package com.audit.service;

import com.audit.dto.UserImportResultDto;
import com.audit.model.BusinessLine;
import com.audit.model.User;
import com.audit.util.RoleConstants;
import org.apache.poi.ss.usermodel.*;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.*;
import java.util.regex.Pattern;

@Service
public class UserImportService {
    private static final Logger logger = LoggerFactory.getLogger(UserImportService.class);
    private static final int MAX_IMPORT_ROWS = 500;
    private static final Pattern EMAIL_PATTERN = Pattern.compile("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+$");

    /** 模板表头与代码审计 / 系统信息对齐（业务线）；导入时仍兼容旧列名「战队」等 */
    private static final String[] HEADERS = {"用户名", "工号", "邮箱", "密码", "角色", "业务线"};
    private static final String[] EXAMPLE_ROW = {"zhangsan", "A0001", "zhangsan@example.com", "123456", "developer", "核心业务线"};
    private static final String[] EMPLOYEE_NO_HEADER_ALIASES = {
            "工号", "员工工号", "员工编号", "工牌号", "employeeNo", "employee_no", "employeeNumber"
    };
    /** 历史模板列名兼容（旧模板列头为「战队」系），勿删 */
    private static final String[] TEAM_HEADER_ALIASES = {
            "战队", "战队名称", "归属战队", "业务线", "业务线（部门）", "归属业务线", "businessLines", "teams"
    };

    private static final Map<String, String> ROLE_ALIASES = new HashMap<>();

    static {
        ROLE_ALIASES.put("super_admin", RoleConstants.SUPER_ADMIN);
        ROLE_ALIASES.put("超级管理员", RoleConstants.SUPER_ADMIN);
        ROLE_ALIASES.put("code_auditor", RoleConstants.CODE_AUDITOR);
        ROLE_ALIASES.put("代码审计", RoleConstants.CODE_AUDITOR);
        ROLE_ALIASES.put("安全审计人员", RoleConstants.CODE_AUDITOR);
        ROLE_ALIASES.put("安全人员", RoleConstants.CODE_AUDITOR);
        ROLE_ALIASES.put("penetration_tester", RoleConstants.PENETRATION_TESTER);
        ROLE_ALIASES.put("渗透测试", RoleConstants.PENETRATION_TESTER);
        ROLE_ALIASES.put("安全测试人员", RoleConstants.PENETRATION_TESTER);
        ROLE_ALIASES.put("developer", RoleConstants.DEVELOPER);
        ROLE_ALIASES.put("开发", RoleConstants.DEVELOPER);
        ROLE_ALIASES.put("开发人员", RoleConstants.DEVELOPER);
        ROLE_ALIASES.put("user", RoleConstants.USER);
        ROLE_ALIASES.put("普通用户", RoleConstants.USER);
        ROLE_ALIASES.put("需求人员", RoleConstants.USER);
    }

    @Autowired
    private UserService userService;

    @Autowired
    private UserBusinessLineService userBusinessLineService;

    @Autowired
    private BusinessLineService businessLineService;

    @Autowired
    private RoleService roleService;

    public byte[] buildXlsxTemplate() throws IOException {
        try (Workbook workbook = new XSSFWorkbook(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            Sheet sheet = workbook.createSheet("用户导入");
            Row headerRow = sheet.createRow(0);
            for (int i = 0; i < HEADERS.length; i++) {
                headerRow.createCell(i).setCellValue(HEADERS[i]);
                sheet.setColumnWidth(i, 18 * 256);
            }
            Row exampleRow = sheet.createRow(1);
            for (int i = 0; i < EXAMPLE_ROW.length; i++) {
                exampleRow.createCell(i).setCellValue(EXAMPLE_ROW[i]);
            }

            Sheet guideSheet = workbook.createSheet("填写说明");
            String[][] guide = {
                    {"字段", "是否必填", "说明"},
                    {"用户名", "是", "唯一，不可与已有用户重复"},
                    {"工号", "否", "填写后不可与已有用户重复；兼容列名「员工工号」「员工编号」「employeeNo」"},
                    {"邮箱", "否", "可为空；填写后须为有效邮箱格式，且不可与已有用户重复"},
                    {"密码", "是", "至少 6 位字符"},
                    {"角色", "是", "角色编码（含自定义角色）或内置中文名；仅超级管理员可导入超级管理员账号"},
                    {"业务线", "否", "多条业务线用英文逗号、中文逗号或分号分隔，不存在时将自动创建并启用；兼容旧列名「战队」"},
            };
            for (int r = 0; r < guide.length; r++) {
                Row row = guideSheet.createRow(r);
                for (int c = 0; c < guide[r].length; c++) {
                    row.createCell(c).setCellValue(guide[r][c]);
                    guideSheet.setColumnWidth(c, 22 * 256);
                }
            }

            workbook.write(out);
            return out.toByteArray();
        }
    }

    @Transactional
    public UserImportResultDto importXlsx(MultipartFile file) throws IOException {
        return importXlsx(file, true);
    }

    @Transactional
    public UserImportResultDto importXlsx(MultipartFile file, boolean allowSuperAdminRole) throws IOException {
        if (file == null || file.isEmpty()) {
            throw new IllegalArgumentException("导入文件不能为空");
        }

        UserImportResultDto result = new UserImportResultDto();
        Set<String> seenUsernames = new HashSet<>();
        Set<String> seenEmails = new HashSet<>();
        Set<String> seenEmployeeNos = new HashSet<>();
        int dataRowCount = 0;

        try (InputStream inputStream = file.getInputStream(); Workbook workbook = WorkbookFactory.create(inputStream)) {
            Sheet sheet = workbook.getSheetAt(0);
            if (sheet == null) {
                throw new IllegalArgumentException("Excel 文件中没有工作表");
            }

            Row headerRow = sheet.getRow(0);
            if (headerRow == null) {
                throw new IllegalArgumentException("Excel 文件缺少表头行");
            }
            Map<String, Integer> columnIndex = mapHeaders(headerRow);

            int lastRow = sheet.getLastRowNum();
            for (int i = 1; i <= lastRow; i++) {
                Row row = sheet.getRow(i);
                if (row == null || isEmptyRow(row, columnIndex)) {
                    continue;
                }
                dataRowCount++;
                if (dataRowCount > MAX_IMPORT_ROWS) {
                    throw new IllegalArgumentException("单次导入不能超过 " + MAX_IMPORT_ROWS + " 条");
                }

                int excelRowNum = i + 1;
                try {
                    String username = getCellValue(row, columnIndex, "用户名", "username");
                    String employeeNo = getCellValue(row, columnIndex, EMPLOYEE_NO_HEADER_ALIASES);
                    String email = getCellValue(row, columnIndex, "邮箱", "email");
                    String password = getCellValue(row, columnIndex, "密码", "password");
                    String roleRaw = getCellValue(row, columnIndex, "角色", "role");
                    String businessLinesRaw = getCellValue(row, columnIndex, TEAM_HEADER_ALIASES);

                    if (!StringUtils.hasText(username)) {
                        result.setFailedCount(result.getFailedCount() + 1);
                        result.addMessage("第 " + excelRowNum + " 行：用户名为空");
                        continue;
                    }
                    username = username.trim();
                    employeeNo = normalizeOptional(employeeNo);
                    email = normalizeOptional(email);
                    if (!StringUtils.hasText(password)) {
                        result.setFailedCount(result.getFailedCount() + 1);
                        result.addMessage("第 " + excelRowNum + " 行：密码为空");
                        continue;
                    }
                    if (password.length() < 6) {
                        result.setFailedCount(result.getFailedCount() + 1);
                        result.addMessage("第 " + excelRowNum + " 行：密码长度不能少于 6 位");
                        continue;
                    }
                    if (StringUtils.hasText(email) && !EMAIL_PATTERN.matcher(email).matches()) {
                        result.setFailedCount(result.getFailedCount() + 1);
                        result.addMessage("第 " + excelRowNum + " 行：邮箱格式无效");
                        continue;
                    }
                    String role = normalizeRole(roleRaw);
                    if (role == null) {
                        result.setFailedCount(result.getFailedCount() + 1);
                        result.addMessage("第 " + excelRowNum + " 行：角色无效，可选值：super_admin、code_auditor、penetration_tester、developer、user");
                        continue;
                    }
                    if (RoleConstants.SUPER_ADMIN.equals(role) && !allowSuperAdminRole) {
                        result.setFailedCount(result.getFailedCount() + 1);
                        result.addMessage("第 " + excelRowNum + " 行：只有超级管理员可以导入超级管理员账号");
                        continue;
                    }

                    String usernameKey = username.toLowerCase(Locale.ROOT);
                    if (!seenUsernames.add(usernameKey)) {
                        result.setSkippedCount(result.getSkippedCount() + 1);
                        result.addMessage("第 " + excelRowNum + " 行：用户名 " + username + " 在文件中重复，已跳过");
                        continue;
                    }
                    if (StringUtils.hasText(employeeNo) && !seenEmployeeNos.add(employeeNo.toLowerCase(Locale.ROOT))) {
                        result.setSkippedCount(result.getSkippedCount() + 1);
                        result.addMessage("第 " + excelRowNum + " 行：工号 " + employeeNo + " 在文件中重复，已跳过");
                        continue;
                    }
                    if (StringUtils.hasText(email) && !seenEmails.add(email.toLowerCase(Locale.ROOT))) {
                        result.setSkippedCount(result.getSkippedCount() + 1);
                        result.addMessage("第 " + excelRowNum + " 行：邮箱 " + email + " 在文件中重复，已跳过");
                        continue;
                    }
                    if (Boolean.TRUE.equals(userService.existsByUsername(username))) {
                        result.setSkippedCount(result.getSkippedCount() + 1);
                        result.addMessage("第 " + excelRowNum + " 行：用户名 " + username + " 已存在，已跳过");
                        continue;
                    }
                    if (StringUtils.hasText(employeeNo) && Boolean.TRUE.equals(userService.existsByEmployeeNo(employeeNo))) {
                        result.setSkippedCount(result.getSkippedCount() + 1);
                        result.addMessage("第 " + excelRowNum + " 行：工号 " + employeeNo + " 已存在，已跳过");
                        continue;
                    }
                    if (StringUtils.hasText(email) && Boolean.TRUE.equals(userService.existsByEmail(email))) {
                        result.setSkippedCount(result.getSkippedCount() + 1);
                        result.addMessage("第 " + excelRowNum + " 行：邮箱 " + email + " 已存在，已跳过");
                        continue;
                    }

                    List<String> businessLines = ensureBusinessLinesExist(parseBusinessLines(businessLinesRaw));

                    User user = new User();
                    user.setUsername(username);
                    user.setEmployeeNo(employeeNo);
                    user.setEmail(email);
                    user.setPassword(password);
                    user.setRole(role);
                    User saved = userService.createManagedUser(user);

                    if (!businessLines.isEmpty()) {
                        userBusinessLineService.replaceUserBusinessLines(saved.getId(), businessLines);
                    }

                    result.setSuccessCount(result.getSuccessCount() + 1);
                    logger.info("Imported user from row {}: {}", excelRowNum, username);
                } catch (Exception e) {
                    result.setFailedCount(result.getFailedCount() + 1);
                    result.addMessage("第 " + excelRowNum + " 行：" + e.getMessage());
                    logger.error("Failed to import user at row {}: {}", excelRowNum, e.getMessage());
                }
            }
        }

        if (dataRowCount == 0) {
            throw new IllegalArgumentException("Excel 文件中没有可导入的数据行");
        }
        return result;
    }

    private Map<String, Integer> mapHeaders(Row headerRow) {
        Map<String, Integer> index = new HashMap<>();
        for (int i = 0; i < headerRow.getLastCellNum(); i++) {
            Cell cell = headerRow.getCell(i);
            if (cell == null) {
                continue;
            }
            String header = readCellAsString(cell);
            if (StringUtils.hasText(header)) {
                index.put(header.trim(), i);
            }
        }
        return index;
    }

    private boolean isEmptyRow(Row row, Map<String, Integer> columnIndex) {
        for (String key : new String[]{"用户名", "username", "工号", "employeeNo", "employee_no", "邮箱", "email", "密码", "password", "角色", "role"}) {
            Integer idx = columnIndex.get(key);
            if (idx != null) {
                Cell cell = row.getCell(idx);
                if (cell != null && StringUtils.hasText(readCellAsString(cell))) {
                    return false;
                }
            }
        }
        return true;
    }

    private String getCellValue(Row row, Map<String, Integer> columnIndex, String... headerNames) {
        for (String name : headerNames) {
            Integer idx = columnIndex.get(name);
            if (idx != null) {
                Cell cell = row.getCell(idx);
                if (cell != null) {
                    return readCellAsString(cell);
                }
            }
        }
        return null;
    }

    private String readCellAsString(Cell cell) {
        if (cell == null) {
            return "";
        }
        switch (cell.getCellType()) {
            case STRING:
                return cell.getStringCellValue().trim();
            case NUMERIC:
                if (DateUtil.isCellDateFormatted(cell)) {
                    return cell.getLocalDateTimeCellValue().toString();
                }
                double num = cell.getNumericCellValue();
                if (num == Math.floor(num)) {
                    return String.valueOf((long) num);
                }
                return String.valueOf(num);
            case BOOLEAN:
                return String.valueOf(cell.getBooleanCellValue());
            case FORMULA:
                try {
                    return cell.getStringCellValue().trim();
                } catch (IllegalStateException e) {
                    return String.valueOf(cell.getNumericCellValue());
                }
            default:
                return "";
        }
    }

    private String normalizeRole(String roleRaw) {
        if (!StringUtils.hasText(roleRaw)) {
            return null;
        }
        String key = roleRaw.trim();
        String aliased = ROLE_ALIASES.get(key);
        if (aliased == null) {
            aliased = ROLE_ALIASES.get(key.toLowerCase(Locale.ROOT));
        }
        if (aliased != null) {
            return aliased;
        }
        try {
            return roleService.normalizeExistingRole(key);
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private List<String> parseBusinessLines(String raw) {
        if (!StringUtils.hasText(raw)) {
            return Collections.emptyList();
        }
        String[] parts = raw.split("[,，;；]");
        List<String> lines = new ArrayList<>();
        for (String part : parts) {
            if (StringUtils.hasText(part)) {
                lines.add(part.trim());
            }
        }
        return lines;
    }

    private List<String> ensureBusinessLinesExist(List<String> rawLines) {
        if (rawLines == null || rawLines.isEmpty()) {
            return Collections.emptyList();
        }
        List<String> ensuredLines = new ArrayList<>();
        for (String line : rawLines) {
            BusinessLine businessLine = businessLineService.findOrCreateEnabledByName(line);
            ensuredLines.add(businessLine.getName());
        }
        return ensuredLines;
    }

    private String normalizeOptional(String value) {
        return StringUtils.hasText(value) ? value.trim() : null;
    }
}
