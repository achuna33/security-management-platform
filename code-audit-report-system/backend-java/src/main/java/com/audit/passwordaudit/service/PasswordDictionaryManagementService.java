package com.audit.passwordaudit.service;

import com.audit.model.User;
import com.audit.passwordaudit.dto.PasswordAuditPageDto;
import com.audit.passwordaudit.dto.WeakPasswordDictionaryAddResultDto;
import com.audit.passwordaudit.dto.WeakPasswordDictionaryEntryDto;
import com.audit.passwordaudit.dto.WeakPasswordDictionaryStatsDto;
import com.audit.passwordaudit.model.PasswordDictionaryEntry;
import com.audit.passwordaudit.repository.PasswordDictionaryEntryRepository;
import com.audit.service.OperationAuditLogService;
import com.audit.util.SecurityUtils;
import org.apache.poi.ss.usermodel.Cell;
import org.apache.poi.ss.usermodel.CellStyle;
import org.apache.poi.ss.usermodel.Font;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.ss.usermodel.Workbook;
import org.apache.poi.xssf.streaming.SXSSFWorkbook;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

@Service
public class PasswordDictionaryManagementService {
    private static final String MODULE = "弱口令字典";
    private static final String BUILTIN_SOURCE = "BUILTIN";
    private static final String CUSTOM_SOURCE = "CUSTOM";
    private static final String[] EXPORT_HEADERS = {"弱口令", "来源", "添加人", "添加时间"};
    private static final int EXPORT_WINDOW_SIZE = 200;

    @Autowired
    private PasswordDictionaryEntryRepository repository;

    @Autowired
    private OperationAuditLogService operationAuditLogService;

    private volatile List<String> builtinPasswords;
    private volatile Set<String> builtinPasswordSet;

    public PasswordAuditPageDto<WeakPasswordDictionaryEntryDto> listEntries(String keyword, int page, int size)
            throws IOException {
        String normalizedKeyword = keyword == null ? "" : keyword.trim().toLowerCase(Locale.ROOT);
        int safePage = Math.max(page, 0);
        int safeSize = Math.max(1, Math.min(size, 200));
        int from = safePage * safeSize;
        int to = from + safeSize;
        List<WeakPasswordDictionaryEntryDto> content = new ArrayList<>();
        long total = 0;

        List<PasswordDictionaryEntry> customEntries = normalizedKeyword.isEmpty()
                ? repository.findAllByOrderByPasswordValueAsc()
                : repository.findByPasswordValueContainingIgnoreCaseOrderByPasswordValueAsc(normalizedKeyword);
        Set<String> builtin = builtinPasswordSet();
        for (PasswordDictionaryEntry entry : customEntries) {
            if (builtin.contains(entry.getPasswordValue())) {
                continue;
            }
            if (total >= from && total < to) {
                content.add(toDto(entry));
            }
            total++;
        }

        for (String password : builtinPasswordList()) {
            if (!normalizedKeyword.isEmpty() && !password.toLowerCase(Locale.ROOT).contains(normalizedKeyword)) {
                continue;
            }
            if (total >= from && total < to) {
                content.add(builtinDto(password));
            }
            total++;
        }

        int totalPages = total == 0 ? 0 : (int) Math.ceil((double) total / safeSize);
        return new PasswordAuditPageDto<>(content, total, totalPages, safePage, safeSize);
    }

    public WeakPasswordDictionaryStatsDto stats() throws IOException {
        Set<String> builtin = builtinPasswordSet();
        long customCount = repository.findAllByOrderByPasswordValueAsc().stream()
                .map(PasswordDictionaryEntry::getPasswordValue)
                .filter(value -> !builtin.contains(value))
                .count();
        WeakPasswordDictionaryStatsDto dto = new WeakPasswordDictionaryStatsDto();
        dto.setBuiltinCount(builtin.size());
        dto.setCustomCount(customCount);
        dto.setTotalCount(builtin.size() + customCount);
        return dto;
    }

    @Transactional
    public WeakPasswordDictionaryAddResultDto addEntries(String passwords) throws IOException {
        if (passwords == null || passwords.trim().isEmpty()) {
            throw new IllegalArgumentException("请填写弱口令，每行一条");
        }
        String[] rows = passwords.split("\\r?\\n");
        Set<String> unique = new LinkedHashSet<>();
        for (String row : rows) {
            String value = row == null ? "" : row.trim();
            if (!value.isEmpty()) {
                if (value.length() > 512) {
                    throw new IllegalArgumentException("弱口令长度不能超过 512 个字符");
                }
                unique.add(value);
            }
        }
        if (unique.isEmpty()) {
            throw new IllegalArgumentException("请填写弱口令，每行一条");
        }

        Set<String> builtin = builtinPasswordSet();
        User currentUser = SecurityUtils.getCurrentUserOrNull();
        List<PasswordDictionaryEntry> additions = new ArrayList<>();
        int skipped = 0;
        for (String value : unique) {
            if (builtin.contains(value) || repository.existsByPasswordValue(value)) {
                skipped++;
                continue;
            }
            PasswordDictionaryEntry entry = new PasswordDictionaryEntry();
            entry.setPasswordValue(value);
            entry.setSource(CUSTOM_SOURCE);
            entry.setCreatedById(currentUser == null ? null : currentUser.getId());
            entry.setCreatedByName(currentUser == null ? "anonymous" : currentUser.getUsername());
            entry.setCreatedAt(new Date());
            additions.add(entry);
        }
        if (!additions.isEmpty()) {
            repository.saveAll(additions);
        }

        WeakPasswordDictionaryAddResultDto result = new WeakPasswordDictionaryAddResultDto();
        result.setSubmittedCount(unique.size());
        result.setAddedCount(additions.size());
        result.setSkippedCount(skipped);
        operationAuditLogService.record(MODULE, "新增词条", "PasswordDictionaryEntry", null, currentUser, "anonymous",
                "批量提交 " + unique.size() + " 条，新增 " + additions.size() + " 条");
        return result;
    }

    public Set<String> loadCurrentPasswordSet() throws IOException {
        LinkedHashSet<String> current = new LinkedHashSet<>(builtinPasswordList());
        for (PasswordDictionaryEntry entry : repository.findAllByOrderByPasswordValueAsc()) {
            current.add(entry.getPasswordValue());
        }
        return current;
    }

    public byte[] exportXlsx(String keyword) throws IOException {
        String normalizedKeyword = keyword == null ? "" : keyword.trim().toLowerCase(Locale.ROOT);
        SimpleDateFormat dateFormat = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
        int exported = 0;

        try (SXSSFWorkbook workbook = new SXSSFWorkbook(EXPORT_WINDOW_SIZE);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            workbook.setCompressTempFiles(true);
            Sheet sheet = workbook.createSheet("弱口令字典");
            CellStyle headerStyle = workbook.createCellStyle();
            Font headerFont = workbook.createFont();
            headerFont.setBold(true);
            headerStyle.setFont(headerFont);

            Row headerRow = sheet.createRow(0);
            for (int i = 0; i < EXPORT_HEADERS.length; i++) {
                Cell cell = headerRow.createCell(i);
                cell.setCellValue(EXPORT_HEADERS[i]);
                cell.setCellStyle(headerStyle);
            }

            int rowIndex = 1;
            Set<String> builtin = builtinPasswordSet();
            List<PasswordDictionaryEntry> customEntries = normalizedKeyword.isEmpty()
                    ? repository.findAllByOrderByPasswordValueAsc()
                    : repository.findByPasswordValueContainingIgnoreCaseOrderByPasswordValueAsc(normalizedKeyword);
            for (PasswordDictionaryEntry entry : customEntries) {
                if (builtin.contains(entry.getPasswordValue())) {
                    continue;
                }
                writeExportRow(sheet, rowIndex++, entry.getPasswordValue(), "后台新增",
                        entry.getCreatedByName(),
                        entry.getCreatedAt() == null ? "" : dateFormat.format(entry.getCreatedAt()));
                exported++;
            }

            for (String password : builtinPasswordList()) {
                if (!normalizedKeyword.isEmpty() && !password.toLowerCase(Locale.ROOT).contains(normalizedKeyword)) {
                    continue;
                }
                writeExportRow(sheet, rowIndex++, password, "内置字典", "", "");
                exported++;
            }

            sheet.setColumnWidth(0, 8000);
            sheet.setColumnWidth(1, 4000);
            sheet.setColumnWidth(2, 4000);
            sheet.setColumnWidth(3, 5500);

            workbook.write(out);
            workbook.dispose();

            User currentUser = SecurityUtils.getCurrentUserOrNull();
            operationAuditLogService.record(MODULE, "导出词条", "PasswordDictionaryEntry", null, currentUser, "anonymous",
                    "导出 " + exported + " 条" + (normalizedKeyword.isEmpty() ? "" : "（关键词：" + keyword.trim() + "）"));
            return out.toByteArray();
        }
    }

    private void writeExportRow(Sheet sheet, int rowIndex, String password, String source,
                                String createdByName, String createdAt) {
        Row row = sheet.createRow(rowIndex);
        row.createCell(0).setCellValue(password == null ? "" : password);
        row.createCell(1).setCellValue(source == null ? "" : source);
        row.createCell(2).setCellValue(createdByName == null || createdByName.isEmpty() ? "-" : createdByName);
        row.createCell(3).setCellValue(createdAt == null || createdAt.isEmpty() ? "-" : createdAt);
    }

    private List<String> builtinPasswordList() throws IOException {
        List<String> cached = builtinPasswords;
        if (cached != null) {
            return cached;
        }
        synchronized (this) {
            if (builtinPasswords != null) {
                return builtinPasswords;
            }
            LinkedHashSet<String> values = new LinkedHashSet<>();
            ClassPathResource resource = new ClassPathResource("password-audit/default_weakpasswords.txt");
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(resource.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String value = line.trim();
                    if (!value.isEmpty()) {
                        values.add(value);
                    }
                }
            }
            List<String> sorted = new ArrayList<>(values);
            Collections.sort(sorted);
            builtinPasswords = Collections.unmodifiableList(sorted);
            builtinPasswordSet = Collections.unmodifiableSet(new HashSet<>(values));
            return builtinPasswords;
        }
    }

    private Set<String> builtinPasswordSet() throws IOException {
        builtinPasswordList();
        return builtinPasswordSet;
    }

    private WeakPasswordDictionaryEntryDto toDto(PasswordDictionaryEntry entry) {
        WeakPasswordDictionaryEntryDto dto = new WeakPasswordDictionaryEntryDto();
        dto.setId(entry.getId());
        dto.setPasswordValue(entry.getPasswordValue());
        dto.setSource(CUSTOM_SOURCE);
        dto.setCreatedByName(entry.getCreatedByName());
        dto.setCreatedAt(entry.getCreatedAt());
        return dto;
    }

    private WeakPasswordDictionaryEntryDto builtinDto(String value) {
        WeakPasswordDictionaryEntryDto dto = new WeakPasswordDictionaryEntryDto();
        dto.setPasswordValue(value);
        dto.setSource(BUILTIN_SOURCE);
        return dto;
    }
}
