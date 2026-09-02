package com.audit.passwordaudit.service;

import com.audit.passwordaudit.crypto.SaltMode;
import org.apache.poi.ss.usermodel.Cell;
import org.apache.poi.ss.usermodel.CellType;
import org.apache.poi.ss.usermodel.DataFormatter;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.ss.usermodel.Workbook;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

@Service
public class PasswordExcelParser {
    private final DataFormatter formatter = new DataFormatter(Locale.CHINA);

    public ExcelTargets loadTargets(Path path, String globalSalt, String globalSaltMode) throws IOException {
        return loadTargets(path, globalSalt, globalSaltMode, true);
    }

    /** Load RSA targets. RSA ciphertext rows do not contain or inherit salt settings. */
    public ExcelTargets loadRsaTargets(Path path) throws IOException {
        return loadTargets(path, "", "prepend", false, false);
    }

    /**
     * @param lowercase 是否将目标值转为小写。哈希/密文碰撞需要小写归一化；
     *                  RSA Base64 密文大小写敏感，必须传 false。
     */
    public ExcelTargets loadTargets(Path path, String globalSalt, String globalSaltMode, boolean lowercase) throws IOException {
        return loadTargets(path, globalSalt, globalSaltMode, lowercase, true);
    }

    private ExcelTargets loadTargets(
            Path path, String globalSalt, String globalSaltMode, boolean lowercase, boolean useSalt) throws IOException {
        try (InputStream in = Files.newInputStream(path); Workbook workbook = new XSSFWorkbook(in)) {
            if (workbook.getNumberOfSheets() == 0) {
                throw new IllegalArgumentException("Excel 文件没有 Sheet");
            }
            Sheet sheet = workbook.getSheetAt(0);
            int first = sheet.getFirstRowNum();
            int last = sheet.getLastRowNum();
            Row firstRow = first <= last ? sheet.getRow(first) : null;
            boolean hasHeader = firstRow != null && looksLikeHeaderRow(firstRow);
            List<String> headers = hasHeader ? readRow(firstRow, firstRow.getLastCellNum()) : defaultHeaders();
            ExcelColumns columns = hasHeader ? findColumns(headers) : new ExcelColumns();
            int startRow = hasHeader ? first + 1 : first;

            List<ExcelTarget> targets = new ArrayList<>();
            for (int i = startRow; i <= last; i++) {
                Row row = sheet.getRow(i);
                if (row == null) {
                    continue;
                }
                List<String> values = readRow(row, headers.size());
                String account = cell(values, columns.account);
                String password = cell(values, columns.password);
                if (account.isEmpty() && password.isEmpty()) {
                    continue;
                }
                if (password.isEmpty()) {
                    continue;
                }
                String salt = "";
                SaltMode mode = SaltMode.PREPEND;
                if (useSalt) {
                    salt = globalSalt == null ? "" : globalSalt;
                    if (columns.salt >= 0) {
                        salt = cell(values, columns.salt);
                    }
                    mode = SaltMode.parse(globalSaltMode);
                    if (columns.saltMode >= 0 && !cell(values, columns.saltMode).isEmpty()) {
                        mode = SaltMode.parse(cell(values, columns.saltMode));
                    }
                }
                targets.add(new ExcelTarget(i + 1, account,
                        lowercase ? password.trim().toLowerCase() : password.trim(),
                        values, salt, mode.getCode()));
            }
            return new ExcelTargets(headers, targets);
        }
    }

    private boolean looksLikeHeaderRow(Row row) {
        String left = normalize(cell(row, 0));
        String right = normalize(cell(row, 1));
        boolean leftOk = left.contains("账号") || "account".equals(left) || "acct".equals(left);
        boolean rightOk = left.contains("密码") || right.contains("密码") || "password".equals(right) || "pwd".equals(right)
                || "rsa加密密码".equals(right) || "rsa密文".equals(right) || "ciphertext".equals(right);
        return leftOk && rightOk;
    }

    private ExcelColumns findColumns(List<String> headers) {
        ExcelColumns columns = new ExcelColumns();
        for (int i = 0; i < headers.size(); i++) {
            String key = normalizeKey(headers.get(i));
            if ("账号".equals(key) || "账户".equals(key) || "account".equals(key)
                    || "acct".equals(key) || "username".equals(key) || "user".equals(key)) {
                columns.account = i;
            } else if ("密码".equals(key) || "password".equals(key) || "pwd".equals(key)
                    || "rsa加密密码".equals(key) || "rsa密文".equals(key) || "ciphertext".equals(key)) {
                columns.password = i;
            } else if ("盐".equals(key) || "盐值".equals(key) || "salt".equals(key) || "saltvalue".equals(key)) {
                columns.salt = i;
            } else if ("盐拼接方式".equals(key) || "盐方式".equals(key)
                    || "saltmode".equals(key) || "salt-mode".equals(key) || "salt_mode".equals(key)) {
                columns.saltMode = i;
            }
        }
        return columns;
    }

    private List<String> readRow(Row row, int width) {
        List<String> values = new ArrayList<>();
        for (int i = 0; i < width; i++) {
            values.add(cell(row, i).trim());
        }
        return values;
    }

    private String cell(Row row, int index) {
        if (row == null || index < 0) {
            return "";
        }
        Cell cell = row.getCell(index);
        if (cell == null || cell.getCellType() == CellType.BLANK) {
            return "";
        }
        return formatter.formatCellValue(cell);
    }

    private String cell(List<String> values, int index) {
        if (index < 0 || index >= values.size()) {
            return "";
        }
        return values.get(index) == null ? "" : values.get(index).trim();
    }

    private List<String> defaultHeaders() {
        List<String> headers = new ArrayList<>();
        headers.add("账号");
        headers.add("密码");
        return headers;
    }

    private String normalize(String value) {
        return value == null ? "" : value.trim().toLowerCase().replace(" ", "");
    }

    private String normalizeKey(String value) {
        return normalize(value).replace("-", "").replace("_", "");
    }

    private static class ExcelColumns {
        private int account = 0;
        private int password = 1;
        private int salt = -1;
        private int saltMode = -1;
    }

    public static class ExcelTargets {
        private final List<String> headers;
        private final List<ExcelTarget> targets;

        public ExcelTargets(List<String> headers, List<ExcelTarget> targets) {
            this.headers = headers;
            this.targets = targets;
        }

        public List<String> getHeaders() {
            return headers;
        }

        public List<ExcelTarget> getTargets() {
            return targets;
        }
    }

    public static class ExcelTarget {
        private final int rowNo;
        private final String account;
        private final String targetValue;
        private final List<String> values;
        private final String salt;
        private final String saltMode;

        public ExcelTarget(int rowNo, String account, String targetValue, List<String> values, String salt, String saltMode) {
            this.rowNo = rowNo;
            this.account = account;
            this.targetValue = targetValue;
            this.values = values;
            this.salt = salt;
            this.saltMode = saltMode;
        }

        public int getRowNo() {
            return rowNo;
        }

        public String getAccount() {
            return account;
        }

        public String getTargetValue() {
            return targetValue;
        }

        public List<String> getValues() {
            return values;
        }

        public String getSalt() {
            return salt;
        }

        public String getSaltMode() {
            return saltMode;
        }
    }
}
