package com.audit.passwordaudit.service;

import com.audit.model.Project;
import com.audit.model.SecurityAuditTask;
import com.audit.model.User;
import com.audit.passwordaudit.crypto.PasswordAlgorithm;
import com.audit.passwordaudit.crypto.RsaPasswordCipher;
import com.audit.passwordaudit.dto.PasswordAuditPageDto;
import com.audit.passwordaudit.dto.PasswordAuditResultDto;
import com.audit.passwordaudit.dto.PasswordAuditTaskDto;
import com.audit.passwordaudit.dto.PasswordDictionaryDto;
import com.audit.passwordaudit.dto.WeakPasswordCheckResultDto;
import com.audit.passwordaudit.model.PasswordAuditResult;
import com.audit.passwordaudit.model.PasswordAuditTask;
import com.audit.passwordaudit.repository.PasswordAuditResultRepository;
import com.audit.passwordaudit.repository.PasswordAuditTaskRepository;
import com.audit.repository.ProjectRepository;
import com.audit.repository.SecurityAuditTaskRepository;
import com.audit.repository.SystemRepository;
import com.audit.service.OperationAuditLogService;
import com.audit.util.SecurityUtils;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.poi.ss.usermodel.Cell;
import org.apache.poi.ss.usermodel.DataFormatter;
import org.apache.poi.ss.usermodel.CellStyle;
import org.apache.poi.ss.usermodel.FillPatternType;
import org.apache.poi.ss.usermodel.Font;
import org.apache.poi.ss.usermodel.IndexedColors;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.ss.usermodel.Workbook;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

import javax.annotation.PreDestroy;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.InputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Collectors;

@Service
public class PasswordAuditService {
    private static final String MODE_TEXT = "text";
    private static final String MODE_XLSX = "xlsx";
    private static final String CHECK_MODE_PLAINTEXT = "plaintext";
    private static final String CHECK_MODE_CIPHERTEXT = "ciphertext";
    private static final String MODULE = "弱口令审计";

    @Autowired
    private PasswordAuditTaskRepository taskRepository;

    @Autowired
    private PasswordAuditResultRepository resultRepository;

    @Autowired
    private PasswordDictionaryManagementService dictionaryManagementService;

    private final PasswordTransformService transformService = new PasswordTransformService();

    @Autowired
    private PasswordExcelParser excelParser;

    @Autowired
    private ProjectRepository projectRepository;

    @Autowired
    private SystemRepository systemRepository;

    @Autowired
    private SecurityAuditTaskRepository securityAuditTaskRepository;

    @Autowired
    private OperationAuditLogService operationAuditLogService;

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final ExecutorService executorService = Executors.newFixedThreadPool(2);
    private final Map<Long, Future<?>> runningTasks = new ConcurrentHashMap<>();

    @Value("${upload.folder:./uploads}")
    private String uploadFolder;

    @PreDestroy
    public void shutdown() {
        executorService.shutdownNow();
    }

    public List<PasswordDictionaryDto> listDictionaries() {
        List<PasswordDictionaryDto> dictionaries = new ArrayList<>();
        dictionaries.add(new PasswordDictionaryDto("go-dist-weakpasswords-cn", "Go 工具 dist 中文弱口令字典"));
        dictionaries.add(new PasswordDictionaryDto("go-weakpasswords-complex", "Go 工具复杂弱口令字典"));
        dictionaries.add(new PasswordDictionaryDto("go-weakpasswords-merged", "Go 工具弱口令合并字典"));
        return dictionaries;
    }

    public List<String> listAlgorithms() {
        return PasswordAlgorithm.codes();
    }

    public WeakPasswordCheckResultDto checkSingle(
            String checkMode,
            String value,
            String algorithm,
            String salt,
            String saltMode,
            String keyHex,
            String ivHex) throws IOException {
        String normalizedMode = normalizeCheckMode(checkMode);
        if (value == null || value.trim().isEmpty()) {
            throw new IllegalArgumentException("请输入待检测内容");
        }
        if (CHECK_MODE_PLAINTEXT.equals(normalizedMode)) {
            return checkPlaintext(null, value.trim());
        }
        return checkCiphertext(null, value.trim(), algorithm, salt, saltMode, keyHex, ivHex);
    }

    public List<WeakPasswordCheckResultDto> checkBatch(
            String checkMode,
            MultipartFile file,
            String algorithm,
            String salt,
            String saltMode,
            String keyHex,
            String ivHex) throws IOException {
        String normalizedMode = normalizeCheckMode(checkMode);
        if (file == null || file.isEmpty()) {
            throw new IllegalArgumentException("请上传 Excel 文件");
        }
        List<BatchInputRow> rows = readBatchRows(file, normalizedMode);
        if (CHECK_MODE_PLAINTEXT.equals(normalizedMode)) {
            Set<String> weakPasswords = loadWeakPasswordSet();
            List<WeakPasswordCheckResultDto> results = new ArrayList<>();
            for (BatchInputRow row : rows) {
                WeakPasswordCheckResultDto dto = baseCheckResult(row, row.value, CHECK_MODE_PLAINTEXT, null, null, null);
                boolean weak = weakPasswords.contains(row.value == null ? "" : row.value.trim());
                dto.setWeak(weak);
                dto.setMatchedPlaintext(weak ? row.value : null);
                dto.setMatchedPlaintextMasked(weak ? row.value : null);
                dto.setMessage(weak ? "命中弱口令字典" : "未命中当前弱口令字典");
                results.add(dto);
            }
            return results;
        }

        PasswordAlgorithm parsedAlgorithm = PasswordAlgorithm.parse(algorithm);
        if (parsedAlgorithm == PasswordAlgorithm.RSA) {
            List<WeakPasswordCheckResultDto> rsaResults = new ArrayList<>();
            for (BatchInputRow row : rows) {
                String rowKey = row.keyHex == null || row.keyHex.isEmpty() ? keyHex : row.keyHex;
                rsaResults.add(checkRsaEncryptedPassword(row, row.value, rowKey));
            }
            return rsaResults;
        }
        List<WeakPasswordCheckResultDto> results = new ArrayList<>();
        Map<Profile, Map<String, List<Integer>>> targetsByProfile = new LinkedHashMap<>();
        for (int i = 0; i < rows.size(); i++) {
            BatchInputRow row = rows.get(i);
            String rowSalt = row.salt == null || row.salt.isEmpty() ? salt : row.salt;
            String rowSaltMode = row.saltMode == null || row.saltMode.isEmpty() ? saltMode : row.saltMode;
            String rowKeyHex = row.keyHex == null || row.keyHex.isEmpty() ? keyHex : row.keyHex;
            String rowIvHex = row.ivHex == null || row.ivHex.isEmpty() ? ivHex : row.ivHex;
            transformService.validate(parsedAlgorithm, rowKeyHex, rowIvHex);
            Profile profile = new Profile(rowSalt, rowSaltMode, rowKeyHex, rowIvHex);
            String target = row.value == null ? "" : row.value.trim().toLowerCase(Locale.ROOT);
            targetsByProfile.computeIfAbsent(profile, key -> new HashMap<>())
                    .computeIfAbsent(target, key -> new ArrayList<>())
                    .add(i);

            WeakPasswordCheckResultDto dto = baseCheckResult(
                    row, target, CHECK_MODE_CIPHERTEXT, parsedAlgorithm.getCode(), profile.salt, profile.saltMode);
            dto.setWeak(false);
            dto.setMessage("未碰撞到当前弱口令字典");
            results.add(dto);
        }

        for (String candidate : dictionaryManagementService.loadCurrentPasswordSet()) {
            for (Map.Entry<Profile, Map<String, List<Integer>>> entry : targetsByProfile.entrySet()) {
                Profile profile = entry.getKey();
                String computed = transformService.compute(
                        parsedAlgorithm.getCode(), candidate, profile.salt, profile.saltMode, profile.keyHex, profile.ivHex);
                List<Integer> matchedIndexes = entry.getValue().get(computed);
                if (matchedIndexes == null) {
                    continue;
                }
                for (Integer index : matchedIndexes) {
                    WeakPasswordCheckResultDto dto = results.get(index);
                    if (Boolean.TRUE.equals(dto.getWeak())) {
                        continue;
                    }
                    dto.setWeak(true);
                    dto.setMatchedPlaintext(candidate);
                    dto.setMatchedPlaintextMasked(candidate);
                    dto.setMessage("密文可由弱口令碰撞命中");
                }
            }
        }
        return results;
    }

    public byte[] buildBatchTemplateWorkbook(String checkMode, String algorithm) throws IOException {
        String normalizedMode = normalizeCheckMode(checkMode);
        PasswordAlgorithm parsedAlgorithm = PasswordAlgorithm.parse(algorithm);
        try (Workbook workbook = new XSSFWorkbook(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            Sheet sheet = workbook.createSheet(CHECK_MODE_CIPHERTEXT.equals(normalizedMode) ? "密文检测模板" : "明文检测模板");
            CellStyle headerStyle = createHeaderStyle(workbook);
            List<String> headers = batchTemplateHeaders(normalizedMode, parsedAlgorithm);
            Row header = sheet.createRow(0);
            for (int i = 0; i < headers.size(); i++) {
                header.createCell(i).setCellValue(headers.get(i));
                header.getCell(i).setCellStyle(headerStyle);
            }

            List<List<String>> examples = batchTemplateExamples(normalizedMode, parsedAlgorithm, headers);
            for (int r = 0; r < examples.size(); r++) {
                Row row = sheet.createRow(r + 1);
                List<String> values = examples.get(r);
                for (int c = 0; c < values.size(); c++) {
                    row.createCell(c).setCellValue(values.get(c));
                }
            }
            setTemplateWidths(sheet, headers);
            workbook.write(out);
            return out.toByteArray();
        }
    }

    public byte[] exportBatchCheckWorkbook(
            String checkMode,
            MultipartFile file,
            String algorithm,
            String salt,
            String saltMode,
            String keyHex,
            String ivHex) throws IOException {
        List<WeakPasswordCheckResultDto> results = checkBatch(checkMode, file, algorithm, salt, saltMode, keyHex, ivHex);
        try (Workbook workbook = new XSSFWorkbook(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            Sheet sheet = workbook.createSheet("检测结果");
            CellStyle headerStyle = createHeaderStyle(workbook);
            PasswordAlgorithm parsedAlgorithm = PasswordAlgorithm.parse(algorithm);
            List<String> headers = parsedAlgorithm == PasswordAlgorithm.RSA
                    ? Arrays.asList("行号", "账号", "检测形式", "算法", "RSA 加密密码", "是否弱口令", "命中明文", "说明")
                    : Arrays.asList("行号", "账号", "检测形式", "算法", "检测值", "盐", "盐拼接方式", "是否弱口令", "命中明文", "说明");
            Row header = sheet.createRow(0);
            for (int i = 0; i < headers.size(); i++) {
                header.createCell(i).setCellValue(headers.get(i));
                header.getCell(i).setCellStyle(headerStyle);
            }
            int rowNo = 1;
            for (WeakPasswordCheckResultDto result : results) {
                Row row = sheet.createRow(rowNo++);
                row.createCell(0).setCellValue(result.getRowNo() == null ? "" : String.valueOf(result.getRowNo()));
                row.createCell(1).setCellValue(nullToEmpty(result.getAccount()));
                row.createCell(2).setCellValue(CHECK_MODE_CIPHERTEXT.equals(result.getCheckMode()) ? "密文" : "明文");
                row.createCell(3).setCellValue(nullToEmpty(result.getAlgorithm()));
                row.createCell(4).setCellValue(nullToEmpty(result.getInputValue()));
                if (parsedAlgorithm == PasswordAlgorithm.RSA) {
                    row.createCell(5).setCellValue(Boolean.TRUE.equals(result.getWeak()) ? "是" : "否");
                    row.createCell(6).setCellValue(nullToEmpty(result.getMatchedPlaintext()));
                    row.createCell(7).setCellValue(nullToEmpty(result.getMessage()));
                } else {
                    row.createCell(5).setCellValue(nullToEmpty(result.getSalt()));
                    row.createCell(6).setCellValue(nullToEmpty(result.getSaltMode()));
                    row.createCell(7).setCellValue(Boolean.TRUE.equals(result.getWeak()) ? "是" : "否");
                    row.createCell(8).setCellValue(nullToEmpty(result.getMatchedPlaintext()));
                    row.createCell(9).setCellValue(nullToEmpty(result.getMessage()));
                }
            }
            setWidths(sheet, parsedAlgorithm == PasswordAlgorithm.RSA
                    ? new int[] { 10, 18, 12, 14, 60, 14, 24, 42 }
                    : new int[] { 10, 18, 12, 14, 46, 18, 18, 14, 24, 34 });
            workbook.write(out);
            return out.toByteArray();
        }
    }

    private List<String> batchTemplateHeaders(String checkMode, PasswordAlgorithm algorithm) {
        if (CHECK_MODE_PLAINTEXT.equals(checkMode)) {
            return Arrays.asList("账号", "密码", "备注");
        }
        if (algorithm == PasswordAlgorithm.RSA) {
            return Arrays.asList("账号", "RSA 加密密码", "备注");
        }
        if (algorithm.isDigest()) {
            return Arrays.asList("账号", "密文", "盐", "盐拼接方式", "算法", "备注");
        }
        if (algorithm.isIvRequired()) {
            return Arrays.asList("账号", "密文", "盐", "盐拼接方式", "Key hex", "IV hex", "算法", "备注");
        }
        return Arrays.asList("账号", "密文", "盐", "盐拼接方式", "Key hex", "算法", "备注");
    }

    private List<List<String>> batchTemplateExamples(String checkMode, PasswordAlgorithm algorithm, List<String> headers) {
        List<List<String>> rows = new ArrayList<>();
        if (CHECK_MODE_PLAINTEXT.equals(checkMode)) {
            rows.add(templateRow(headers, "user001", "123456", "", "", "", "", "", "", "明文检测示例"));
            rows.add(templateRow(headers, "user002", "qwerty", "", "", "", "", "", "", "明文检测示例"));
            return rows;
        }

        if (algorithm == PasswordAlgorithm.RSA) {
            rows.add(templateRow(headers, "user001", "", "请填写 Base64 或 hex RSA 密文", "", "prepend", "", "", "rsa",
                    "RSA 不使用盐；私钥 PEM 请在批量检测页面的密钥字段填写"));
            return rows;
        }

        String key = sampleKeyHex(algorithm);
        String iv = sampleIvHex(algorithm);
        String first = transformService.compute(algorithm.getCode(), "123456", "", "prepend", key, iv);
        String second = transformService.compute(algorithm.getCode(), "qwerty", "corp", "append", key, iv);
        rows.add(templateRow(headers, "user001", "", first, "", "prepend", key, iv, algorithm.getCode(), "123456 示例"));
        rows.add(templateRow(headers, "user002", "", second, "corp", "append", key, iv, algorithm.getCode(), "qwerty 加盐示例"));
        return rows;
    }

    private List<String> templateRow(
            List<String> headers,
            String account,
            String password,
            String ciphertext,
            String salt,
            String saltMode,
            String keyHex,
            String ivHex,
            String algorithm,
            String note) {
        List<String> values = new ArrayList<>();
        for (String header : headers) {
            String key = normalizeHeader(header);
            if ("账号".equals(key) || "account".equals(key)) {
                values.add(account);
            } else if ("密码".equals(key) || "password".equals(key)) {
                values.add(password);
            } else if ("密文".equals(key) || "哈希".equals(key) || "hash".equals(key) || "ciphertext".equals(key)) {
                values.add(ciphertext);
            } else if ("rsa加密密码".equals(key) || "rsa密文".equals(key)) {
                values.add(ciphertext);
            } else if ("盐".equals(key) || "salt".equals(key)) {
                values.add(salt);
            } else if ("盐拼接方式".equals(key) || "saltmode".equals(key)) {
                values.add(saltMode);
            } else if ("keyhex".equals(key) || "key".equals(key)) {
                values.add(keyHex);
            } else if ("ivhex".equals(key) || "iv".equals(key)) {
                values.add(ivHex);
            } else if ("算法".equals(key) || "algorithm".equals(key)) {
                values.add(algorithm);
            } else {
                values.add(note);
            }
        }
        return values;
    }

    private String sampleKeyHex(PasswordAlgorithm algorithm) {
        switch (algorithm) {
            case AES_ECB:
            case AES_CBC:
            case SM4_ECB:
            case SM4_CBC:
                return "00112233445566778899aabbccddeeff";
            case DES_ECB:
            case DES_CBC:
                return "0123456789abcdef";
            case TRIPLE_DES_ECB:
            case TRIPLE_DES_CBC:
                return "0123456789abcdeffedcba98765432100011223344556677";
            default:
                return "";
        }
    }

    private String sampleIvHex(PasswordAlgorithm algorithm) {
        switch (algorithm) {
            case AES_CBC:
            case SM4_CBC:
                return "0102030405060708090a0b0c0d0e0f10";
            case DES_CBC:
            case TRIPLE_DES_CBC:
                return "0102030405060708";
            default:
                return "";
        }
    }

    private void setTemplateWidths(Sheet sheet, List<String> headers) {
        for (int i = 0; i < headers.size(); i++) {
            String key = normalizeHeader(headers.get(i));
            int width = 18;
            if ("密文".equals(key) || "哈希".equals(key) || "hash".equals(key) || "ciphertext".equals(key)) {
                width = 52;
            } else if ("rsa加密密码".equals(key) || "rsa密文".equals(key)) {
                width = 60;
            } else if ("keyhex".equals(key) || "ivhex".equals(key)) {
                width = 42;
            } else if ("备注".equals(key)) {
                width = 28;
            }
            sheet.setColumnWidth(i, width * 256);
        }
    }

    public List<PasswordAuditTaskDto> listTasks(String status, Long projectId, Long systemId) {
        List<PasswordAuditTask> tasks = status == null || status.trim().isEmpty()
                ? taskRepository.findAllByOrderByCreatedAtDesc()
                : taskRepository.findByStatusOrderByCreatedAtDesc(status.trim());
        return tasks.stream()
                .filter(task -> projectId == null || projectId.equals(task.getProjectId()))
                .filter(task -> systemId == null || systemId.equals(task.getSystemId()))
                .map(this::toTaskDto)
                .collect(Collectors.toList());
    }

    public PasswordAuditTaskDto getTask(Long id) {
        return toTaskDto(findTask(id));
    }

    public PasswordAuditPageDto<PasswordAuditResultDto> listResults(Long taskId, int page, int size, boolean revealPlaintext) {
        Pageable pageable = PageRequest.of(Math.max(page, 0), Math.max(size, 1));
        Page<PasswordAuditResult> resultPage = resultRepository.findByTaskIdOrderByRowNoAscIdAsc(taskId, pageable);
        List<PasswordAuditResultDto> content = resultPage.getContent().stream()
                .map(result -> toResultDto(result, revealPlaintext))
                .collect(Collectors.toList());
        return new PasswordAuditPageDto<>(
                content,
                resultPage.getTotalElements(),
                resultPage.getTotalPages(),
                resultPage.getNumber(),
                resultPage.getSize());
    }

    public PasswordAuditTaskDto createTask(
            String taskName,
            String mode,
            String algorithm,
            String salt,
            String saltMode,
            String keyHex,
            String ivHex,
            Long projectId,
            Long systemId,
            Long securityAuditTaskId,
            Integer workers,
            String authorizationNote,
            MultipartFile targetFile,
            MultipartFile dictionaryFile) throws IOException {
        User current = SecurityUtils.getCurrentUserOrNull();
        if (targetFile == null || targetFile.isEmpty()) {
            throw new IllegalArgumentException("请上传目标文件");
        }
        String normalizedMode = normalizeMode(mode, targetFile.getOriginalFilename());
        PasswordAlgorithm parsedAlgorithm = PasswordAlgorithm.parse(algorithm);
        if (parsedAlgorithm == PasswordAlgorithm.RSA) {
            RsaPasswordCipher.validatePrivateKey(keyHex);
        } else {
            transformService.validate(parsedAlgorithm, keyHex, ivHex);
        }

        PasswordAuditTask task = new PasswordAuditTask();
        task.setTaskName(taskName == null || taskName.trim().isEmpty() ? "弱口令审计任务" : taskName.trim());
        task.setMode(normalizedMode);
        task.setAlgorithm(parsedAlgorithm.getCode());
        task.setSalt(parsedAlgorithm == PasswordAlgorithm.RSA ? "" : (salt == null ? "" : salt));
        task.setSaltMode(parsedAlgorithm == PasswordAlgorithm.RSA ? "prepend"
                : (saltMode == null || saltMode.trim().isEmpty() ? "prepend" : saltMode.trim().toLowerCase(Locale.ROOT)));
        task.setKeyHex(blankToNull(keyHex));
        task.setIvHex(parsedAlgorithm == PasswordAlgorithm.RSA ? null : blankToNull(ivHex));
        task.setWorkers(workers == null || workers < 1 ? 1 : Math.min(workers, 16));
        task.setAuthorizationNote(authorizationNote);
        task.setCreatedById(current == null ? null : current.getId());
        task.setCreatedByName(current == null ? "anonymous" : current.getUsername());
        fillRelations(task, projectId, systemId, securityAuditTaskId);
        task = taskRepository.save(task);

        Path taskDir = taskDirectory(task.getId());
        Files.createDirectories(taskDir);
        String targetName = safeFileName(targetFile.getOriginalFilename(), normalizedMode.equals(MODE_XLSX) ? "target.xlsx" : "targets.txt");
        Path targetPath = taskDir.resolve("target-" + UUID.randomUUID() + "-" + targetName).normalize();
        ensureUnder(taskDir, targetPath);
        Files.copy(targetFile.getInputStream(), targetPath, StandardCopyOption.REPLACE_EXISTING);
        task.setTargetFileName(targetName);
        task.setTargetFilePath(targetPath.toString());

        if (dictionaryFile != null && !dictionaryFile.isEmpty()) {
            String dictName = safeFileName(dictionaryFile.getOriginalFilename(), "wordlist.txt");
            Path dictPath = taskDir.resolve("dict-" + UUID.randomUUID() + "-" + dictName).normalize();
            ensureUnder(taskDir, dictPath);
            Files.copy(dictionaryFile.getInputStream(), dictPath, StandardCopyOption.REPLACE_EXISTING);
            task.setDictionaryName(dictName);
            task.setDictionaryFilePath(dictPath.toString());
        } else {
            task.setDictionaryName("Go 工具 dist 中文弱口令字典");
        }
        task = taskRepository.save(task);
        operationAuditLogService.record(MODULE, "创建任务", "PasswordAuditTask", task.getId(), current, "anonymous",
                "创建弱口令审计任务: " + task.getTaskName());
        submit(task.getId());
        return toTaskDto(task);
    }

    public void submit(Long taskId) {
        Future<?> future = executorService.submit(() -> runTask(taskId));
        runningTasks.put(taskId, future);
    }

    @Transactional
    public PasswordAuditTaskDto cancelTask(Long id) {
        PasswordAuditTask task = findTask(id);
        Future<?> future = runningTasks.remove(id);
        if (future != null) {
            future.cancel(true);
        }
        task.setStatus("cancelled");
        task.setCompletedAt(new Date());
        task.setErrorMessage("用户取消任务");
        PasswordAuditTask saved = taskRepository.save(task);
        operationAuditLogService.record(MODULE, "取消任务", "PasswordAuditTask", id,
                SecurityUtils.getCurrentUserOrNull(), "anonymous",
                "取消弱口令审计任务: " + task.getTaskName());
        return toTaskDto(saved);
    }

    public Path exportResults(Long id) throws IOException {
        PasswordAuditTask task = findTask(id);
        List<PasswordAuditResult> results = resultRepository.findByTaskIdOrderByRowNoAscIdAsc(id);
        Path out = taskDirectory(id).resolve("password-audit-result-" + id + ".xlsx").normalize();
        ensureUnder(taskDirectory(id), out);
        writeResultWorkbook(task, results, out);
        task.setOutputFilePath(out.toString());
        taskRepository.save(task);
        operationAuditLogService.record(MODULE, "导出结果", "PasswordAuditTask", id,
                SecurityUtils.getCurrentUserOrNull(), "anonymous",
                "导出弱口令审计结果: " + task.getTaskName());
        return out;
    }

    private void runTask(Long taskId) {
        PasswordAuditTask task = findTask(taskId);
        try {
            task.setStatus("running");
            task.setStartedAt(new Date());
            task.setErrorMessage(null);
            taskRepository.save(task);
            resultRepository.deleteByTaskId(taskId);
            if (MODE_XLSX.equals(task.getMode())) {
                runExcelMode(task);
            } else {
                runTextMode(task);
            }
            task = findTask(taskId);
            if (!"cancelled".equals(task.getStatus())) {
                task.setStatus("completed");
                task.setProgressPercent(100D);
                task.setCompletedAt(new Date());
                task.setHitCount(resultRepository.countByTaskId(taskId));
                taskRepository.save(task);
            }
        } catch (Exception e) {
            task = findTask(taskId);
            if (!"cancelled".equals(task.getStatus())) {
                task.setStatus("failed");
                task.setErrorMessage(e.getMessage());
                task.setCompletedAt(new Date());
                taskRepository.save(task);
            }
        } finally {
            runningTasks.remove(taskId);
        }
    }

    private void runTextMode(PasswordAuditTask task) throws IOException {
        if (PasswordAlgorithm.RSA.getCode().equals(task.getAlgorithm())) {
            runTextModeRsa(task);
            return;
        }
        Map<String, String> targetSet = loadTargetSet(Paths.get(task.getTargetFilePath()));
        long wordCount = countWordlist(task);
        task.setTotalCount(wordCount);
        taskRepository.save(task);
        Set<String> seen = new HashSet<>();
        List<PasswordAuditResult> batch = new ArrayList<>();
        long processed = 0;
        try (BufferedReader reader = openWordlist(task)) {
            String line;
            while ((line = reader.readLine()) != null) {
                checkCancelled(task.getId());
                String candidate = line.trim();
                if (candidate.isEmpty()) {
                    continue;
                }
                processed++;
                String digest = transformService.compute(
                        task.getAlgorithm(), candidate, task.getSalt(), task.getSaltMode(), task.getKeyHex(), task.getIvHex());
                if (targetSet.containsKey(digest) && seen.add(digest)) {
                    PasswordAuditResult result = new PasswordAuditResult();
                    result.setTaskId(task.getId());
                    result.setRowNo(seen.size());
                    result.setTargetValue(digest);
                    result.setSalt(task.getSalt());
                    result.setSaltMode(task.getSaltMode());
                    result.setPlaintext(candidate);
                    result.setPlaintextMasked(mask(candidate));
                    batch.add(result);
                }
                if (processed % 500 == 0 || batch.size() >= 100) {
                    flushProgress(task, processed, wordCount, batch);
                }
            }
        }
        flushProgress(task, processed, wordCount, batch);
    }

    private void runExcelMode(PasswordAuditTask task) throws IOException {
        if (PasswordAlgorithm.RSA.getCode().equals(task.getAlgorithm())) {
            runExcelModeRsa(task);
            return;
        }
        PasswordExcelParser.ExcelTargets loaded = excelParser.loadTargets(
                Paths.get(task.getTargetFilePath()), task.getSalt(), task.getSaltMode());
        Map<Profile, Map<String, List<PasswordExcelParser.ExcelTarget>>> targetsByProfile = new LinkedHashMap<>();
        for (PasswordExcelParser.ExcelTarget target : loaded.getTargets()) {
            Profile profile = new Profile(target.getSalt(), target.getSaltMode());
            targetsByProfile.computeIfAbsent(profile, key -> new HashMap<>())
                    .computeIfAbsent(target.getTargetValue(), key -> new ArrayList<>())
                    .add(target);
        }
        long wordCount = countWordlist(task);
        task.setTotalCount(wordCount);
        taskRepository.save(task);
        Set<Integer> seenRows = new HashSet<>();
        List<PasswordAuditResult> batch = new ArrayList<>();
        long processed = 0;
        try (BufferedReader reader = openWordlist(task)) {
            String line;
            while ((line = reader.readLine()) != null) {
                checkCancelled(task.getId());
                String candidate = line.trim();
                if (candidate.isEmpty()) {
                    continue;
                }
                processed++;
                for (Map.Entry<Profile, Map<String, List<PasswordExcelParser.ExcelTarget>>> entry : targetsByProfile.entrySet()) {
                    Profile profile = entry.getKey();
                    String digest = transformService.compute(
                            task.getAlgorithm(), candidate, profile.salt, profile.saltMode, task.getKeyHex(), task.getIvHex());
                    List<PasswordExcelParser.ExcelTarget> matches = entry.getValue().get(digest);
                    if (matches == null) {
                        continue;
                    }
                    for (PasswordExcelParser.ExcelTarget target : matches) {
                        if (!seenRows.add(target.getRowNo())) {
                            continue;
                        }
                        PasswordAuditResult result = new PasswordAuditResult();
                        result.setTaskId(task.getId());
                        result.setRowNo(target.getRowNo());
                        result.setAccount(target.getAccount());
                        result.setTargetValue(target.getTargetValue());
                        result.setSalt(target.getSalt());
                        result.setSaltMode(target.getSaltMode());
                        result.setPlaintext(candidate);
                        result.setPlaintextMasked(mask(candidate));
                        result.setOriginalRowJson(objectMapper.writeValueAsString(target.getValues()));
                        batch.add(result);
                    }
                }
                if (processed % 200 == 0 || batch.size() >= 100) {
                    flushProgress(task, processed, wordCount, batch);
                }
            }
        }
        flushProgress(task, processed, wordCount, batch);
    }

    private void flushProgress(PasswordAuditTask task, long processed, long total, List<PasswordAuditResult> batch) {
        if (!batch.isEmpty()) {
            resultRepository.saveAll(new ArrayList<>(batch));
            batch.clear();
        }
        PasswordAuditTask latest = findTask(task.getId());
        if ("cancelled".equals(latest.getStatus())) {
            return;
        }
        latest.setProcessedCount(processed);
        latest.setHitCount(resultRepository.countByTaskId(task.getId()));
        latest.setProgressPercent(total <= 0 ? 0D : Math.min(99D, (processed * 100D) / total));
        taskRepository.save(latest);
    }

    /** 文本模式 RSA 检测：目标文件每行是一条 Base64 或 hex 格式的 RSA 密文。 */
    private void runTextModeRsa(PasswordAuditTask task) throws IOException {
        List<String> ciphertexts = Files.readAllLines(Paths.get(task.getTargetFilePath()), StandardCharsets.UTF_8).stream()
                .map(String::trim)
                .filter(value -> !value.isEmpty())
                .collect(Collectors.toList());
        Set<String> candidates = loadTaskPasswordSet(task);
        task.setTotalCount((long) ciphertexts.size());
        taskRepository.save(task);
        List<PasswordAuditResult> batch = new ArrayList<>();
        int processed = 0;
        for (int i = 0; i < ciphertexts.size(); i++) {
            checkCancelled(task.getId());
            processed++;
            int rowNo = i + 1;
            PasswordAuditResult hit = rsaCiphertextResult(task, ciphertexts.get(i), rowNo, null,
                    candidates, null);
            if (hit != null) {
                batch.add(hit);
            }
            if (processed % 100 == 0 || batch.size() >= 100) {
                flushProgress(task, processed, ciphertexts.size(), batch);
            }
        }
        flushProgress(task, processed, ciphertexts.size(), batch);
    }

    /** Excel 模式 RSA 检测：每行目标值为一条 Base64 或 hex 格式的 RSA 密文。 */
    private void runExcelModeRsa(PasswordAuditTask task) throws IOException {
        PasswordExcelParser.ExcelTargets loaded = excelParser.loadRsaTargets(
                Paths.get(task.getTargetFilePath()));
        List<PasswordExcelParser.ExcelTarget> targets = loaded.getTargets();
        Set<String> candidates = loadTaskPasswordSet(task);
        task.setTotalCount((long) targets.size());
        taskRepository.save(task);
        List<PasswordAuditResult> batch = new ArrayList<>();
        int processed = 0;
        for (PasswordExcelParser.ExcelTarget target : targets) {
            checkCancelled(task.getId());
            processed++;
            PasswordAuditResult hit = rsaCiphertextResult(task, target.getTargetValue(),
                    target.getRowNo(), target.getAccount(),
                    candidates, target.getValues());
            if (hit != null) {
                batch.add(hit);
            }
            if (processed % 100 == 0 || batch.size() >= 100) {
                flushProgress(task, processed, targets.size(), batch);
            }
        }
        flushProgress(task, processed, targets.size(), batch);
    }

    private PasswordAuditResult rsaCiphertextResult(
            PasswordAuditTask task, String ciphertext, Integer rowNo, String account,
            Set<String> candidates, List<String> originalValues) {
        String matched;
        try {
            matched = matchRsaCiphertext(ciphertext, task.getKeyHex(), candidates);
        } catch (IllegalArgumentException ignored) {
            return null;
        }
        if (matched == null) {
            return null;
        }
        PasswordAuditResult result = new PasswordAuditResult();
        result.setTaskId(task.getId());
        result.setRowNo(rowNo);
        result.setAccount(account);
        result.setTargetValue(ciphertext);
        result.setSalt(null);
        result.setSaltMode(null);
        result.setPlaintext(matched);
        result.setPlaintextMasked(mask(matched));
        result.setMessage("RSA 加密密码解密后命中弱口令字典");
        if (originalValues != null) {
            try {
                result.setOriginalRowJson(objectMapper.writeValueAsString(originalValues));
            } catch (Exception e) {
                throw new IllegalArgumentException("保存 RSA 检测行数据失败", e);
            }
        }
        return result;
    }

    private Map<String, String> loadTargetSet(Path path) throws IOException {
        Map<String, String> values = new HashMap<>();
        try (BufferedReader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                String value = line.trim().toLowerCase(Locale.ROOT);
                if (!value.isEmpty()) {
                    values.put(value, value);
                }
            }
        }
        return values;
    }

    private long countWordlist(PasswordAuditTask task) throws IOException {
        long count = 0;
        try (BufferedReader reader = openWordlist(task)) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (!line.trim().isEmpty()) {
                    count++;
                }
            }
        }
        return count;
    }

    private BufferedReader openWordlist(PasswordAuditTask task) throws IOException {
        if (task.getDictionaryFilePath() != null && !task.getDictionaryFilePath().trim().isEmpty()) {
            return Files.newBufferedReader(Paths.get(task.getDictionaryFilePath()), StandardCharsets.UTF_8);
        }
        return new BufferedReader(new StringReader(String.join(System.lineSeparator(),
                dictionaryManagementService.loadCurrentPasswordSet())));
    }

    private Set<String> loadTaskPasswordSet(PasswordAuditTask task) throws IOException {
        LinkedHashMap<String, String> values = new LinkedHashMap<>();
        try (BufferedReader reader = openWordlist(task)) {
            String line;
            while ((line = reader.readLine()) != null) {
                String value = line.trim();
                if (!value.isEmpty()) {
                    values.put(value, value);
                }
            }
        }
        return new java.util.LinkedHashSet<>(values.values());
    }

    private void writeResultWorkbook(PasswordAuditTask task, List<PasswordAuditResult> results, Path out) throws IOException {
        Files.createDirectories(out.getParent());
        try (Workbook workbook = new XSSFWorkbook(); OutputStream stream = Files.newOutputStream(out)) {
            Sheet sheet = workbook.createSheet("结果");
            CellStyle headerStyle = createHeaderStyle(workbook);

            List<String> headers = exportHeaders(task, results);
            Row header = sheet.createRow(0);
            for (int i = 0; i < headers.size(); i++) {
                header.createCell(i).setCellValue(headers.get(i));
                header.getCell(i).setCellStyle(headerStyle);
                sheet.setColumnWidth(i, Math.min(Math.max(headers.get(i).length() + 8, 16), 48) * 256);
            }
            int rowNo = 1;
            for (PasswordAuditResult result : results) {
                Row row = sheet.createRow(rowNo++);
                List<String> values = exportValues(task, headers, result);
                for (int i = 0; i < values.size(); i++) {
                    row.createCell(i).setCellValue(values.get(i));
                }
            }
            workbook.write(stream);
        }
    }

    private List<String> exportHeaders(PasswordAuditTask task, List<PasswordAuditResult> results) throws IOException {
        if (MODE_XLSX.equals(task.getMode()) && !results.isEmpty() && results.get(0).getOriginalRowJson() != null) {
            List<String> values = objectMapper.readValue(results.get(0).getOriginalRowJson(), new TypeReference<List<String>>() {});
            List<String> headers = new ArrayList<>();
            for (int i = 0; i < values.size(); i++) {
                headers.add(i == 0 ? "账号" : i == 1 ? "密码" : "原始列" + (i + 1));
            }
            headers.add("碰撞明文");
            return headers;
        }
        List<String> headers = new ArrayList<>();
        headers.add("目标值");
        headers.add("碰撞明文");
        return headers;
    }

    private List<String> exportValues(PasswordAuditTask task, List<String> headers, PasswordAuditResult result) throws IOException {
        if (MODE_XLSX.equals(task.getMode()) && result.getOriginalRowJson() != null) {
            List<String> values = objectMapper.readValue(result.getOriginalRowJson(), new TypeReference<List<String>>() {});
            values = new ArrayList<>(values);
            values.add(result.getPlaintext());
            return values;
        }
        List<String> values = new ArrayList<>();
        values.add(result.getTargetValue());
        values.add(result.getPlaintext());
        return values;
    }

    private void fillRelations(PasswordAuditTask task, Long projectId, Long systemId, Long securityAuditTaskId) {
        if (projectId != null) {
            projectRepository.findById(projectId).ifPresent(project -> {
                task.setProjectId(project.getId());
                task.setProjectName(project.getName());
                Project p = project;
                if (task.getSystemId() == null && p.getSystem() != null) {
                    task.setSystemId(p.getSystem().getId());
                    task.setSystemName(p.getSystem().getSystemName());
                }
            });
        }
        if (systemId != null) {
            systemRepository.findById(systemId).ifPresent(system -> {
                task.setSystemId(system.getId());
                task.setSystemName(system.getSystemName());
            });
        }
        if (securityAuditTaskId != null) {
            securityAuditTaskRepository.findById(securityAuditTaskId).ifPresent(auditTask -> {
                task.setSecurityAuditTaskId(auditTask.getId());
                SecurityAuditTask sat = auditTask;
                if (task.getProjectId() == null) {
                    task.setProjectId(sat.getProjectId());
                    task.setProjectName(sat.getProjectName());
                }
                if (task.getSystemId() == null) {
                    task.setSystemId(sat.getSystemId());
                    task.setSystemName(sat.getSystemName());
                }
            });
        }
    }

    private PasswordAuditTask findTask(Long id) {
        return taskRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("弱口令审计任务不存在"));
    }

    private PasswordAuditTaskDto toTaskDto(PasswordAuditTask task) {
        PasswordAuditTaskDto dto = new PasswordAuditTaskDto();
        dto.setId(task.getId());
        dto.setTaskName(task.getTaskName());
        dto.setMode(task.getMode());
        dto.setAlgorithm(task.getAlgorithm());
        if (PasswordAlgorithm.RSA.getCode().equals(task.getAlgorithm())) {
            dto.setSalt(null);
            dto.setSaltMode(null);
        } else {
            dto.setSalt(task.getSalt());
            dto.setSaltMode(task.getSaltMode());
        }
        dto.setDictionaryName(task.getDictionaryName());
        dto.setTargetFileName(task.getTargetFileName());
        dto.setProjectId(task.getProjectId());
        dto.setProjectName(task.getProjectName());
        dto.setSystemId(task.getSystemId());
        dto.setSystemName(task.getSystemName());
        dto.setSecurityAuditTaskId(task.getSecurityAuditTaskId());
        dto.setStatus(task.getStatus());
        dto.setTotalCount(task.getTotalCount());
        dto.setProcessedCount(task.getProcessedCount());
        dto.setHitCount(task.getHitCount());
        dto.setProgressPercent(task.getProgressPercent());
        dto.setWorkers(task.getWorkers());
        dto.setAuthorizationNote(task.getAuthorizationNote());
        dto.setErrorMessage(task.getErrorMessage());
        dto.setCreatedById(task.getCreatedById());
        dto.setCreatedByName(task.getCreatedByName());
        dto.setStartedAt(task.getStartedAt());
        dto.setCompletedAt(task.getCompletedAt());
        dto.setCreatedAt(task.getCreatedAt());
        dto.setUpdatedAt(task.getUpdatedAt());
        return dto;
    }

    private PasswordAuditResultDto toResultDto(PasswordAuditResult result, boolean revealPlaintext) {
        PasswordAuditResultDto dto = new PasswordAuditResultDto();
        dto.setId(result.getId());
        dto.setTaskId(result.getTaskId());
        dto.setRowNo(result.getRowNo());
        dto.setAccount(result.getAccount());
        dto.setTargetValue(maskTarget(result.getTargetValue()));
        dto.setSalt(result.getSalt());
        dto.setSaltMode(result.getSaltMode());
        dto.setPlaintextMasked(result.getPlaintextMasked());
        dto.setPlaintext(revealPlaintext ? result.getPlaintext() : null);
        dto.setMessage(result.getMessage());
        dto.setCreatedAt(result.getCreatedAt());
        return dto;
    }

    private String normalizeMode(String mode, String filename) {
        if (mode != null && !mode.trim().isEmpty()) {
            String normalized = mode.trim().toLowerCase(Locale.ROOT);
            if (MODE_TEXT.equals(normalized) || MODE_XLSX.equals(normalized)) {
                return normalized;
            }
            throw new IllegalArgumentException("不支持的输入模式: " + mode);
        }
        return filename != null && filename.toLowerCase(Locale.ROOT).endsWith(".xlsx") ? MODE_XLSX : MODE_TEXT;
    }

    private Path taskDirectory(Long id) {
        return Paths.get(uploadFolder, "password-audits", String.valueOf(id)).toAbsolutePath().normalize();
    }

    private void ensureUnder(Path root, Path path) {
        if (!path.toAbsolutePath().normalize().startsWith(root.toAbsolutePath().normalize())) {
            throw new IllegalArgumentException("非法文件路径");
        }
    }

    private String safeFileName(String original, String fallback) {
        String name = original == null || original.trim().isEmpty() ? fallback : Paths.get(original).getFileName().toString();
        name = name.replaceAll("[\\\\/:*?\"<>|]", "_").trim();
        return name.isEmpty() ? fallback : name;
    }

    private String blankToNull(String value) {
        return value == null || value.trim().isEmpty() ? null : value.trim();
    }

    private String mask(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        if (value.length() <= 2) {
            return "**";
        }
        if (value.length() <= 6) {
            return value.charAt(0) + "****";
        }
        return value.substring(0, 2) + "****" + value.substring(value.length() - 1);
    }

    private String maskTarget(String value) {
        if (value == null || value.length() <= 12) {
            return value;
        }
        return value.substring(0, 8) + "..." + value.substring(value.length() - 4);
    }

    private void checkCancelled(Long taskId) {
        if (Thread.currentThread().isInterrupted()) {
            throw new IllegalStateException("任务已取消");
        }
        PasswordAuditTask task = findTask(taskId);
        if ("cancelled".equals(task.getStatus())) {
            throw new IllegalStateException("任务已取消");
        }
    }

    private WeakPasswordCheckResultDto checkPlaintext(BatchInputRow row, String plaintext) throws IOException {
        String value = plaintext == null ? "" : plaintext.trim();
        boolean weak = dictionaryManagementService.loadCurrentPasswordSet().contains(value);
        WeakPasswordCheckResultDto dto = baseCheckResult(row, value, CHECK_MODE_PLAINTEXT, null, null, null);
        dto.setWeak(weak);
        dto.setMatchedPlaintext(weak ? value : null);
        dto.setMatchedPlaintextMasked(weak ? value : null);
        dto.setMessage(weak ? "命中弱口令字典" : "未命中当前弱口令字典");
        return dto;
    }

    private WeakPasswordCheckResultDto checkCiphertext(
            BatchInputRow row,
            String targetValue,
            String algorithm,
            String salt,
            String saltMode,
            String keyHex,
            String ivHex) throws IOException {
        String rawTarget = targetValue == null ? "" : targetValue.trim();
        PasswordAlgorithm parsedAlgorithm = PasswordAlgorithm.parse(algorithm);
        if (parsedAlgorithm == PasswordAlgorithm.RSA) {
            return checkRsaEncryptedPassword(row, rawTarget, keyHex);
        }
        transformService.validate(parsedAlgorithm, keyHex, ivHex);
        String target = rawTarget.toLowerCase(Locale.ROOT);
        String matched = null;
        for (String candidate : dictionaryManagementService.loadCurrentPasswordSet()) {
            String computed = transformService.compute(parsedAlgorithm.getCode(), candidate, salt, saltMode, keyHex, ivHex);
            if (target.equals(computed)) {
                matched = candidate;
                break;
            }
        }
        WeakPasswordCheckResultDto dto = baseCheckResult(row, target, CHECK_MODE_CIPHERTEXT, parsedAlgorithm.getCode(), salt, saltMode);
        dto.setWeak(matched != null);
        dto.setMatchedPlaintext(matched);
        dto.setMatchedPlaintextMasked(matched);
        dto.setMessage(matched == null ? "未碰撞到当前弱口令字典" : "密文可由弱口令碰撞命中");
        return dto;
    }

    private WeakPasswordCheckResultDto checkRsaEncryptedPassword(
            BatchInputRow row,
            String ciphertext,
            String privateKeyPem) throws IOException {
        String normalizedCiphertext = ciphertext == null ? "" : ciphertext.trim();
        RsaPasswordCipher.validatePrivateKey(privateKeyPem);
        String matched = matchRsaCiphertext(
                normalizedCiphertext, privateKeyPem, dictionaryManagementService.loadCurrentPasswordSet());
        WeakPasswordCheckResultDto dto = baseCheckResult(row, normalizedCiphertext, CHECK_MODE_CIPHERTEXT,
                PasswordAlgorithm.RSA.getCode(), null, null);
        dto.setWeak(matched != null);
        dto.setMatchedPlaintext(matched);
        dto.setMatchedPlaintextMasked(matched);
        dto.setMessage(matched == null ? "RSA 加密密码解密后未命中当前弱口令字典" : "RSA 加密密码解密后命中弱口令字典");
        return dto;
    }

    private String matchRsaCiphertext(
            String ciphertext,
            String privateKeyPem,
            Set<String> candidates) {
        String decrypted = RsaPasswordCipher.decrypt(ciphertext, privateKeyPem);
        return candidates.contains(decrypted) ? decrypted : null;
    }

    private WeakPasswordCheckResultDto baseCheckResult(
            BatchInputRow row,
            String value,
            String checkMode,
            String algorithm,
            String salt,
            String saltMode) {
        WeakPasswordCheckResultDto dto = new WeakPasswordCheckResultDto();
        dto.setRowNo(row == null ? null : row.rowNo);
        dto.setAccount(row == null ? null : row.account);
        dto.setInputValue(value);
        dto.setInputMasked(value);
        dto.setCheckMode(checkMode);
        dto.setAlgorithm(algorithm);
        boolean rsa = PasswordAlgorithm.RSA.getCode().equals(algorithm);
        dto.setSalt(rsa ? null : salt);
        dto.setSaltMode(rsa ? null
                : (saltMode == null || saltMode.trim().isEmpty() ? "prepend" : saltMode.trim().toLowerCase(Locale.ROOT)));
        return dto;
    }

    private Set<String> loadWeakPasswordSet() throws IOException {
        return dictionaryManagementService.loadCurrentPasswordSet();
    }

    private List<BatchInputRow> readBatchRows(MultipartFile file, String checkMode) throws IOException {
        try (InputStream inputStream = file.getInputStream(); Workbook workbook = new XSSFWorkbook(inputStream)) {
            if (workbook.getNumberOfSheets() == 0) {
                throw new IllegalArgumentException("Excel 文件没有 Sheet");
            }
            Sheet sheet = workbook.getSheetAt(0);
            if (sheet.getPhysicalNumberOfRows() == 0) {
                return Collections.emptyList();
            }
            DataFormatter formatter = new DataFormatter(Locale.CHINA);
            int first = sheet.getFirstRowNum();
            Row headerRow = sheet.getRow(first);
            BatchColumns columns = findBatchColumns(headerRow, formatter, checkMode);
            int start = columns.hasHeader ? first + 1 : first;
            List<BatchInputRow> rows = new ArrayList<>();
            for (int i = start; i <= sheet.getLastRowNum(); i++) {
                Row row = sheet.getRow(i);
                if (row == null) {
                    continue;
                }
                String account = cell(row, columns.account, formatter);
                String value = cell(row, columns.value, formatter);
                if (account.isEmpty() && value.isEmpty()) {
                    continue;
                }
                if (value.isEmpty()) {
                    continue;
                }
                BatchInputRow item = new BatchInputRow();
                item.rowNo = i + 1;
                item.account = account;
                item.value = value;
                item.salt = cell(row, columns.salt, formatter);
                item.saltMode = cell(row, columns.saltMode, formatter);
                item.keyHex = cell(row, columns.keyHex, formatter);
                item.ivHex = cell(row, columns.ivHex, formatter);
                rows.add(item);
            }
            return rows;
        }
    }

    private BatchColumns findBatchColumns(Row headerRow, DataFormatter formatter, String checkMode) {
        BatchColumns columns = new BatchColumns();
        if (headerRow == null) {
            return columns;
        }
        Integer plaintextColumn = null;
        Integer ciphertextColumn = null;
        int last = Math.max(headerRow.getLastCellNum(), 0);
        for (int i = 0; i < last; i++) {
            String key = normalizeHeader(cell(headerRow, i, formatter));
            if (key.isEmpty()) {
                continue;
            }
            columns.hasHeader = true;
            if ("账号".equals(key) || "账户".equals(key) || "account".equals(key)
                    || "username".equals(key) || "user".equals(key)) {
                columns.account = i;
            } else if ("密码".equals(key) || "明文".equals(key) || "password".equals(key)
                    || "pwd".equals(key) || "plaintext".equals(key)) {
                plaintextColumn = i;
            } else if ("密文".equals(key) || "哈希".equals(key) || "hash".equals(key)
                    || "ciphertext".equals(key) || "target".equals(key) || "目标值".equals(key)
                    || "rsa加密密码".equals(key) || "rsa密文".equals(key)) {
                ciphertextColumn = i;
            } else if ("盐".equals(key) || "盐值".equals(key) || "salt".equals(key) || "saltvalue".equals(key)) {
                columns.salt = i;
            } else if ("盐拼接方式".equals(key) || "盐方式".equals(key)
                    || "saltmode".equals(key) || "saltmode".equals(key.replace("-", ""))) {
                columns.saltMode = i;
            } else if ("key".equals(key) || "keyhex".equals(key) || "密钥".equals(key) || "密钥hex".equals(key)) {
                columns.keyHex = i;
            } else if ("iv".equals(key) || "ivhex".equals(key) || "初始化向量".equals(key) || "向量".equals(key)) {
                columns.ivHex = i;
            }
        }
        if (CHECK_MODE_CIPHERTEXT.equals(checkMode)) {
            columns.value = ciphertextColumn != null ? ciphertextColumn : plaintextColumn != null ? plaintextColumn : columns.value;
        } else {
            columns.value = plaintextColumn != null ? plaintextColumn : ciphertextColumn != null ? ciphertextColumn : columns.value;
        }
        return columns;
    }

    private String cell(Row row, int index, DataFormatter formatter) {
        if (row == null || index < 0) {
            return "";
        }
        Cell cell = row.getCell(index);
        return cell == null ? "" : formatter.formatCellValue(cell).trim();
    }

    private String normalizeHeader(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT)
                .replace(" ", "")
                .replace("_", "")
                .replace("-", "");
    }

    private CellStyle createHeaderStyle(Workbook workbook) {
        CellStyle headerStyle = workbook.createCellStyle();
        Font font = workbook.createFont();
        font.setBold(true);
        font.setColor(IndexedColors.WHITE.getIndex());
        headerStyle.setFont(font);
        headerStyle.setFillForegroundColor(IndexedColors.DARK_BLUE.getIndex());
        headerStyle.setFillPattern(FillPatternType.SOLID_FOREGROUND);
        return headerStyle;
    }

    private void setWidths(Sheet sheet, int[] widths) {
        for (int i = 0; i < widths.length; i++) {
            sheet.setColumnWidth(i, widths[i] * 256);
        }
    }

    private String nullToEmpty(String value) {
        return value == null ? "" : value;
    }

    private String normalizeCheckMode(String checkMode) {
        String normalized = checkMode == null || checkMode.trim().isEmpty()
                ? CHECK_MODE_PLAINTEXT
                : checkMode.trim().toLowerCase(Locale.ROOT);
        if (CHECK_MODE_PLAINTEXT.equals(normalized) || CHECK_MODE_CIPHERTEXT.equals(normalized)) {
            return normalized;
        }
        throw new IllegalArgumentException("不支持的检测形式: " + checkMode);
    }

    private static class Profile {
        private final String salt;
        private final String saltMode;
        private final String keyHex;
        private final String ivHex;

        Profile(String salt, String saltMode) {
            this(salt, saltMode, "", "");
        }

        Profile(String salt, String saltMode, String keyHex, String ivHex) {
            this.salt = salt == null ? "" : salt;
            this.saltMode = saltMode == null ? "prepend" : saltMode;
            this.keyHex = keyHex == null ? "" : keyHex;
            this.ivHex = ivHex == null ? "" : ivHex;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Profile)) return false;
            Profile profile = (Profile) o;
            return salt.equals(profile.salt)
                    && saltMode.equals(profile.saltMode)
                    && keyHex.equals(profile.keyHex)
                    && ivHex.equals(profile.ivHex);
        }

        @Override
        public int hashCode() {
            int result = salt.hashCode();
            result = 31 * result + saltMode.hashCode();
            result = 31 * result + keyHex.hashCode();
            result = 31 * result + ivHex.hashCode();
            return result;
        }
    }

    private static class BatchInputRow {
        private int rowNo;
        private String account;
        private String value;
        private String salt;
        private String saltMode;
        private String keyHex;
        private String ivHex;
    }

    private static class BatchColumns {
        private boolean hasHeader = false;
        private int account = 0;
        private int value = 1;
        private int salt = -1;
        private int saltMode = -1;
        private int keyHex = -1;
        private int ivHex = -1;
    }
}
