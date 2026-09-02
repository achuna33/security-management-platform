package com.audit.util;

import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Date;
import java.util.Optional;

public class DateUtil {
    // 中文日期格式: xxxx年xx月xx日
    public static final String CHINESE_DATE_FORMAT = "yyyy年MM月dd日";
    // 标准日期格式: yyyy-MM-dd
    public static final String STANDARD_DATE_FORMAT = "yyyy-MM-dd";
    
    /**
     * 验证日期字符串是否符合中文日期格式
     * @param dateStr 日期字符串
     * @return 是否符合格式
     */
    public static boolean isValidChineseDate(String dateStr) {
        if (dateStr == null) {
            return false;
        }
        try {
            SimpleDateFormat sdf = new SimpleDateFormat(CHINESE_DATE_FORMAT);
            // 严格模式，不宽松解析
            sdf.setLenient(false);
            sdf.parse(dateStr);
            return true;
        } catch (ParseException e) {
            return false;
        }
    }
    
    /**
     * 将中文日期格式转换为标准日期格式
     * @param chineseDate 中文日期字符串
     * @return 标准日期字符串
     * @throws ParseException 如果格式错误
     */
    public static String chineseDateToStandard(String chineseDate) throws ParseException {
        if (chineseDate == null) {
            return null;
        }
        SimpleDateFormat sdfChinese = new SimpleDateFormat(CHINESE_DATE_FORMAT);
        SimpleDateFormat sdfStandard = new SimpleDateFormat(STANDARD_DATE_FORMAT);
        sdfChinese.setLenient(false);
        Date date = sdfChinese.parse(chineseDate);
        return sdfStandard.format(date);
    }
    
    /**
     * 将标准日期格式转换为中文日期格式
     * @param standardDate 标准日期字符串
     * @return 中文日期字符串
     * @throws ParseException 如果格式错误
     */
    public static String standardDateToChinese(String standardDate) throws ParseException {
        if (standardDate == null) {
            return null;
        }
        SimpleDateFormat sdfStandard = new SimpleDateFormat(STANDARD_DATE_FORMAT);
        SimpleDateFormat sdfChinese = new SimpleDateFormat(CHINESE_DATE_FORMAT);
        sdfStandard.setLenient(false);
        Date date = sdfStandard.parse(standardDate);
        return sdfChinese.format(date);
    }
    
    /**
     * 获取当前中文格式的日期
     * @return 当前中文格式的日期字符串
     */
    public static String getCurrentChineseDate() {
        SimpleDateFormat sdf = new SimpleDateFormat(CHINESE_DATE_FORMAT);
        return sdf.format(new Date());
    }

    public static String toChineseDate(LocalDate date) {
        if (date == null) {
            return null;
        }
        return date.format(DateTimeFormatter.ofPattern(CHINESE_DATE_FORMAT));
    }

    /**
     * 解析多种常见日期字符串为 LocalDate
     */
    public static Optional<LocalDate> parseFlexibleDate(String dateStr) {
        if (dateStr == null || dateStr.trim().isEmpty()) {
            return Optional.empty();
        }
        String trimmed = dateStr.trim();
        DateTimeFormatter[] formatters = {
                DateTimeFormatter.ISO_LOCAL_DATE,
                DateTimeFormatter.ofPattern("yyyy/MM/dd"),
                DateTimeFormatter.ofPattern("yyyy-MM-dd"),
                DateTimeFormatter.ofPattern(CHINESE_DATE_FORMAT)
        };
        for (DateTimeFormatter formatter : formatters) {
            try {
                return Optional.of(LocalDate.parse(trimmed, formatter));
            } catch (DateTimeParseException ignored) {
                // try next
            }
        }
        try {
            SimpleDateFormat sdfChinese = new SimpleDateFormat(CHINESE_DATE_FORMAT);
            sdfChinese.setLenient(false);
            Date parsed = sdfChinese.parse(trimmed);
            return Optional.of(parsed.toInstant().atZone(ZoneId.systemDefault()).toLocalDate());
        } catch (ParseException e) {
            return Optional.empty();
        }
    }

    /**
     * 判断日期字符串是否在 [startDate, endDate] 内（含边界，格式 yyyy-MM-dd）
     */
    public static boolean isDateStringInRange(String dateStr, String startDate, String endDate) {
        Optional<LocalDate> parsed = parseFlexibleDate(dateStr);
        if (!parsed.isPresent()) {
            return false;
        }
        try {
            LocalDate start = LocalDate.parse(startDate);
            LocalDate end = LocalDate.parse(endDate);
            LocalDate value = parsed.get();
            return !value.isBefore(start) && !value.isAfter(end);
        } catch (DateTimeParseException e) {
            return false;
        }
    }

    /**
     * 判断 java.util.Date 是否在 [startDate, endDate] 内（含边界）
     */
    public static boolean isDateInRange(Date date, String startDate, String endDate) {
        if (date == null) {
            return false;
        }
        LocalDate value = date.toInstant().atZone(ZoneId.systemDefault()).toLocalDate();
        try {
            LocalDate start = LocalDate.parse(startDate);
            LocalDate end = LocalDate.parse(endDate);
            return !value.isBefore(start) && !value.isAfter(end);
        } catch (DateTimeParseException e) {
            return false;
        }
    }
}
