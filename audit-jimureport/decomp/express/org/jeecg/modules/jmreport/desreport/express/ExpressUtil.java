/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  com.alibaba.fastjson.JSONObject
 *  com.googlecode.aviator.AviatorEvaluator
 *  com.googlecode.aviator.AviatorEvaluatorInstance
 *  com.googlecode.aviator.Expression
 *  com.googlecode.aviator.Feature
 *  com.googlecode.aviator.Options
 *  com.googlecode.aviator.exception.CompileExpressionErrorException
 *  com.googlecode.aviator.exception.UnsupportedFeatureException
 *  com.googlecode.aviator.lexer.token.OperatorType
 *  com.googlecode.aviator.runtime.function.AbstractVariadicFunction
 *  com.googlecode.aviator.runtime.function.FunctionUtils
 *  com.googlecode.aviator.runtime.type.AviatorFunction
 *  com.googlecode.aviator.runtime.type.AviatorObject
 *  com.googlecode.aviator.runtime.type.AviatorType
 *  lombok.Generated
 *  org.slf4j.Logger
 *  org.slf4j.LoggerFactory
 */
package org.jeecg.modules.jmreport.desreport.express;

import com.alibaba.fastjson.JSONObject;
import com.googlecode.aviator.AviatorEvaluator;
import com.googlecode.aviator.AviatorEvaluatorInstance;
import com.googlecode.aviator.Expression;
import com.googlecode.aviator.Feature;
import com.googlecode.aviator.Options;
import com.googlecode.aviator.exception.CompileExpressionErrorException;
import com.googlecode.aviator.exception.UnsupportedFeatureException;
import com.googlecode.aviator.lexer.token.OperatorType;
import com.googlecode.aviator.runtime.function.AbstractVariadicFunction;
import com.googlecode.aviator.runtime.function.FunctionUtils;
import com.googlecode.aviator.runtime.type.AviatorFunction;
import com.googlecode.aviator.runtime.type.AviatorObject;
import com.googlecode.aviator.runtime.type.AviatorType;
import java.io.IOException;
import java.math.BigDecimal;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import lombok.Generated;
import org.jeecg.modules.jmreport.common.constant.JmConst;
import org.jeecg.modules.jmreport.common.util.JimuSpringContextUtils;
import org.jeecg.modules.jmreport.common.util.OkConvertUtils;
import org.jeecg.modules.jmreport.desreport.express.a.a.a;
import org.jeecg.modules.jmreport.desreport.express.a.a.b;
import org.jeecg.modules.jmreport.desreport.express.a.a.c;
import org.jeecg.modules.jmreport.desreport.express.a.a.d;
import org.jeecg.modules.jmreport.desreport.express.a.a.e;
import org.jeecg.modules.jmreport.desreport.express.a.a.f;
import org.jeecg.modules.jmreport.desreport.express.a.a.g;
import org.jeecg.modules.jmreport.desreport.express.a.a.h;
import org.jeecg.modules.jmreport.desreport.express.a.a.i;
import org.jeecg.modules.jmreport.desreport.express.enhance.IJmExpressCustom;
import org.jeecg.modules.jmreport.desreport.express.function.base.Avg;
import org.jeecg.modules.jmreport.desreport.express.function.base.Case;
import org.jeecg.modules.jmreport.desreport.express.function.base.CountNoZero;
import org.jeecg.modules.jmreport.desreport.express.function.base.Max;
import org.jeecg.modules.jmreport.desreport.express.function.base.Min;
import org.jeecg.modules.jmreport.desreport.express.function.base.RowNum;
import org.jeecg.modules.jmreport.desreport.express.function.base.Sum;
import org.jeecg.modules.jmreport.desreport.express.function.date.Date2Str;
import org.jeecg.modules.jmreport.desreport.express.function.date.DateFormat;
import org.jeecg.modules.jmreport.desreport.express.function.date.DateStrFun;
import org.jeecg.modules.jmreport.desreport.express.function.date.DayFormat;
import org.jeecg.modules.jmreport.desreport.express.function.date.DayFormat2;
import org.jeecg.modules.jmreport.desreport.express.function.date.HourFormat;
import org.jeecg.modules.jmreport.desreport.express.function.date.HourFormat2;
import org.jeecg.modules.jmreport.desreport.express.function.date.MinuteFormat;
import org.jeecg.modules.jmreport.desreport.express.function.date.MinuteFormat2;
import org.jeecg.modules.jmreport.desreport.express.function.date.MonthFormat;
import org.jeecg.modules.jmreport.desreport.express.function.date.MonthFormat2;
import org.jeecg.modules.jmreport.desreport.express.function.date.NowStrFormat;
import org.jeecg.modules.jmreport.desreport.express.function.date.TimeFormat;
import org.jeecg.modules.jmreport.desreport.express.function.date.YearFormat;
import org.jeecg.modules.jmreport.desreport.express.function.judge.IsDateFormat;
import org.jeecg.modules.jmreport.desreport.express.function.judge.IsNumberFormat;
import org.jeecg.modules.jmreport.desreport.express.function.judge.IsTimeFormat;
import org.jeecg.modules.jmreport.desreport.express.function.math.AbsFormat;
import org.jeecg.modules.jmreport.desreport.express.function.math.AddOperation;
import org.jeecg.modules.jmreport.desreport.express.function.math.CeilFormat;
import org.jeecg.modules.jmreport.desreport.express.function.math.DivOperation;
import org.jeecg.modules.jmreport.desreport.express.function.math.FloorFormat;
import org.jeecg.modules.jmreport.desreport.express.function.math.MultOperation;
import org.jeecg.modules.jmreport.desreport.express.function.math.RoundFormat;
import org.jeecg.modules.jmreport.desreport.express.function.math.SubOperation;
import org.jeecg.modules.jmreport.desreport.express.function.math.TruncFormat;
import org.jeecg.modules.jmreport.desreport.express.function.math.VaildFormat;
import org.jeecg.modules.jmreport.desreport.express.function.string.CharFormat;
import org.jeecg.modules.jmreport.desreport.express.function.string.CnMoneyFormat;
import org.jeecg.modules.jmreport.desreport.express.function.string.ConcatFormat;
import org.jeecg.modules.jmreport.desreport.express.function.string.DateStr;
import org.jeecg.modules.jmreport.desreport.express.function.string.IntValFormat;
import org.jeecg.modules.jmreport.desreport.express.function.string.LowerFormat;
import org.jeecg.modules.jmreport.desreport.express.function.string.StrValFormat;
import org.jeecg.modules.jmreport.desreport.express.function.string.UpperFormat;
import org.jeecg.modules.jmreport.desreport.express.function.style.Color;
import org.jeecg.modules.jmreport.desreport.express.function.style.ColorRow;
import org.jeecg.modules.jmreport.desreport.express.function.style.FontBold;
import org.jeecg.modules.jmreport.desreport.express.function.style.FontBoldRow;
import org.jeecg.modules.jmreport.desreport.util.o;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class ExpressUtil {
    @Generated
    private static final Logger j = LoggerFactory.getLogger(ExpressUtil.class);
    public static final String a = "fontColor";
    public static final String b = "colorLevel";
    public static final String c = "backgroundColor";
    public static final String d = "text";
    public static final String e = "fontBold";
    public static final String f = "decimal_scale";
    private static final ThreadLocal<SimpleDateFormat> k = new ThreadLocal();
    private static final ThreadLocal<SimpleDateFormat> l = new ThreadLocal();
    static List<String> g;
    public static Set<String> h;
    public static AviatorEvaluatorInstance i;

    public static SimpleDateFormat getDateFormat() {
        SimpleDateFormat sdf = k.get();
        if (sdf == null) {
            sdf = new SimpleDateFormat("yyyy-MM-dd");
            k.set(sdf);
        }
        return sdf;
    }

    public static SimpleDateFormat getDatetimeFormat() {
        SimpleDateFormat sdf = l.get();
        if (sdf == null) {
            sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
            l.set(sdf);
        }
        return sdf;
    }

    public static String a(JSONObject data) {
        org.jeecg.modules.jmreport.desreport.express.a expressHandler = new org.jeecg.modules.jmreport.desreport.express.a(data);
        data.put("rows", (Object)expressHandler.getRows());
        List<String> errorList = expressHandler.getErrorCellList();
        if (errorList != null && errorList.size() > 0) {
            String errorMsg = "\u8868\u8fbe\u5f0f\u6e32\u67d3\u9519\u8bef\u7684\u5355\u5143\u683c\uff1a" + String.join((CharSequence)",", errorList);
            return errorMsg;
        }
        return "";
    }

    public static void a(org.jeecg.modules.jmreport.desreport.express.b script) {
        String expression = script.getExpression();
        Map<String, Object> env = script.getEnv();
        Expression exp = null;
        if (script.a()) {
            try {
                exp = i.compileScript(expression, true);
            }
            catch (IOException e) {
                e.printStackTrace();
            }
        } else {
            expression = ExpressUtil.d(expression);
            try {
                exp = i.compile(expression, true);
            }
            catch (RuntimeException e) {
                String errorMessage;
                String msg = "Method code too large!";
                String string = errorMessage = OkConvertUtils.isNotEmpty(e.getCause()) ? e.getCause().getMessage() : null;
                if (OkConvertUtils.isNotEmpty(errorMessage) && errorMessage.contains(msg) || expression.length() > 65536 && e instanceof CompileExpressionErrorException) {
                    j.warn("\u8868\u8fbe\u5f0f\u89e3\u6790\u5931\u8d25\uff0c\u539f\u56e0\uff1a\u65b9\u6cd5\u4ee3\u7801\u4e0d\u80fd\u8d85\u8fc765536\u5b57\u8282\uff0c\u6b63\u5728\u8fdb\u884c\u62c6\u5206\u8ba1\u7b97");
                    ExpressUtil.a(script, expression);
                }
                j.error("\u8868\u8fbe\u5f0f\u89e3\u6790\u5931\u8d25:{}", (Object)e.getMessage());
                script.setError(true);
            }
        }
        if (exp != null) {
            Object obj = null;
            try {
                obj = exp.execute(env);
            }
            catch (Exception e) {
                j.warn("\u6267\u884c\u8868\u8fbe\u5f0f\u9519\u8bef:: expression={}, env={}, error={}", new Object[]{expression, env.toString(), e.getMessage()});
            }
            String content = "";
            if (obj == null || "".equals(obj.toString())) {
                script.setVal("");
            } else {
                String notNumber = "NAN";
                if (notNumber.equals(obj.toString())) {
                    script.setError(true);
                }
                if (obj instanceof Map) {
                    String isBold;
                    String background;
                    Map map = (Map)obj;
                    String text = (String)map.get(d);
                    obj = text;
                    String color = (String)map.get(a);
                    if (color != null && !"".equals(color)) {
                        script.setColor(color);
                    }
                    if ((background = (String)map.get(c)) != null && !"".equals(background)) {
                        script.setBackground(background);
                    }
                    if ("true".equals(isBold = (String)map.get(e))) {
                        script.setBold(true);
                    }
                    String styleLevel = (String)map.get(b);
                    script.setStyleLevel(styleLevel);
                }
                if (script.b() && OkConvertUtils.isNotEmpty(obj) && ExpressUtil.a(obj.toString())) {
                    Integer place = script.getDecimalPlaces();
                    if (place == null) {
                        place = 2;
                    }
                    BigDecimal decimal = new BigDecimal(obj.toString());
                    if (place == 0) {
                        decimal = decimal.setScale((int)place, 4);
                        long value = decimal.longValue();
                        script.setVal(value);
                        content = decimal.toString();
                    } else {
                        decimal = decimal.setScale((int)place, 4);
                        content = decimal.toString();
                        script.setVal(content);
                    }
                } else {
                    script.setVal(obj);
                    content = ExpressUtil.a(obj);
                }
            }
            script.setContent(content);
            script.setResolve(true);
        }
    }

    public static void a(org.jeecg.modules.jmreport.desreport.express.b script, String expression) {
        Map<String, Object> env = script.getEnv();
        try {
            String methodName = expression.substring(0, expression.indexOf(40));
            String arguments = expression.substring(expression.indexOf(40) + 1, expression.lastIndexOf(41));
            String[] params = arguments.split(",");
            int batchSize = 2000;
            ArrayList<Object> valueList = new ArrayList<Object>(2);
            for (int i = 0; i < params.length; i += batchSize) {
                int endIndex = Math.min(i + batchSize, params.length);
                CharSequence[] batchParams = Arrays.copyOfRange(params, i, endIndex);
                String method = methodName + "(" + String.join((CharSequence)", ", batchParams) + ")";
                Expression exp = ExpressUtil.i.compile(method, true);
                if (exp == null) continue;
                Object obj = exp.execute(env);
                valueList.add(obj);
            }
            BigDecimal sumValue = BigDecimal.ZERO;
            Integer place = 2;
            for (int j = 0; j < valueList.size(); ++j) {
                String notNumber = "NAN";
                Object obj = valueList.get(j);
                if (notNumber.equals(obj.toString())) {
                    script.setError(true);
                    break;
                }
                if (obj instanceof Map) {
                    String background;
                    Map map = (Map)obj;
                    String text = (String)map.get(d);
                    obj = text;
                    String color = (String)map.get(a);
                    if (color != null && !"".equals(color)) {
                        script.setColor(color);
                    }
                    if ((background = (String)map.get(c)) != null && !"".equals(background)) {
                        script.setBackground(background);
                    }
                    String styleLevel = (String)map.get(b);
                    script.setStyleLevel(styleLevel);
                }
                BigDecimal decimal = new BigDecimal(obj.toString());
                if (script.b()) {
                    place = OkConvertUtils.getInt(script.getDecimalPlaces(), 2);
                    decimal = place == 0 ? decimal.setScale((int)place, 4) : decimal.setScale((int)place, 4);
                }
                sumValue = decimal.add(sumValue);
            }
            if (place == 0) {
                script.setVal(sumValue.longValue());
            } else {
                script.setVal(sumValue);
            }
            if (script.b()) {
                script.setContent(sumValue.toString());
            } else {
                script.setContent(ExpressUtil.a(sumValue));
            }
            script.setResolve(true);
        }
        catch (RuntimeException e) {
            j.error(e.getMessage(), (Throwable)e);
            script.setError(true);
        }
    }

    private static String a(Object obj) {
        if (obj == null) {
            return "";
        }
        String str = obj.toString();
        return str;
    }

    public static List<String> a(Map<String, Object> env) {
        Object ignore = env.get("ignore");
        if (ignore != null) {
            return (List)ignore;
        }
        return null;
    }

    public static Integer b(Map<String, Object> env) {
        Object scale = env.get(f);
        if (scale != null) {
            return Integer.parseInt(scale.toString());
        }
        return null;
    }

    public static String getArgString(AviatorObject arg, Map<String, Object> env) {
        String str;
        AviatorType type = arg.getAviatorType();
        if (AviatorType.JavaType == type) {
            Object javaObject = FunctionUtils.getJavaObject((AviatorObject)arg, env);
            if (null == javaObject) {
                return "";
            }
            str = javaObject.toString();
        } else {
            str = AviatorType.String == type ? FunctionUtils.getStringValue((AviatorObject)arg, env) : (AviatorType.Nil == type ? "" : FunctionUtils.getNumberValue((AviatorObject)arg, env).toString());
        }
        return str;
    }

    public static boolean a(String str) {
        Matcher match = o.c.matcher(str);
        return match.matches();
    }

    public static boolean b(String str) {
        Matcher match = o.d.matcher(str);
        return match.matches();
    }

    public static org.jeecg.modules.jmreport.desreport.express.b a(String rowIndex, String colIndex, String text) {
        org.jeecg.modules.jmreport.desreport.express.b script = new org.jeecg.modules.jmreport.desreport.express.b(rowIndex, colIndex, text);
        b support0 = new b();
        a support1 = new a();
        f support2 = new f();
        i support3 = new i();
        d support4 = new d();
        h support5 = new h();
        c support6 = new c();
        e support7 = new e();
        g support8 = new g();
        support0.setNextSupport(support1);
        support1.setNextSupport(support8);
        support8.setNextSupport(support2);
        support2.setNextSupport(support3);
        support3.setNextSupport(support4);
        support4.setNextSupport(support5);
        support5.setNextSupport(support6);
        support6.setNextSupport(support7);
        ((org.jeecg.modules.jmreport.desreport.express.a.a)support0).a(script);
        if (script.getExpression() == null && text.startsWith("=")) {
            String expName = text;
            if (text.contains("(")) {
                expName = text.substring(1, text.indexOf("("));
            }
            String expression = text.replace(expName, expName.toLowerCase()).replaceFirst("=", "");
            script.setExpression(expression);
        }
        return script;
    }

    public static int c(String str) {
        int len = str.length();
        int total = 0;
        int i2 = 0;
        int j = len - 1;
        while (i2 < len) {
            char c2 = str.charAt(i2);
            int temp = c2 - 64;
            total = (int)((double)total + (double)temp * Math.pow(26.0, j));
            ++i2;
            --j;
        }
        return total;
    }

    public static String a(int n) {
        Object s = "";
        if (n == 0) {
            return s;
        }
        int first = n / 26;
        int last = n % 26;
        if (first == 0) {
            int temp2 = last + 64;
            s = String.valueOf((char)temp2);
        } else if (first > 0) {
            if (last == 0) {
                s = "Z";
                s = ExpressUtil.a((n - 26) / 26) + (String)s;
            } else {
                int temp1 = first + 64;
                int temp2 = last + 64;
                s = String.valueOf((char)temp1) + String.valueOf((char)temp2);
            }
        }
        return s;
    }

    public static String d(String express) {
        String regex = "^([a-zA-Z]+)\\((.*)\\)$";
        Pattern p = Pattern.compile(regex);
        Matcher m = p.matcher(express);
        if (m.find()) {
            String name = m.group(1);
            String args = m.group(2);
            if (args.length() > 0) {
                String[] arr = args.split(",");
                ArrayList<String> ls = new ArrayList<String>();
                for (String k : arr) {
                    if (k.trim().length() == 0) {
                        ls.add("nil");
                        continue;
                    }
                    ls.add(k);
                }
                String argString = String.join((CharSequence)",", ls);
                return name + "(" + argString + ")";
            }
            return name + "()";
        }
        return express;
    }

    public static String e(String express) {
        String regex = "^([a-zA-Z]+)(\\(.*\\))$";
        Pattern p = Pattern.compile(regex);
        Matcher m = p.matcher((CharSequence)express);
        if (m.find()) {
            String fun = m.group(1);
            String args = m.group(2);
            express = fun.toLowerCase() + args;
        }
        return express;
    }

    public static String a(String configString, Integer mode, Map<String, Object> systemParam) {
        if (configString == null || "".equals(configString)) {
            return "";
        }
        if (mode != null && JmConst.QUERY_MODE_RANGE.equals(mode)) {
            String[] arr = configString.split("\\|");
            String exp1 = "";
            String exp2 = "";
            if (arr.length > 0) {
                exp1 = ExpressUtil.a(arr[0].trim(), systemParam);
            }
            if (arr.length > 1) {
                exp2 = ExpressUtil.a(arr[1].trim(), systemParam);
            }
            return exp1 + "|" + exp2;
        }
        return ExpressUtil.a(configString, systemParam);
    }

    public static String a(String expression, Map<String, Object> systemParam) {
        String key;
        if (expression == null) {
            return expression;
        }
        if ((expression = expression.trim()).startsWith("=")) {
            String temp = expression.replace("=", "");
            if (OkConvertUtils.isEmpty(temp)) {
                return expression;
            }
            Expression exp = null;
            try {
                exp = i.compile(temp, true);
            }
            catch (UnsupportedFeatureException e2) {
                j.error("\u4f7f\u7528\u4e86\u4e0d\u652f\u6301\u7684\u8868\u8fbe\u5f0f\u529f\u80fd{}", (Object)e2.getMessage(), (Object)e2);
                return expression;
            }
            Object object = exp.execute(new HashMap(5));
            return object.toString();
        }
        if (expression.startsWith("#") && systemParam != null && systemParam.get(key = expression.substring(2, expression.length() - 1)) != null) {
            return systemParam.get(key).toString();
        }
        return expression;
    }

    static {
        h = new HashSet<String>();
        i = AviatorEvaluator.newInstance();
        i.setOption(Options.TRACE_EVAL, (Object)false);
        i.setOption(Options.ALWAYS_PARSE_FLOATING_POINT_NUMBER_INTO_DECIMAL, (Object)true);
        i.disableFeature(Feature.NewInstance);
        Sum sum = new Sum();
        i.addFunction((AviatorFunction)sum);
        i.addFunction(sum.getName().toUpperCase(), (AviatorFunction)sum);
        Avg avg = new Avg();
        i.addFunction((AviatorFunction)avg);
        i.addFunction(avg.getName().toUpperCase(), (AviatorFunction)avg);
        Max max = new Max();
        i.addFunction((AviatorFunction)max);
        i.addFunction(max.getName().toUpperCase(), (AviatorFunction)max);
        Min min = new Min();
        i.addFunction((AviatorFunction)min);
        i.addFunction(min.getName().toUpperCase(), (AviatorFunction)min);
        RowNum rowNum = new RowNum();
        i.addFunction((AviatorFunction)rowNum);
        i.addFunction(rowNum.getName().toUpperCase(), (AviatorFunction)rowNum);
        Case caseFun = new Case();
        i.addFunction((AviatorFunction)caseFun);
        i.addFunction(caseFun.getName().toUpperCase(), (AviatorFunction)caseFun);
        DateFormat dateFormat = new DateFormat();
        i.addFunction((AviatorFunction)dateFormat);
        i.addFunction(dateFormat.getName().toUpperCase(), (AviatorFunction)dateFormat);
        DayFormat dayFormat = new DayFormat();
        i.addFunction((AviatorFunction)dayFormat);
        i.addFunction(dayFormat.getName().toUpperCase(), (AviatorFunction)dayFormat);
        DayFormat2 dayFormat2 = new DayFormat2();
        i.addFunction((AviatorFunction)dayFormat2);
        i.addFunction(dayFormat2.getName().toUpperCase(), (AviatorFunction)dayFormat2);
        HourFormat hourFormat = new HourFormat();
        i.addFunction((AviatorFunction)hourFormat);
        i.addFunction(hourFormat.getName().toUpperCase(), (AviatorFunction)hourFormat);
        HourFormat2 hourFormat2 = new HourFormat2();
        i.addFunction((AviatorFunction)hourFormat2);
        i.addFunction(hourFormat2.getName().toUpperCase(), (AviatorFunction)hourFormat2);
        MinuteFormat minuteFormat = new MinuteFormat();
        i.addFunction((AviatorFunction)minuteFormat);
        i.addFunction(minuteFormat.getName().toUpperCase(), (AviatorFunction)minuteFormat);
        MinuteFormat2 minuteFormat2 = new MinuteFormat2();
        i.addFunction((AviatorFunction)minuteFormat2);
        i.addFunction(minuteFormat2.getName().toUpperCase(), (AviatorFunction)minuteFormat2);
        MonthFormat monthFormat = new MonthFormat();
        i.addFunction((AviatorFunction)monthFormat);
        i.addFunction(monthFormat.getName().toUpperCase(), (AviatorFunction)monthFormat);
        MonthFormat2 monthFormat2 = new MonthFormat2();
        i.addFunction((AviatorFunction)monthFormat2);
        i.addFunction(monthFormat2.getName().toUpperCase(), (AviatorFunction)monthFormat2);
        TimeFormat timeFormat = new TimeFormat();
        i.addFunction((AviatorFunction)timeFormat);
        i.addFunction(timeFormat.getName().toUpperCase(), (AviatorFunction)timeFormat);
        YearFormat yearFormat = new YearFormat();
        i.addFunction((AviatorFunction)yearFormat);
        i.addFunction(yearFormat.getName().toUpperCase(), (AviatorFunction)yearFormat);
        RoundFormat roundFormat = new RoundFormat();
        i.addFunction((AviatorFunction)roundFormat);
        i.addFunction(roundFormat.getName().toUpperCase(), (AviatorFunction)roundFormat);
        FloorFormat floorFormat = new FloorFormat();
        i.addFunction((AviatorFunction)floorFormat);
        i.addFunction(floorFormat.getName().toUpperCase(), (AviatorFunction)floorFormat);
        AbsFormat absFormat = new AbsFormat();
        i.addFunction((AviatorFunction)absFormat);
        i.addFunction(absFormat.getName().toUpperCase(), (AviatorFunction)absFormat);
        CeilFormat ceilFormat = new CeilFormat();
        i.addFunction((AviatorFunction)ceilFormat);
        i.addFunction(ceilFormat.getName().toUpperCase(), (AviatorFunction)ceilFormat);
        CharFormat charFormat = new CharFormat();
        i.addFunction((AviatorFunction)charFormat);
        i.addFunction(charFormat.getName().toUpperCase(), (AviatorFunction)charFormat);
        Color color = new Color();
        i.addFunction((AviatorFunction)color);
        i.addFunction(color.getName().toUpperCase(), (AviatorFunction)color);
        ColorRow colorRow = new ColorRow();
        i.addFunction((AviatorFunction)colorRow);
        i.addFunction(colorRow.getName().toUpperCase(), (AviatorFunction)colorRow);
        TruncFormat truncFormat = new TruncFormat();
        i.addFunction((AviatorFunction)truncFormat);
        i.addFunction(truncFormat.getName().toUpperCase(), (AviatorFunction)truncFormat);
        ConcatFormat concatFormat = new ConcatFormat();
        i.addFunction((AviatorFunction)concatFormat);
        i.addFunction(concatFormat.getName().toUpperCase(), (AviatorFunction)concatFormat);
        LowerFormat lowerFormat = new LowerFormat();
        i.addFunction((AviatorFunction)lowerFormat);
        i.addFunction(lowerFormat.getName().toUpperCase(), (AviatorFunction)lowerFormat);
        UpperFormat upperFormat = new UpperFormat();
        i.addFunction((AviatorFunction)upperFormat);
        i.addFunction(upperFormat.getName().toUpperCase(), (AviatorFunction)upperFormat);
        CnMoneyFormat cnMoneyFormat = new CnMoneyFormat();
        i.addFunction((AviatorFunction)cnMoneyFormat);
        i.addFunction(cnMoneyFormat.getName().toUpperCase(), (AviatorFunction)cnMoneyFormat);
        NowStrFormat nowStrFormat = new NowStrFormat();
        i.addFunction((AviatorFunction)new NowStrFormat());
        i.addFunction(nowStrFormat.getName().toUpperCase(), (AviatorFunction)nowStrFormat);
        IsTimeFormat isTimeFormat = new IsTimeFormat();
        i.addFunction((AviatorFunction)new IsTimeFormat());
        i.addFunction(isTimeFormat.getName().toUpperCase(), (AviatorFunction)isTimeFormat);
        IsDateFormat isDateFormat = new IsDateFormat();
        i.addFunction((AviatorFunction)new IsDateFormat());
        i.addFunction(isDateFormat.getName().toUpperCase(), (AviatorFunction)isDateFormat);
        IsNumberFormat isNumberFormat = new IsNumberFormat();
        i.addFunction((AviatorFunction)new IsNumberFormat());
        i.addFunction(isNumberFormat.getName().toUpperCase(), (AviatorFunction)isNumberFormat);
        IntValFormat intValFormat = new IntValFormat();
        i.addFunction((AviatorFunction)new IntValFormat());
        i.addFunction(intValFormat.getName().toUpperCase(), (AviatorFunction)intValFormat);
        StrValFormat strValFormat = new StrValFormat();
        i.addFunction((AviatorFunction)new StrValFormat());
        i.addFunction(strValFormat.getName().toUpperCase(), (AviatorFunction)strValFormat);
        DateStrFun dateStrFun = new DateStrFun();
        i.addFunction((AviatorFunction)dateStrFun);
        i.addFunction(dateStrFun.getName().toLowerCase(), (AviatorFunction)dateStrFun);
        i.addFunction(dateStrFun.getName().toUpperCase(), (AviatorFunction)dateStrFun);
        Date2Str date2Str = new Date2Str();
        i.addFunction((AviatorFunction)date2Str);
        i.addFunction(date2Str.getName().toLowerCase(), (AviatorFunction)date2Str);
        i.addFunction(date2Str.getName().toUpperCase(), (AviatorFunction)date2Str);
        i.addOpFunction(OperatorType.DIV, (AviatorFunction)new DivOperation());
        i.addOpFunction(OperatorType.ADD, (AviatorFunction)new AddOperation());
        i.addOpFunction(OperatorType.SUB, (AviatorFunction)new SubOperation());
        i.addOpFunction(OperatorType.MULT, (AviatorFunction)new MultOperation());
        DateStr dateStr = new DateStr();
        i.addFunction((AviatorFunction)dateStr);
        i.addFunction(dateStr.getName().toUpperCase(), (AviatorFunction)dateStr);
        VaildFormat vaildFormat = new VaildFormat();
        i.addFunction((AviatorFunction)vaildFormat);
        i.addFunction(vaildFormat.getName().toUpperCase(), (AviatorFunction)vaildFormat);
        CountNoZero countNoZero = new CountNoZero();
        i.addFunction((AviatorFunction)countNoZero);
        i.addFunction(countNoZero.getName().toUpperCase(), (AviatorFunction)countNoZero);
        FontBold fontBold = new FontBold();
        i.addFunction((AviatorFunction)fontBold);
        i.addFunction(fontBold.getName().toUpperCase(), (AviatorFunction)fontBold);
        FontBoldRow fontBoldRow = new FontBoldRow();
        i.addFunction((AviatorFunction)fontBoldRow);
        i.addFunction(fontBoldRow.getName().toUpperCase(), (AviatorFunction)fontBoldRow);
        try {
            IJmExpressCustom jmExpressFun = JimuSpringContextUtils.getBean(IJmExpressCustom.class);
            if (jmExpressFun != null) {
                jmExpressFun.addFunction(i);
            }
        }
        catch (Exception e2) {
            j.debug("\u672a\u53d1\u73b0\u81ea\u5b9a\u4e49\u51fd\u6570 IJmExpressCustom \u5b9e\u73b0\u7c7b ~");
        }
        g = i.getFuncMap().keySet().stream().filter(Objects::nonNull).filter(Key -> Key.matches("[\\w.]+")).map(String::toString).collect(Collectors.toList());
        h.addAll(Arrays.asList(org.jeecg.modules.jmreport.common.constant.c.h));
        i.getFuncMap().forEach((key, func) -> {
            if (OkConvertUtils.isEmpty(key) || OkConvertUtils.isEmpty(func)) {
                return;
            }
            if (!key.matches("[\\w.]+")) {
                return;
            }
            Class<?> funcClazz = func.getClass();
            if (AbstractVariadicFunction.class.isAssignableFrom(funcClazz)) {
                if (key.equalsIgnoreCase(concatFormat.getName())) {
                    return;
                }
                h.add(key.toLowerCase() + "(");
                h.add(key.toUpperCase() + "(");
            }
        });
    }
}
