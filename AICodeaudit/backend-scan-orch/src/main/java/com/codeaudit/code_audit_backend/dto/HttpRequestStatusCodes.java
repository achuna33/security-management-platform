package com.codeaudit.code_audit_backend.dto;

/**
 * HTTP 请求包可得性状态码（{@link VulnerabilityDTO#getHttpRequestStatus()}）。
 *
 * <p>只陈述事实，不带倾向：有包说来源，没包说原因。前端按码给中文说明——此前无包的行
 * 一律显示 {@code {{method}} {{request_path}}} 占位，分不清是「没产出」「深审没过」还是
 * 「没有 HTTP 入口」。取值集合与前端 httpRequestTemplate.ts 的状态说明表一一对应，
 * 新增取值须同步。</p>
 */
public final class HttpRequestStatusCodes {

    /** 有请求包：来自对话审计 poc_http_request 或扫描期证据包。 */
    public static final String PACKET_AI = "PACKET_AI";
    /** 有请求包：来自巡检深审 pocRequest（深审 BYPASS_CONFIRMED）。 */
    public static final String PACKET_PATROL_DEEP = "PACKET_PATROL_DEEP";

    /** 巡检一审确认为漏洞；一审不采集请求包，该入口没有深审结果。 */
    public static final String ABSENT_ONE_STAGE = "ABSENT_ONE_STAGE";
    /** 深审执行失败（LLM 调用/解析失败），未产出请求包。 */
    public static final String ABSENT_DEEP_FAILED = "ABSENT_DEEP_FAILED";
    /** 深审结论为不可绕过：与一审「存在漏洞」相左，未产出请求包，宜人工复核。 */
    public static final String ABSENT_DEEP_NOT_BYPASSABLE = "ABSENT_DEEP_NOT_BYPASSABLE";
    /** 深审降为待复核（守门未过），未产出请求包。 */
    public static final String ABSENT_DEEP_NEEDS_REVIEW = "ABSENT_DEEP_NEEDS_REVIEW";
    /** 深审已确认绕过，但结果里没有可用的请求包。 */
    public static final String ABSENT_POC_MISSING = "ABSENT_POC_MISSING";
    /** 范围审计（plan-scope-audit）确认为漏洞；该审计通道不产出请求包。 */
    public static final String ABSENT_SCOPE_AUDIT = "ABSENT_SCOPE_AUDIT";
    /** 对话审计确认为漏洞，但模型未给出请求包（多为不涉及 HTTP 入口的类型）。 */
    public static final String ABSENT_MODEL_EMPTY = "ABSENT_MODEL_EMPTY";
    /** 结论为「存在漏洞」，但没有对应的审计原文，无从取包（历史继承/合并传播的结论）。 */
    public static final String ABSENT_NO_RESULT = "ABSENT_NO_RESULT";
    /** AI 结论为「不是漏洞」，不提供请求包。 */
    public static final String NOT_CONFIRMED = "NOT_CONFIRMED";
    /** AI 结论为待复核，尚无请求包。 */
    public static final String REVIEW_PENDING = "REVIEW_PENDING";
    /** 尚未进行 AI 审计。 */
    public static final String NOT_AUDITED = "NOT_AUDITED";

    private HttpRequestStatusCodes() {
    }
}
