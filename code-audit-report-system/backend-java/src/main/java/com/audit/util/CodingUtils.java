package com.audit.util;

import org.springframework.util.StringUtils;

/**
 * Coding平台工具类
 * 用于处理与Coding平台相关的操作
 */
public class CodingUtils {

    /**
     * Coding API基础URL
     */
    private static final String CODING_API_BASE_URL = "http://coding.devops.lottery.cn/api";

    /**
     * 项目ID
     */
    private static final String PROJECT_ID = "1569";

    /**
     * 构建Coding API的完整URL
     * @param endpoint API端点
     * @return 完整的API URL
     */
    public static String buildCodingApiUrl(String endpoint) {
        if (!StringUtils.hasText(endpoint)) {
            return CODING_API_BASE_URL;
        }
        
        if (endpoint.startsWith("/")) {
            return CODING_API_BASE_URL + endpoint;
        } else {
            return CODING_API_BASE_URL + "/" + endpoint;
        }
    }

    /**
     * 构建任务列表API URL
     * @param token 问题类型（如MISSION、BUG等）
     * @return 任务列表API URL
     */
    public static String buildTaskListApiUrl(String token) {
        try {
            String response = "{\n" + //
                                "    \"code\": 0,\n" + //
                                "    \"msg\": null,\n" + //
                                "    \"data\": {\n" + //
                                "        \"list\": [\n" + //
                                "            {\n" + //
                                "                \"code\": 1835,\n" + //
                                "                \"type\": \"MISSION\",\n" + //
                                "                \"name\": \"【安全需求】-培训平台2.0系统V26.01.03-1月29日上线\",\n" + //
                                "                \"parentCode\": 0,\n" + //
                                "                \"description\": false,\n" + //
                                "                \"hasDescription\": false,\n" + //
                                "                \"priority\": 1,\n" + //
                                "                \"startDate\": 1769443200000,\n" + //
                                "                \"dueDate\": 1769702399000,\n" + //
                                "                \"issueStatus\": {\n" + //
                                "                    \"id\": 37,\n" + //
                                "                    \"type\": \"COMPLETED\",\n" + //
                                "                    \"name\": \"已完成\"\n" + //
                                "                },\n" + //
                                "                \"epic\": null,\n" + //
                                "                \"assignee\": {\n" + //
                                "                    \"id\": 2391,\n" + //
                                "                    \"status\": 2,\n" + //
                                "                    \"globalKey\": \"gaoyi\",\n" + //
                                "                    \"avatar\": \"\",\n" + //
                                "                    \"media\": \"\",\n" + //
                                "                    \"name\": \"高艺\",\n" + //
                                "                    \"email\": \"gaoyi@cslc.com.cn\",\n" + //
                                "                    \"name_pinyin\": \"\"\n" + //
                                "                },\n" + //
                                "                \"iteration\": null,\n" + //
                                "                \"path\": \"/\",\n" + //
                                "                \"subIssueSort\": null,\n" + //
                                "                \"isComplementaryIssue\": false,\n" + //
                                "                \"createdAt\": 1769479717000,\n" + //
                                "                \"updatedAt\": 1770012308000,\n" + //
                                "                \"childCount\": 0,\n" + //
                                "                \"childCompletedCount\": 0,\n" + //
                                "                \"hasIssueReward\": false,\n" + //
                                "                \"issueRewardAmount\": 0,\n" + //
                                "                \"labels\": [],\n" + //
                                "                \"subTasks\": [\n" + //
                                "                    {\n" + //
                                "                        \"priority\": 1,\n" + //
                                "                        \"parentCode\": 1835,\n" + //
                                "                        \"matched\": true,\n" + //
                                "                        \"description\": false,\n" + //
                                "                        \"type\": \"SUB_TASK\",\n" + //
                                "                        \"dueDate\": 1769702399000,\n" + //
                                "                        \"labels\": [],\n" + //
                                "                        \"assignee\": {\n" + //
                                "                            \"id\": 2391,\n" + //
                                "                            \"status\": 2,\n" + //
                                "                            \"globalKey\": \"gaoyi\",\n" + //
                                "                            \"avatar\": \"\",\n" + //
                                "                            \"media\": \"\",\n" + //
                                "                            \"name\": \"高艺\",\n" + //
                                "                            \"email\": \"gaoyi@cslc.com.cn\",\n" + //
                                "                            \"name_pinyin\": \"\"\n" + //
                                "                        },\n" + //
                                "                        \"hasIssueReward\": false,\n" + //
                                "                        \"issueRewardAmount\": 0,\n" + //
                                "                        \"createdAt\": 1769500321000,\n" + //
                                "                        \"updatedAt\": 1770011982000,\n" + //
                                "                        \"watchers\": null,\n" + //
                                "                        \"creator\": {\n" + //
                                "                            \"id\": 5,\n" + //
                                "                            \"status\": 2,\n" + //
                                "                            \"globalKey\": \"jLzGyGlssq\",\n" + //
                                "                            \"avatar\": \"http://minio.devops.lottery.cn/coding-static-bucket-public/WM-TEXT-AVATAR-RtbfqkMTCeesyksHNOUJ.jpg\",\n" + //
                                "                            \"media\": \"http://minio.devops.lottery.cn/coding-static-bucket-public/WM-TEXT-AVATAR-RtbfqkMTCeesyksHNOUJ.jpg\",\n" + //
                                "                            \"name\": \"高禄\",\n" + //
                                "                            \"email\": \"gaolu@cslc.com.cn\",\n" + //
                                "                            \"name_pinyin\": \"gl|gaolu\"\n" + //
                                "                        },\n" + //
                                "                        \"iteration\": {\n" + //
                                "                            \"code\": null,\n" + //
                                "                            \"id\": null,\n" + //
                                "                            \"name\": null,\n" + //
                                "                            \"projectName\": null,\n" + //
                                "                            \"status\": null,\n" + //
                                "                            \"startAt\": null,\n" + //
                                "                            \"createdAt\": null\n" + //
                                "                        },\n" + //
                                "                        \"project\": {\n" + //
                                "                            \"id\": 1569,\n" + //
                                "                            \"name\": \"tc_vul\",\n" + //
                                "                            \"display_name\": \"体彩脆弱性管理\",\n" + //
                                "                            \"description\": \"体彩安全风险、漏洞及其他脆弱性管理\",\n" + //
                                "                            \"icon\": \"/static/project_icon/scenery-version-2-5.svg\"\n" + //
                                "                        },\n" + //
                                "                        \"code\": 1841,\n" + //
                                "                        \"name\": \"代码审计@-培训平台2.0系统V26.01.03-1月29日上线\",\n" + //
                                "                        \"issueStatus\": {\n" + //
                                "                            \"id\": 37,\n" + //
                                "                            \"type\": \"COMPLETED\",\n" + //
                                "                            \"name\": \"已完成\"\n" + //
                                "                        }\n" + //
                                "                    },\n" + //
                                "                    {\n" + //
                                "                        \"priority\": 1,\n" + //
                                "                        \"parentCode\": 1835,\n" + //
                                "                        \"matched\": true,\n" + //
                                "                        \"description\": false,\n" + //
                                "                        \"type\": \"SUB_TASK\",\n" + //
                                "                        \"dueDate\": 1769702399000,\n" + //
                                "                        \"labels\": [],\n" + //
                                "                        \"assignee\": {\n" + //
                                "                            \"id\": 1920,\n" + //
                                "                            \"status\": 2,\n" + //
                                "                            \"globalKey\": \"weihong\",\n" + //
                                "                            \"avatar\": \"\",\n" + //
                                "                            \"media\": \"\",\n" + //
                                "                            \"name\": \"魏宏\",\n" + //
                                "                            \"email\": \"weihong@lottery.cn\",\n" + //
                                "                            \"name_pinyin\": \"\"\n" + //
                                "                        },\n" + //
                                "                        \"hasIssueReward\": false,\n" + //
                                "                        \"issueRewardAmount\": 0,\n" + //
                                "                        \"createdAt\": 1769500322000,\n" + //
                                "                        \"updatedAt\": 1769566895000,\n" + //
                                "                        \"watchers\": null,\n" + //
                                "                        \"creator\": {\n" + //
                                "                            \"id\": 5,\n" + //
                                "                            \"status\": 2,\n" + //
                                "                            \"globalKey\": \"jLzGyGlssq\",\n" + //
                                "                            \"avatar\": \"http://minio.devops.lottery.cn/coding-static-bucket-public/WM-TEXT-AVATAR-RtbfqkMTCeesyksHNOUJ.jpg\",\n" + //
                                "                            \"media\": \"http://minio.devops.lottery.cn/coding-static-bucket-public/WM-TEXT-AVATAR-RtbfqkMTCeesyksHNOUJ.jpg\",\n" + //
                                "                            \"name\": \"高禄\",\n" + //
                                "                            \"email\": \"gaolu@cslc.com.cn\",\n" + //
                                "                            \"name_pinyin\": \"gl|gaolu\"\n" + //
                                "                        },\n" + //
                                "                        \"iteration\": {\n" + //
                                "                            \"code\": null,\n" + //
                                "                            \"id\": null,\n" + //
                                "                            \"name\": null,\n" + //
                                "                            \"projectName\": null,\n" + //
                                "                            \"status\": null,\n" + //
                                "                            \"startAt\": null,\n" + //
                                "                            \"createdAt\": null\n" + //
                                "                        },\n" + //
                                "                        \"project\": {\n" + //
                                "                            \"id\": 1569,\n" + //
                                "                            \"name\": \"tc_vul\",\n" + //
                                "                            \"display_name\": \"体彩脆弱性管理\",\n" + //
                                "                            \"description\": \"体彩安全风险、漏洞及其他脆弱性管理\",\n" + //
                                "                            \"icon\": \"/static/project_icon/scenery-version-2-5.svg\"\n" + //
                                "                        },\n" + //
                                "                        \"code\": 1842,\n" + //
                                "                        \"name\": \"渗透测试@-培训平台2.0系统V26.01.03-1月29日上线\",\n" + //
                                "                        \"issueStatus\": {\n" + //
                                "                            \"id\": 37,\n" + //
                                "                            \"type\": \"COMPLETED\",\n" + //
                                "                            \"name\": \"已完成\"\n" + //
                                "                        }\n" + //
                                "                    }\n" + //
                                "                ],\n" + //
                                "                \"subIssues\": [],\n" + //
                                "                \"project\": {\n" + //
                                "                    \"id\": 1569,\n" + //
                                "                    \"name\": \"tc_vul\",\n" + //
                                "                    \"display_name\": \"体彩脆弱性管理\",\n" + //
                                "                    \"description\": \"体彩安全风险、漏洞及其他脆弱性管理\",\n" + //
                                "                    \"icon\": \"/static/project_icon/scenery-version-2-5.svg\"\n" + //
                                "                },\n" + //
                                "                \"customFields\": null,\n" + //
                                "                \"creator\": {\n" + //
                                "                    \"id\": 2391,\n" + //
                                "                    \"status\": 2,\n" + //
                                "                    \"globalKey\": \"gaoyi\",\n" + //
                                "                    \"avatar\": \"\",\n" + //
                                "                    \"media\": \"\",\n" + //
                                "                    \"name\": \"高艺\",\n" + //
                                "                    \"email\": \"gaoyi@cslc.com.cn\",\n" + //
                                "                    \"name_pinyin\": \"\"\n" + //
                                "                },\n" + //
                                "                \"workingHours\": 0.0,\n" + //
                                "                \"recordedHours\": 0.0,\n" + //
                                "                \"remainingHours\": null,\n" + //
                                "                \"projectRequirementType\": null,\n" + //
                                "                \"projectDefectType\": null,\n" + //
                                "                \"progress\": null,\n" + //
                                "                \"module\": null,\n" + //
                                "                \"watchers\": null\n" + //
                                "            },\n" + //
                                "            {\n" + //
                                "                \"code\": 1819,\n" + //
                                "                \"type\": \"MISSION\",\n" + //
                                "                \"name\": \"【安全需求】-培训平台2.0系统V26.01.06-1月26日上线\",\n" + //
                                "                \"parentCode\": 0,\n" + //
                                "                \"description\": false,\n" + //
                                "                \"hasDescription\": false,\n" + //
                                "                \"priority\": 1,\n" + //
                                "                \"startDate\": null,\n" + //
                                "                \"dueDate\": 1769443199000,\n" + //
                                "                \"issueStatus\": {\n" + //
                                "                    \"id\": 37,\n" + //
                                "                    \"type\": \"COMPLETED\",\n" + //
                                "                    \"name\": \"已完成\"\n" + //
                                "                },\n" + //
                                "                \"epic\": null,\n" + //
                                "                \"assignee\": {\n" + //
                                "                    \"id\": 2391,\n" + //
                                "                    \"status\": 2,\n" + //
                                "                    \"globalKey\": \"gaoyi\",\n" + //
                                "                    \"avatar\": \"\",\n" + //
                                "                    \"media\": \"\",\n" + //
                                "                    \"name\": \"高艺\",\n" + //
                                "                    \"email\": \"gaoyi@cslc.com.cn\",\n" + //
                                "                    \"name_pinyin\": \"\"\n" + //
                                "                },\n" + //
                                "                \"iteration\": null,\n" + //
                                "                \"path\": \"/\",\n" + //
                                "                \"subIssueSort\": null,\n" + //
                                "                \"isComplementaryIssue\": false,\n" + //
                                "                \"createdAt\": 1768991991000,\n" + //
                                "                \"updatedAt\": 1769479980000,\n" + //
                                "                \"childCount\": 0,\n" + //
                                "                \"childCompletedCount\": 0,\n" + //
                                "                \"hasIssueReward\": false,\n" + //
                                "                \"issueRewardAmount\": 0,\n" + //
                                "                \"labels\": [],\n" + //
                                "                \"subTasks\": [\n" + //
                                "                    {\n" + //
                                "                        \"priority\": 1,\n" + //
                                "                        \"parentCode\": 1819,\n" + //
                                "                        \"matched\": true,\n" + //
                                "                        \"description\": false,\n" + //
                                "                        \"type\": \"SUB_TASK\",\n" + //
                                "                        \"dueDate\": 1769443199000,\n" + //
                                "                        \"labels\": [],\n" + //
                                "                        \"assignee\": {\n" + //
                                "                            \"id\": 1920,\n" + //
                                "                            \"status\": 2,\n" + //
                                "                            \"globalKey\": \"weihong\",\n" + //
                                "                            \"avatar\": \"\",\n" + //
                                "                            \"media\": \"\",\n" + //
                                "                            \"name\": \"魏宏\",\n" + //
                                "                            \"email\": \"weihong@lottery.cn\",\n" + //
                                "                            \"name_pinyin\": \"\"\n" + //
                                "                        },\n" + //
                                "                        \"hasIssueReward\": false,\n" + //
                                "                        \"issueRewardAmount\": 0,\n" + //
                                "                        \"createdAt\": 1768992002000,\n" + //
                                "                        \"updatedAt\": 1769406521000,\n" + //
                                "                        \"watchers\": null,\n" + //
                                "                        \"creator\": {\n" + //
                                "                            \"id\": 5,\n" + //
                                "                            \"status\": 2,\n" + //
                                "                            \"globalKey\": \"jLzGyGlssq\",\n" + //
                                "                            \"avatar\": \"http://minio.devops.lottery.cn/coding-static-bucket-public/WM-TEXT-AVATAR-RtbfqkMTCeesyksHNOUJ.jpg\",\n" + //
                                "                            \"media\": \"http://minio.devops.lottery.cn/coding-static-bucket-public/WM-TEXT-AVATAR-RtbfqkMTCeesyksHNOUJ.jpg\",\n" + //
                                "                            \"name\": \"高禄\",\n" + //
                                "                            \"email\": \"gaolu@cslc.com.cn\",\n" + //
                                "                            \"name_pinyin\": \"gl|gaolu\"\n" + //
                                "                        },\n" + //
                                "                        \"iteration\": {\n" + //
                                "                            \"code\": null,\n" + //
                                "                            \"id\": null,\n" + //
                                "                            \"name\": null,\n" + //
                                "                            \"projectName\": null,\n" + //
                                "                            \"status\": null,\n" + //
                                "                            \"startAt\": null,\n" + //
                                "                            \"createdAt\": null\n" + //
                                "                        },\n" + //
                                "                        \"project\": {\n" + //
                                "                            \"id\": 1569,\n" + //
                                "                            \"name\": \"tc_vul\",\n" + //
                                "                            \"display_name\": \"体彩脆弱性管理\",\n" + //
                                "                            \"description\": \"体彩安全风险、漏洞及其他脆弱性管理\",\n" + //
                                "                            \"icon\": \"/static/project_icon/scenery-version-2-5.svg\"\n" + //
                                "                        },\n" + //
                                "                        \"code\": 1820,\n" + //
                                "                        \"name\": \"渗透测试@-培训平台2.0系统V26.01.06-1月26日上线\",\n" + //
                                "                        \"issueStatus\": {\n" + //
                                "                            \"id\": 37,\n" + //
                                "                            \"type\": \"COMPLETED\",\n" + //
                                "                            \"name\": \"已完成\"\n" + //
                                "                        }\n" + //
                                "                    },\n" + //
                                "                    {\n" + //
                                "                        \"priority\": 1,\n" + //
                                "                        \"parentCode\": 1819,\n" + //
                                "                        \"matched\": false,\n" + //
                                "                        \"description\": false,\n" + //
                                "                        \"type\": \"SUB_TASK\",\n" + //
                                "                        \"dueDate\": null,\n" + //
                                "                        \"labels\": [],\n" + //
                                "                        \"assignee\": {\n" + //
                                "                            \"id\": 2391,\n" + //
                                "                            \"status\": 2,\n" + //
                                "                            \"globalKey\": \"gaoyi\",\n" + //
                                "                            \"avatar\": \"\",\n" + //
                                "                            \"media\": \"\",\n" + //
                                "                            \"name\": \"高艺\",\n" + //
                                "                            \"email\": \"gaoyi@cslc.com.cn\",\n" + //
                                "                            \"name_pinyin\": \"\"\n" + //
                                "                        },\n" + //
                                "                        \"hasIssueReward\": false,\n" + //
                                "                        \"issueRewardAmount\": 0,\n" + //
                                "                        \"createdAt\": 1768992002000,\n" + //
                                "                        \"updatedAt\": 1769148365000,\n" + //
                                "                        \"watchers\": null,\n" + //
                                "                        \"creator\": {\n" + //
                                "                            \"id\": 5,\n" + //
                                "                            \"status\": 2,\n" + //
                                "                            \"globalKey\": \"jLzGyGlssq\",\n" + //
                                "                            \"avatar\": \"http://minio.devops.lottery.cn/coding-static-bucket-public/WM-TEXT-AVATAR-RtbfqkMTCeesyksHNOUJ.jpg\",\n" + //
                                "                            \"media\": \"http://minio.devops.lottery.cn/coding-static-bucket-public/WM-TEXT-AVATAR-RtbfqkMTCeesyksHNOUJ.jpg\",\n" + //
                                "                            \"name\": \"高禄\",\n" + //
                                "                            \"email\": \"gaolu@cslc.com.cn\",\n" + //
                                "                            \"name_pinyin\": \"gl|gaolu\"\n" + //
                                "                        },\n" + //
                                "                        \"iteration\": {\n" + //
                                "                            \"code\": null,\n" + //
                                "                            \"id\": null,\n" + //
                                "                            \"name\": null,\n" + //
                                "                            \"projectName\": null,\n" + //
                                "                            \"status\": null,\n" + //
                                "                            \"startAt\": null,\n" + //
                                "                            \"createdAt\": null\n" + //
                                "                        },\n" + //
                                "                        \"project\": {\n" + //
                                "                            \"id\": 1569,\n" + //
                                "                            \"name\": \"tc_vul\",\n" + //
                                "                            \"display_name\": \"体彩脆弱性管理\",\n" + //
                                "                            \"description\": \"体彩安全风险、漏洞及其他脆弱性管理\",\n" + //
                                "                            \"icon\": \"/static/project_icon/scenery-version-2-5.svg\"\n" + //
                                "                        },\n" + //
                                "                        \"code\": 1821,\n" + //
                                "                        \"name\": \"代码审计@-培训平台2.0系统V26.01.06-1月26日上线\",\n" + //
                                "                        \"issueStatus\": {\n" + //
                                "                            \"id\": 37,\n" + //
                                "                            \"type\": \"COMPLETED\",\n" + //
                                "                            \"name\": \"已完成\"\n" + //
                                "                        }\n" + //
                                "                    }\n" + //
                                "                ],\n" + //
                                "                \"subIssues\": [],\n" + //
                                "                \"project\": {\n" + //
                                "                    \"id\": 1569,\n" + //
                                "                    \"name\": \"tc_vul\",\n" + //
                                "                    \"display_name\": \"体彩脆弱性管理\",\n" + //
                                "                    \"description\": \"体彩安全风险、漏洞及其他脆弱性管理\",\n" + //
                                "                    \"icon\": \"/static/project_icon/scenery-version-2-5.svg\"\n" + //
                                "                },\n" + //
                                "                \"customFields\": null,\n" + //
                                "                \"creator\": {\n" + //
                                "                    \"id\": 2391,\n" + //
                                "                    \"status\": 2,\n" + //
                                "                    \"globalKey\": \"gaoyi\",\n" + //
                                "                    \"avatar\": \"\",\n" + //
                                "                    \"media\": \"\",\n" + //
                                "                    \"name\": \"高艺\",\n" + //
                                "                    \"email\": \"gaoyi@cslc.com.cn\",\n" + //
                                "                    \"name_pinyin\": \"\"\n" + //
                                "                },\n" + //
                                "                \"workingHours\": 0.0,\n" + //
                                "                \"recordedHours\": 0.0,\n" + //
                                "                \"remainingHours\": null,\n" + //
                                "                \"projectRequirementType\": null,\n" + //
                                "                \"projectDefectType\": null,\n" + //
                                "                \"progress\": null,\n" + //
                                "                \"module\": null,\n" + //
                                "                \"watchers\": null\n" + //
                                "            }\n" + //
                                "        ],\n" + //
                                "        \"page\": 1,\n" + //
                                "        \"pageSize\": 50,\n" + //
                                "        \"totalPage\": 1,\n" + //
                                "        \"totalRow\": 2\n" + //
                                "    }\n" + //
                                "}";
            return response;
        } catch (Exception e) {
            e.printStackTrace();
        }
        return "";
    }

    /**
     * 构建默认的任务列表API URL（使用MISSION类型）
     * @return 默认任务列表API URL
     */
    public static String buildDefaultTaskListApiUrl() {
        return buildTaskListApiUrl("MISSION");
    }

    /**
     * 验证Coding API响应是否成功
     * @param response 响应内容
     * @return 是否成功
     */
    public static boolean isResponseSuccessful(String response) {
        if (!StringUtils.hasText(response)) {
            return false;
        }
        
        // 这里可以根据实际的Coding API响应格式进行验证
        // 例如检查是否包含"success": true等
        return true;
    }

    /**
     * 从Coding API响应中提取任务数据
     * @param response 响应内容
     * @return 提取的任务数据
     */
    public static String extractTaskData(String response) {
        // 这里可以根据实际的Coding API响应格式进行数据提取
        // 例如使用JSON解析器提取任务列表
        return response;
    }

    /**
     * 获取项目ID
     * @return 项目ID
     */
    public static String getProjectId() {
        return PROJECT_ID;
    }

    /**
     * 获取Coding API基础URL
     * @return Coding API基础URL
     */
    public static String getCodingApiBaseUrl() {
        return CODING_API_BASE_URL;
    }
}
