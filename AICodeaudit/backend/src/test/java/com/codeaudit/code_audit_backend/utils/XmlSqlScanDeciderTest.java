package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class XmlSqlScanDeciderTest {

    private static final String MYBATIS_CONFIG_XML = "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n"
            + "<!DOCTYPE configuration\n"
            + "        PUBLIC \"-//mybatis.org//DTD Config 3.0//EN\"\n"
            + "        \"http://mybatis.org/dtd/mybatis-3-config.dtd\">\n"
            + "<configuration>\n"
            + "    <settings>\n"
            + "        <setting name=\"mapUnderscoreToCamelCase\" value=\"true\"/>\n"
            + "    </settings>\n"
            + "    <environments default=\"slaveRead\">\n"
            + "        <environment id=\"masterWrite\">\n"
            + "            <transactionManager type=\"JDBC\"/>\n"
            + "            <dataSource type=\"UNPOOLED\">\n"
            + "                <property name=\"driver\" value=\"${jdbc.masterWrite.driver}\"/>\n"
            + "                <property name=\"url\" value=\"${jdbc.masterWrite.url}\"/>\n"
            + "                <property name=\"username\" value=\"${jdbc.masterWrite.username}\"/>\n"
            + "                <property name=\"password\" value=\"${jdbc.masterWrite.password}\"/>\n"
            + "            </dataSource>\n"
            + "        </environment>\n"
            + "    </environments>\n"
            + "    <mappers>\n"
            + "        <mapper resource=\"mapper/usersMapper.xml\"/>\n"
            + "    </mappers>\n"
            + "</configuration>";

    @Test
    void classifiesMyBatisGlobalConfigByFileName() {
        assertTrue(XmlSqlScanDecider.isConfigurationXml(
                "WEB-INF/classes/mybatis-config.xml", MYBATIS_CONFIG_XML));
        assertFalse(XmlSqlScanDecider.isLikelySqlMapperXml(
                "WEB-INF/classes/mybatis-config.xml", MYBATIS_CONFIG_XML));
    }

    @Test
    void myBatisConfigRootElementDisqualifiesMapperEvenWithRenamedFile() {
        // 重命名后的 mybatis 配置文件：根元素 <configuration> 说明它是全局配置，
        // 即使内部 <mappers> 引用了 <mapper resource=.../> 也不算 Mapper SQL；
        // 内容提示 <configuration> 会把它归为配置文件，从而在扫描中被跳过
        assertFalse(XmlSqlScanDecider.isLikelySqlMapperXml(
                "WEB-INF/classes/db/sql-settings.xml", MYBATIS_CONFIG_XML));
        assertTrue(XmlSqlScanDecider.isConfigurationXml(
                "WEB-INF/classes/db/sql-settings.xml", MYBATIS_CONFIG_XML));
    }

    @Test
    void mappersContainerAloneIsNotAMapperElement() {
        // 旧行为会因 `<mappers>` 前缀匹配 `<mapper` 而误判为 Mapper
        String onlyMappersContainer = "<registry>\n"
                + "    <mappers>\n"
                + "        <mappers/>\n"
                + "    </mappers>\n"
                + "</registry>";
        assertFalse(XmlSqlScanDecider.isLikelySqlMapperXml("conf/registry.xml", onlyMappersContainer));
    }

    @Test
    void stillRecognizesRealMapperFiles() {
        String mapper = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<!DOCTYPE mapper PUBLIC \"-//mybatis.org//DTD Mapper 3.0//EN\" "
                + "\"http://mybatis.org/dtd/mybatis-3-mapper.dtd\">\n"
                + "<mapper namespace=\"demo.UserMapper\">\n"
                + "  <select id=\"listUsers\">select * from users order by ${sort}</select>\n"
                + "</mapper>";
        assertTrue(XmlSqlScanDecider.isLikelySqlMapperXml(
                "WEB-INF/classes/mapper/usersMapper.xml", mapper));
        assertFalse(XmlSqlScanDecider.isConfigurationXml(
                "WEB-INF/classes/mapper/usersMapper.xml", mapper));
    }

    @Test
    void htmlSelectDropdownIsNotSqlMapper() {
        String htmlLikeXml = "<page>\n"
                + "  <select id=\"city\">\n"
                + "    <option value=\"bj\">${cityName}</option>\n"
                + "  </select>\n"
                + "</page>";
        assertFalse(XmlSqlScanDecider.isLikelySqlMapperXml(
                "WEB-INF/pages/form/city-select.xml", htmlLikeXml));
    }

    @Test
    void sqlStatementTagsStillQualifyUnderMapperishPath() {
        String fragmentOnly = "<sql id=\"orderByFragment\">order by ${sort}</sql>";
        assertTrue(XmlSqlScanDecider.isLikelySqlMapperXml(
                "WEB-INF/classes/mybatis/orderBy.xml", fragmentOnly));
    }

    @Test
    void springContentHintsStillClassifiedAsConfiguration() {
        String springXml = "<beans>\n"
                + "  <bean id=\"dataSource\" class=\"org.springframework.jndi.JndiObjectFactoryBean\">\n"
                + "    <property name=\"jndiName\" value=\"${jdbc.jndiName}\"/>\n"
                + "  </bean>\n"
                + "</beans>";
        assertTrue(XmlSqlScanDecider.isConfigurationXml(
                "WEB-INF/classes/datasource.xml", springXml));
    }
}
