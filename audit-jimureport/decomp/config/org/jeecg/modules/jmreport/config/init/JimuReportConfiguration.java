/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  jakarta.servlet.Filter
 *  lombok.Generated
 *  org.jetbrains.annotations.Nullable
 *  org.slf4j.Logger
 *  org.slf4j.LoggerFactory
 *  org.springframework.beans.factory.InitializingBean
 *  org.springframework.beans.factory.annotation.Autowired
 *  org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean
 *  org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
 *  org.springframework.boot.web.servlet.FilterRegistrationBean
 *  org.springframework.context.annotation.Bean
 *  org.springframework.context.annotation.ComponentScan
 *  org.springframework.context.annotation.Configuration
 *  org.springframework.context.annotation.PropertySource
 *  org.springframework.http.CacheControl
 *  org.springframework.scheduling.TaskScheduler
 *  org.springframework.scheduling.concurrent.ThreadPoolTaskScheduler
 *  org.springframework.web.servlet.HandlerInterceptor
 *  org.springframework.web.servlet.config.annotation.InterceptorRegistry
 *  org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry
 *  org.springframework.web.servlet.config.annotation.WebMvcConfigurer
 */
package org.jeecg.modules.jmreport.config.init;

import jakarta.servlet.Filter;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import lombok.Generated;
import org.jeecg.modules.jmreport.common.a.a;
import org.jeecg.modules.jmreport.common.expetion.JimuAlertException;
import org.jeecg.modules.jmreport.common.interceptor.JimuReportSignatureInterceptor;
import org.jeecg.modules.jmreport.common.util.JimuI18nUtils;
import org.jeecg.modules.jmreport.config.firewall.interceptor.JimuReportTokenInterceptor;
import org.jeecg.modules.jmreport.config.firewall.interceptor.handlers.JmIPermissionsVerifyHandler;
import org.jeecg.modules.jmreport.config.init.LogoPrinter;
import org.jeecg.modules.jmreport.config.locale.JimuLocaleInterceptor;
import org.jeecg.modules.jmreport.config.locale.JimuLocaleResolver;
import org.jeecg.modules.jmreport.config.oss.JmReportUploadConfig;
import org.jeecg.modules.jmreport.desreport.render.echarts.IJimuEchartsRender;
import org.jeecg.modules.jmreport.desreport.render.echarts.model.JimuEchartsRenderParams;
import org.jeecg.modules.jmreport.desreport.service.IJmreportNoSqlService;
import org.jeecg.modules.jmreport.dyndb.vo.JmreportDynamicDataSourceVo;
import org.jetbrains.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.PropertySource;
import org.springframework.http.CacheControl;
import org.springframework.scheduling.TaskScheduler;
import org.springframework.scheduling.concurrent.ThreadPoolTaskScheduler;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration(value="jimuReportConfiguration")
@PropertySource(value={"classpath:config/default-config.properties"})
@ComponentScan(basePackages={"org.jeecg.modules.jmreport", "org.jeecg.modules.drag"})
public class JimuReportConfiguration
implements InitializingBean,
WebMvcConfigurer {
    @Generated
    private static final Logger log = LoggerFactory.getLogger(JimuReportConfiguration.class);
    @Autowired
    private JmReportUploadConfig jmReportUploadConfig;

    @Bean(value={"jmPermissionsVerifyHandler"})
    JmIPermissionsVerifyHandler jmPermissionsVerifyHandler() {
        return new JmIPermissionsVerifyHandler();
    }

    @Bean
    public JimuReportTokenInterceptor jimuReportInterceptor() {
        return new JimuReportTokenInterceptor();
    }

    @Bean
    public JimuReportSignatureInterceptor jmSignatureInterceptor() {
        return new JimuReportSignatureInterceptor();
    }

    @Bean
    public Filter jmFilter() {
        LogoPrinter.print();
        return new a();
    }

    public void addInterceptors(InterceptorRegistry registry) {
        String[] excludes = new String[]{"/*.js", "/*.css", "/*.svg", "/*.pdf", "/*.jpg", "/*.png", "/*.ico", "/*.html", "/html/**", "/js/**", "/css/**", "/images/**"};
        registry.addInterceptor((HandlerInterceptor)this.jimuReportInterceptor()).excludePathPatterns(excludes).addPathPatterns(new String[]{"/jmreport/**", "/drag/**"});
        registry.addInterceptor((HandlerInterceptor)this.jmSignatureInterceptor()).addPathPatterns(new String[]{"/jmreport/queryFieldBySql", "/jmreport/loadTableData", "/jmreport/dictCodeSearch", "/jmreport/testConnection", "/jmreport/executeSelectApi", "/jmreport/download/image"});
        try {
            registry.addInterceptor((HandlerInterceptor)this.jimuLocaleInterceptor());
        }
        catch (Exception exception) {
            // empty catch block
        }
    }

    @Bean
    public FilterRegistrationBean jmFilterRegistration() {
        FilterRegistrationBean registration = new FilterRegistrationBean();
        registration.setFilter(this.jmFilter());
        registration.setName("jmFilter");
        registration.addUrlPatterns(new String[]{"/jmreport/queryFieldBySql", "/jmreport/loadTableData", "/jmreport/show", "/jmreport/exportPdfStream", "/jmreport/exportAllExcelStream", "/jmreport/qurestSql", "/jmreport/map/queryMapByCode", "/jmreport/qurestApi", "/jmreport/getCharData", "/jmreport/testConnection", "/jmreport/save", "/jmreport/form/submit", "/jmreport/getQueryInfo"});
        return registration;
    }

    public void afterPropertiesSet() throws Exception {
    }

    public void addResourceHandlers(ResourceHandlerRegistry registry) {
        registry.addResourceHandler(new String[]{"/jmreport/desreport_/**"}).addResourceLocations(new String[]{"classpath:/static/jmreport/desreport_/"}).setCacheControl(CacheControl.maxAge((long)30L, (TimeUnit)TimeUnit.DAYS));
        registry.addResourceHandler(new String[]{"/jmreport/img/**"}).addResourceLocations(new String[]{"file:" + this.jmReportUploadConfig.getPath().getUpload() + "//"}).setCacheControl(CacheControl.maxAge((long)10L, (TimeUnit)TimeUnit.DAYS));
    }

    @Bean(name={"jmTaskScheduler"})
    protected TaskScheduler jmTaskScheduler() {
        ThreadPoolTaskScheduler scheduler = new ThreadPoolTaskScheduler();
        scheduler.setPoolSize(8);
        scheduler.setThreadNamePrefix("scheduled-thread-jm-");
        return scheduler;
    }

    @Bean(name={"jmreportNoSqlServiceImpl"})
    @ConditionalOnMissingBean(value={IJmreportNoSqlService.class})
    public IJmreportNoSqlService defaultJmreportNoSqlService() {
        return new IJmreportNoSqlService(){

            @Override
            public List<Map<String, Object>> findList(String sql, String dbKey) {
                throw new JimuAlertException("\u4e0d\u652f\u6301\u7684\u67e5\u8be2\uff0c\u8bf7\u5148\u4f9d\u8d56NoSQL\u6269\u5c55\u6a21\u5757!");
            }

            @Override
            public Boolean testConnection(JmreportDynamicDataSourceVo dbSource) {
                throw new JimuAlertException("\u4e0d\u652f\u6301\u7684\u67e5\u8be2\uff0c\u8bf7\u5148\u4f9d\u8d56NoSQL\u6269\u5c55\u6a21\u5757!");
            }

            @Override
            public List<Map<String, Object>> findListByCalcite(String dbKey, String sql, Map<String, Object> param) {
                throw new JimuAlertException("\u4e0d\u652f\u6301\u7684\u67e5\u8be2\uff0c\u8bf7\u5148\u4f9d\u8d56NoSQL\u6269\u5c55\u6a21\u5757!");
            }

            @Override
            public Object findOneByCalcite(String dbKey, String sql, Map<String, Object> param) {
                throw new JimuAlertException("\u4e0d\u652f\u6301\u7684\u67e5\u8be2\uff0c\u8bf7\u5148\u4f9d\u8d56NoSQL\u6269\u5c55\u6a21\u5757!");
            }
        };
    }

    @Bean(name={"jimuI18nUtils"})
    @ConditionalOnProperty(name={"jeecg.jmreport.i18n.enable"}, havingValue="true", matchIfMissing=false)
    public JimuI18nUtils jimuI18nUtils() {
        return new JimuI18nUtils();
    }

    @Bean(name={"jimuLocaleInterceptor"})
    @ConditionalOnProperty(name={"jeecg.jmreport.i18n.enable"}, havingValue="true", matchIfMissing=false)
    public JimuLocaleInterceptor jimuLocaleInterceptor() {
        return new JimuLocaleInterceptor(new JimuLocaleResolver());
    }

    @Bean(name={"jimuEchartsRender"})
    @ConditionalOnMissingBean(value={IJimuEchartsRender.class})
    public IJimuEchartsRender defaultIJimuEchartsRender() {
        return new IJimuEchartsRender(){

            @Override
            @Nullable
            public String render(JimuEchartsRenderParams params) {
                log.warn("\u76ee\u524d\u4e0d\u652f\u6301\u540e\u7aef\u6e32\u67d3Echarts\u56fe\u8868\uff0c\u8bf7\u4f9d\u8d56\u56fe\u8868\u6e32\u67d3\u6269\u5c55\u6a21\u5757(org.jeecgframework.jimureport:jimureport-echarts-starter)\u3002");
                return null;
            }
        };
    }
}
