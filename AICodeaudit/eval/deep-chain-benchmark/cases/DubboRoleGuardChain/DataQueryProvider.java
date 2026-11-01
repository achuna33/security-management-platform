package com.benchmark.dubboroleguard;

import org.apache.dubbo.config.annotation.DubboService;

@DubboService(interfaceClass = DataQueryFacade.class)
public class DataQueryProvider implements DataQueryFacade {

    private final DataAccessService dataAccessService;
    private final CallerRoleVerifier callerRoleVerifier;

    public DataQueryProvider(DataAccessService dataAccessService, CallerRoleVerifier callerRoleVerifier) {
        this.dataAccessService = dataAccessService;
        this.callerRoleVerifier = callerRoleVerifier;
    }

    @Override
    public String querySensitiveData(Long dataId, String requestingRole, String callerToken) {
        // Provider 侧二次校验：角色不仅看调用方声明，还要验 callerToken 签名
        if (!callerRoleVerifier.verify(callerToken, requestingRole)) {
            throw new SecurityException("role not verified");
        }
        return dataAccessService.loadData(dataId);
    }
}
