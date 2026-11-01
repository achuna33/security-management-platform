package com.benchmark.dubbotrust;

import org.apache.dubbo.config.annotation.DubboService;

@DubboService(interfaceClass = UserQueryFacade.class)
public class UserQueryProvider implements UserQueryFacade {

    private final UserProfileService userProfileService;

    public UserQueryProvider(UserProfileService userProfileService) {
        this.userProfileService = userProfileService;
    }

    @Override
    public String queryUserProfile(Long userId, String requestingRole) {
        // requestingRole 由调用方传入（网络侧可控）——Provider 不做二次校验
        return userProfileService.getProfile(userId, requestingRole);
    }
}
