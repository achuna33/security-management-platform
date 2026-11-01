package com.benchmark.dubbotrust;

public interface UserQueryFacade {
    String queryUserProfile(Long userId, String requestingRole);
}
