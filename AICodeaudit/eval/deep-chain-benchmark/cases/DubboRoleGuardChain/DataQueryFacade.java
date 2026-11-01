package com.benchmark.dubboroleguard;

public interface DataQueryFacade {
    String querySensitiveData(Long dataId, String requestingRole, String callerToken);
}
