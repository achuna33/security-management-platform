package com.audit.repository;

import com.audit.model.HostAsset;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface HostAssetRepository extends JpaRepository<HostAsset, Long> {
    java.util.List<HostAsset> findAllByOrderByIdDesc();

    Optional<HostAsset> findFirstByMainIpOrderByIdAsc(String mainIp);

    List<HostAsset> findAllByMainIpOrderByIdAsc(String mainIp);

    Optional<HostAsset> findFirstByMainIpAndSubSystemNameOrderByIdAsc(String mainIp, String subSystemName);

    Optional<HostAsset> findFirstByNameOrderByIdAsc(String name);
}
