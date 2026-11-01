package com.benchmark.dubbotrust;

import java.util.HashMap;
import java.util.Map;

public class UserProfileService {

    private final ProfileDao profileDao;

    public UserProfileService(ProfileDao profileDao) {
        this.profileDao = profileDao;
    }

    public String getProfile(Long userId, String role) {
        if ("admin".equals(role)) {
            return profileDao.loadFullProfile(userId);
        }
        return profileDao.loadPublicProfile(userId);
    }
}
