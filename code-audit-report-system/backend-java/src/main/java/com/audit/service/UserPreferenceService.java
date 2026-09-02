package com.audit.service;

import com.audit.dto.UserPreferenceDto;
import com.audit.model.User;
import com.audit.model.UserPreference;
import com.audit.repository.UserPreferenceRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

@Service
public class UserPreferenceService {

    @Autowired
    private UserPreferenceRepository userPreferenceRepository;

    public UserPreferenceDto getPreference(User user, String key) {
        validateKey(key);
        return userPreferenceRepository.findByUserIdAndPrefKey(user.getId(), key)
                .map(pref -> new UserPreferenceDto(pref.getPrefKey(), pref.getPrefValue()))
                .orElse(new UserPreferenceDto(key, null));
    }

    @Transactional
    public UserPreferenceDto savePreference(User user, String key, String value) {
        validateKey(key);
        if (value == null) {
            throw new IllegalArgumentException("偏好值不能为空");
        }
        if (value.length() > 65535) {
            throw new IllegalArgumentException("偏好值过长");
        }

        UserPreference preference = userPreferenceRepository
                .findByUserIdAndPrefKey(user.getId(), key)
                .orElseGet(() -> {
                    UserPreference created = new UserPreference();
                    created.setUserId(user.getId());
                    created.setPrefKey(key);
                    return created;
                });
        preference.setPrefValue(value);
        UserPreference saved = userPreferenceRepository.save(preference);
        return new UserPreferenceDto(saved.getPrefKey(), saved.getPrefValue());
    }

    private void validateKey(String key) {
        if (!StringUtils.hasText(key) || key.length() > 128) {
            throw new IllegalArgumentException("无效的偏好键");
        }
        if (!key.matches("^[a-zA-Z0-9_.-]{1,128}$")) {
            throw new IllegalArgumentException("偏好键格式不正确");
        }
    }
}
