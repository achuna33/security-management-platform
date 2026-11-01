package com.benchmark.contactguard;

import org.springframework.stereotype.Service;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import javax.servlet.http.HttpServletRequest;

@Service
public class ContactUpdateService {

    private final ContactRepository contactRepository;

    public ContactUpdateService(ContactRepository contactRepository) {
        this.contactRepository = contactRepository;
    }

    public String updateContact(Long contactId, String newValue) {
        HttpServletRequest request = ((ServletRequestAttributes)
                RequestContextHolder.currentRequestAttributes()).getRequest();
        Long currentUserId = (Long) request.getSession().getAttribute("uid");
        Contact contact = contactRepository.findById(contactId);
        if (contact == null || !currentUserId.equals(contact.getOwnerId())) {
            throw new SecurityException("not owner");
        }
        contact.setValue(newValue);
        contactRepository.save(contact);
        return "{\"updated\": true}";
    }
}
