package com.benchmark.contactguard;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ContactController {

    private final ContactUpdateService contactUpdateService;

    public ContactController(ContactUpdateService contactUpdateService) {
        this.contactUpdateService = contactUpdateService;
    }

    @PostMapping("/contacts/update")
    public String update(@RequestBody ContactUpdateRequest request) {
        return contactUpdateService.updateContact(request.getContactId(), request.getNewValue());
    }
}
