package com.audit.exception;

public class RegistrationDisabledException extends RuntimeException {

    public RegistrationDisabledException() {
        super("Public registration is disabled");
    }
}
