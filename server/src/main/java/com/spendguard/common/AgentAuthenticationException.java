package com.spendguard.common;

import org.springframework.http.HttpStatus;

public class AgentAuthenticationException extends ApiException {
    public AgentAuthenticationException(String message) {
        super(HttpStatus.UNAUTHORIZED, message);
    }
}