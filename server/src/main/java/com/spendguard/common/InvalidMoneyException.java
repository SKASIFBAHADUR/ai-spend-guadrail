package com.spendguard.common;

import org.springframework.http.HttpStatus;

public class InvalidMoneyException extends ApiException {
    public InvalidMoneyException(String message) {
        super(HttpStatus.BAD_REQUEST, message);
    }
}