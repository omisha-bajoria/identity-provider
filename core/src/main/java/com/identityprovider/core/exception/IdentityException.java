package com.identityprovider.core.exception;

/**
 * Base exception for the identity provider domain.
 * All domain-level errors extend this — HTTP mapping lives in the API layer.
 */
public class IdentityException extends RuntimeException {

    private final ErrorCode errorCode;

    public IdentityException(ErrorCode errorCode, String message) {
        super(message);
        this.errorCode = errorCode;
    }

    public IdentityException(ErrorCode errorCode, String message, Throwable cause) {
        super(message, cause);
        this.errorCode = errorCode;
    }

    public ErrorCode getErrorCode() {
        return errorCode;
    }

    public enum ErrorCode {
        // Auth errors
        INVALID_CREDENTIALS,
        ACCOUNT_LOCKED,
        ACCOUNT_NOT_VERIFIED,
        TOKEN_EXPIRED,
        TOKEN_INVALID,
        MFA_REQUIRED,
        MFA_INVALID,

        // Crypto errors
        KEY_GENERATION_FAILED,
        SIGNING_FAILED,
        VERIFICATION_FAILED,
        ENCAPSULATION_FAILED,
        FFM_NATIVE_ERROR,

        // Permission errors
        PERMISSION_DENIED,
        POLICY_SYNC_FAILED,

        // Data errors
        USER_NOT_FOUND,
        USER_ALREADY_EXISTS,
        ENCRYPTION_FAILED,
        DECRYPTION_FAILED
    }
}
