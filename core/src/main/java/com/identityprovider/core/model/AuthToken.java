package com.identityprovider.core.model;

import java.time.Instant;
import java.util.UUID;

/**
 * Represents an issued authentication token.
 *
 * Phase 1: tokenType = JWT_RSA (classic)
 * Phase 3: tokenType = JWT_MLDSA (post-quantum ML-DSA signature)
 * Phase 3: tokenType = JWT_HYBRID (RSA + ML-DSA, recommended for transition)
 */
public record AuthToken(
        UUID tokenId,
        String subject,         // user ID
        String rawToken,        // the signed JWT string
        TokenType tokenType,
        Instant issuedAt,
        Instant expiresAt,
        String sessionId        // links to Redis session entry
) {

    public enum TokenType {
        /** Standard RSA-256 signed JWT — Phase 1 default. */
        JWT_RSA,

        /** ML-DSA (Dilithium) signed JWT — Phase 3. */
        JWT_MLDSA,

        /**
         * Dual-signed: RSA signature + ML-DSA signature in separate JWT headers.
         * Recommended for enterprise transition deployments.
         */
        JWT_HYBRID
    }

    public boolean isExpired() {
        return Instant.now().isAfter(expiresAt);
    }
}
