package com.identityprovider.core.model;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Central domain entity representing a user in the identity system.
 *
 * Intentionally kept framework-free — no JPA annotations, no Spring
 * annotations. Persistence mapping lives in the `persistence` module.
 */
public record User(
        UUID id,
        String username,
        String email,

        /** bcrypt hash — never the raw password. */
        String passwordHash,

        Set<String> roles,
        Set<String> permissions,

        boolean mfaEnabled,
        String mfaTotpSecret,   // AES-256-GCM encrypted at rest

        UserStatus status,
        Instant createdAt,
        Instant updatedAt,
        Instant lastLoginAt
) {

    public enum UserStatus { ACTIVE, SUSPENDED, PENDING_VERIFICATION, DELETED }

    /** Convenience — check if the user has a specific role. */
    public boolean hasRole(String role) {
        return roles != null && roles.contains(role);
    }

    /** Convenience — check if the user has a specific permission. */
    public boolean hasPermission(String permission) {
        return permissions != null && permissions.contains(permission);
    }

    /** Builder — use instead of the all-args constructor when creating new users. */
    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private UUID id = UUID.randomUUID();
        private String username;
        private String email;
        private String passwordHash;
        private Set<String> roles = Set.of();
        private Set<String> permissions = Set.of();
        private boolean mfaEnabled = false;
        private String mfaTotpSecret;
        private UserStatus status = UserStatus.PENDING_VERIFICATION;
        private Instant createdAt = Instant.now();
        private Instant updatedAt = Instant.now();
        private Instant lastLoginAt;

        public Builder username(String username) { this.username = username; return this; }
        public Builder email(String email) { this.email = email; return this; }
        public Builder passwordHash(String passwordHash) { this.passwordHash = passwordHash; return this; }
        public Builder roles(Set<String> roles) { this.roles = roles; return this; }
        public Builder permissions(Set<String> permissions) { this.permissions = permissions; return this; }
        public Builder mfaEnabled(boolean mfaEnabled) { this.mfaEnabled = mfaEnabled; return this; }
        public Builder mfaTotpSecret(String secret) { this.mfaTotpSecret = secret; return this; }
        public Builder status(UserStatus status) { this.status = status; return this; }

        public User build() {
            return new User(id, username, email, passwordHash, roles, permissions,
                    mfaEnabled, mfaTotpSecret, status, createdAt, updatedAt, lastLoginAt);
        }
    }
}
