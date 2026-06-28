package com.identityprovider.persistence.repository;

import com.identityprovider.core.model.User;
import com.identityprovider.persistence.encryption.DataEncryptionService;
import com.identityprovider.persistence.entity.UserEntity;
import org.springframework.stereotype.Repository;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

@Repository
public class UserRepositoryImpl implements UserRepository {

    private final UserJpaRepository jpaRepository;
    private final DataEncryptionService encryptionService;

    public UserRepositoryImpl(UserJpaRepository jpaRepository, DataEncryptionService encryptionService) {
        this.jpaRepository = jpaRepository;
        this.encryptionService = encryptionService;
    }

    @Override
    public User save(User user) {
        UserEntity entity = toEntity(user);
        UserEntity saved = jpaRepository.save(entity);
        return toDomain(saved);
    }

    @Override
    public Optional<User> findById(UUID id) {
        return jpaRepository.findById(id).map(this::toDomain);
    }

    @Override
    public Optional<User> findByUsername(String username) {
        return jpaRepository.findByUsername(username).map(this::toDomain);
    }

    @Override
    public Optional<User> findByEmail(String email) {
        return jpaRepository.findByEmailHash(hashEmail(email)).map(this::toDomain);
    }

    @Override
    public boolean existsByUsername(String username) {
        return jpaRepository.existsByUsername(username);
    }

    @Override
    public boolean existsByEmail(String email) {
        return jpaRepository.existsByEmailHash(hashEmail(email));
    }

    private UserEntity toEntity(User user) {
        return new UserEntity(
                user.id(),
                user.username(),
                encryptionService.encrypt(user.email()),
                hashEmail(user.email()),
                user.passwordHash(),
                List.copyOf(user.roles()),
                List.copyOf(user.permissions()),
                user.mfaEnabled(),
                user.mfaTotpSecret() == null ? null : encryptionService.encrypt(user.mfaTotpSecret()),
                user.status().name(),
                1,
                user.createdAt(),
                Instant.now(),
                user.lastLoginAt()
        );
    }

    private User toDomain(UserEntity entity) {
        return new User(
                entity.getId(),
                entity.getUsername(),
                encryptionService.decrypt(entity.getEmailEncrypted()),
                entity.getPasswordHash(),
                entity.getRoles() == null ? Set.of() : Set.copyOf(entity.getRoles()),
                entity.getPermissions() == null ? Set.of() : Set.copyOf(entity.getPermissions()),
                entity.isMfaEnabled(),
                entity.getMfaTotpSecret() == null ? null : encryptionService.decrypt(entity.getMfaTotpSecret()),
                User.UserStatus.valueOf(entity.getStatus()),
                entity.getCreatedAt(),
                entity.getUpdatedAt(),
                entity.getLastLoginAt()
        );
    }

    private String hashEmail(String email) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(email.toLowerCase().getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}