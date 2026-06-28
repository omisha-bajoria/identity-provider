package com.identityprovider.persistence.repository;

import com.identityprovider.persistence.entity.UserEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface UserJpaRepository extends JpaRepository<UserEntity, UUID> {
    boolean existsByUsername(String username);
    boolean existsByEmailHash(String emailHash);
    Optional<UserEntity> findByUsername(String username);
    Optional<UserEntity> findByEmailHash(String emailHash);
}