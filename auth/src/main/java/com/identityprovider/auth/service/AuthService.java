package com.identityprovider.auth.service;

import com.identityprovider.auth.jwt.JwtService;
import com.identityprovider.core.exception.IdentityException;
import com.identityprovider.core.model.AuthToken;
import com.identityprovider.core.model.User;
import com.identityprovider.persistence.repository.UserRepository;
import io.jsonwebtoken.Claims;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.Set;
import java.util.UUID;

import static com.identityprovider.core.exception.IdentityException.ErrorCode.*;

@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);
    private static final String SESSION_KEY_PREFIX = "session:";

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final StringRedisTemplate redisTemplate;

    public AuthService(UserRepository userRepository,
                        PasswordEncoder passwordEncoder,
                        JwtService jwtService,
                        StringRedisTemplate redisTemplate) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.redisTemplate = redisTemplate;
    }

    public User register(String username, String email, String rawPassword) {
        if (userRepository.existsByUsername(username)) {
            throw new IdentityException(USER_ALREADY_EXISTS, "Username already taken: " + username);
        }
        if (userRepository.existsByEmail(email)) {
            throw new IdentityException(USER_ALREADY_EXISTS, "Email already registered");
        }

        String hashedPassword = passwordEncoder.encode(rawPassword);

        User newUser = User.builder()
                .username(username)
                .email(email)
                .passwordHash(hashedPassword)
                .roles(Set.of("USER"))
                .permissions(Set.of())
                .status(User.UserStatus.PENDING_VERIFICATION)
                .build();

        User savedUser = userRepository.save(newUser);
        log.info("Verification email would be sent to {} for user {}", email, savedUser.id());
        return savedUser;
    }

    public AuthToken login(String username, String rawPassword) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new IdentityException(INVALID_CREDENTIALS, "Invalid username or password"));

        if (!passwordEncoder.matches(rawPassword, user.passwordHash())) {
            throw new IdentityException(INVALID_CREDENTIALS, "Invalid username or password");
        }

        switch (user.status()) {
            case ACTIVE -> { /* proceed */ }
            case PENDING_VERIFICATION ->
                    throw new IdentityException(ACCOUNT_NOT_VERIFIED, "Account email has not been verified yet");
            case SUSPENDED ->
                    throw new IdentityException(ACCOUNT_LOCKED, "Account is suspended");
            case DELETED ->
                    throw new IdentityException(INVALID_CREDENTIALS, "Invalid username or password");
        }

        AuthToken token = jwtService.issueToken(user);

        redisTemplate.opsForValue().set(
                SESSION_KEY_PREFIX + token.tokenId(),
                user.id().toString(),
                Duration.between(Instant.now(), token.expiresAt())
        );

        User withLastLogin = new User(
                user.id(), user.username(), user.email(), user.passwordHash(),
                user.roles(), user.permissions(), user.mfaEnabled(), user.mfaTotpSecret(),
                user.status(), user.createdAt(), user.updatedAt(), Instant.now()
        );
        userRepository.save(withLastLogin);

        return token;
    }

    public AuthToken validate(String rawToken) {
        Claims claims = jwtService.parseClaims(rawToken);
        String jti = claims.getId();

        Boolean sessionExists = redisTemplate.hasKey(SESSION_KEY_PREFIX + jti);
        if (sessionExists == null || !sessionExists) {
            throw new IdentityException(TOKEN_INVALID, "Session not found — token may have been logged out");
        }

        return new AuthToken(
                UUID.fromString(jti),
                claims.getSubject(),
                rawToken,
                AuthToken.TokenType.JWT_RSA,
                claims.getIssuedAt().toInstant(),
                claims.getExpiration().toInstant(),
                jti
        );
    }

    public void logout(String rawToken) {
        try {
            Claims claims = jwtService.parseClaims(rawToken);
            redisTemplate.delete(SESSION_KEY_PREFIX + claims.getId());
        } catch (IdentityException e) {
            if (e.getErrorCode() == TOKEN_EXPIRED) {
                return;
            }
            throw e;
        }
    }
}