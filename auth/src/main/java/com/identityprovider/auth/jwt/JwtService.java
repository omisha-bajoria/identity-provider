package com.identityprovider.auth.jwt;

import com.identityprovider.core.exception.IdentityException;
import com.identityprovider.core.model.AuthToken;
import com.identityprovider.core.model.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;

import static com.identityprovider.core.exception.IdentityException.ErrorCode.TOKEN_EXPIRED;
import static com.identityprovider.core.exception.IdentityException.ErrorCode.TOKEN_INVALID;

@Service
public class JwtService {

    private static final Logger log = LoggerFactory.getLogger(JwtService.class);
    private static final String PLACEHOLDER = "PLACEHOLDER_REPLACE_ME";

    private final KeyPair keyPair;
    private final String issuer;
    private final long expirySeconds;

    public JwtService(
            @Value("${jwt.private-key}") String privateKeyConfig,
            @Value("${jwt.public-key}") String publicKeyConfig,
            @Value("${jwt.issuer}") String issuer,
            @Value("${jwt.expiry-seconds}") long expirySeconds) {
        this.issuer = issuer;
        this.expirySeconds = expirySeconds;
        this.keyPair = resolveKeyPair(privateKeyConfig, publicKeyConfig);
    }

    public AuthToken issueToken(User user) {
        UUID jti = UUID.randomUUID();
        Instant now = Instant.now();
        Instant expiresAt = now.plusSeconds(expirySeconds);

        String rawToken = Jwts.builder()
                .subject(user.id().toString())
                .id(jti.toString())
                .issuer(issuer)
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiresAt))
                .claim("username", user.username())
                .claim("roles", user.roles())
                .claim("permissions", user.permissions())
                .signWith(keyPair.getPrivate(), Jwts.SIG.RS256)
                .compact();

        return new AuthToken(jti, user.id().toString(), rawToken,
                AuthToken.TokenType.JWT_RSA, now, expiresAt, jti.toString());
    }

    public Claims parseClaims(String rawToken) {
        try {
            return Jwts.parser()
                    .verifyWith(keyPair.getPublic())
                    .build()
                    .parseSignedClaims(rawToken)
                    .getPayload();
        } catch (ExpiredJwtException e) {
            throw new IdentityException(TOKEN_EXPIRED, "Token has expired", e);
        } catch (JwtException | IllegalArgumentException e) {
            throw new IdentityException(TOKEN_INVALID, "Token is invalid: " + e.getMessage(), e);
        }
    }

    private KeyPair resolveKeyPair(String privateKeyConfig, String publicKeyConfig) {
        boolean unset = isUnset(privateKeyConfig) || isUnset(publicKeyConfig);

        if (unset) {
            log.warn("JWT_PRIVATE_KEY / JWT_PUBLIC_KEY not set - generating an EPHEMERAL RSA " +
                    "keypair for this run. Tokens will stop validating after a restart. " +
                    "Set real env vars before deploying anywhere persistent.");
            return generateEphemeralKeyPair();
        }

        try {
            PrivateKey privateKey = loadPrivateKey(privateKeyConfig);
            PublicKey publicKey = loadPublicKey(publicKeyConfig);
            return new KeyPair(publicKey, privateKey);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to load configured RSA keys: " + e.getMessage(), e);
        }
    }

    private boolean isUnset(String value) {
        return value == null || value.isBlank() || value.equals(PLACEHOLDER);
    }

    private KeyPair generateEphemeralKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("RSA algorithm unavailable on this JVM", e);
        }
    }

    private PrivateKey loadPrivateKey(String base64PemFile) throws NoSuchAlgorithmException, InvalidKeySpecException {
        byte[] keyBytes = decodePem(base64PemFile);
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(keyBytes));
    }

    private PublicKey loadPublicKey(String base64PemFile) throws NoSuchAlgorithmException, InvalidKeySpecException {
        byte[] keyBytes = decodePem(base64PemFile);
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(keyBytes));
    }

    private byte[] decodePem(String base64PemFile) {
        String pem = new String(Base64.getDecoder().decode(base64PemFile));
        String stripped = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
        return Base64.getDecoder().decode(stripped);
    }
}