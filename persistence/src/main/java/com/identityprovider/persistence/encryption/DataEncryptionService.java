package com.identityprovider.persistence.encryption;

import com.identityprovider.core.exception.IdentityException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * Transparent column encryption using AES-256-GCM.
 *
 * Used to encrypt sensitive database columns before they reach PostgreSQL:
 *   - user.mfaTotpSecret
 *   - user.email (optional — increases query difficulty, disable if you need DB-side filtering)
 *   - permission policy blobs
 *   - audit log entries (after signing)
 *
 * Encryption format (base64-encoded):
 *   [ 12 bytes IV ][ 16 bytes GCM auth tag ][ N bytes ciphertext ]
 *
 * The IV is randomly generated per encryption call — never reuse an IV with
 * the same key for AES-GCM. The 96-bit (12-byte) IV is the NIST recommendation.
 *
 * Key management:
 *   Phase 1: key loaded from application.properties (base64-encoded 32-byte key)
 *   Phase 4: key wrapped by the PQC KEM; loaded from cloud KMS at startup
 *
 * IMPORTANT: rotating the DEK (data encryption key) requires re-encrypting all
 * existing rows. Plan for this before Phase 4 — add a key_version column.
 */
@Service
public class DataEncryptionService {

    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int IV_LENGTH_BYTES = 12;
    private static final int TAG_LENGTH_BITS = 128;

    private final SecretKey dataEncryptionKey;
    private final SecureRandom secureRandom = new SecureRandom();

    /**
     * @param base64Key 32-byte AES-256 key, base64-encoded.
     *                  Generate with: openssl rand -base64 32
     *                  Store in: ENCRYPTION_DEK env var (never commit to git)
     */
    public DataEncryptionService(@Value("${encryption.dek}") String base64Key) {
        byte[] keyBytes = Base64.getDecoder().decode(base64Key);
        if (keyBytes.length != 32) {
            throw new IllegalArgumentException(
                    "encryption.dek must be a 32-byte (256-bit) key encoded as base64. " +
                    "Generate one with: openssl rand -base64 32");
        }
        this.dataEncryptionKey = new SecretKeySpec(keyBytes, "AES");
    }

    /**
     * Encrypt a plaintext string. Returns a base64-encoded ciphertext blob
     * that can be stored safely in a VARCHAR column.
     */
    public String encrypt(String plaintext) {
        if (plaintext == null) return null;
        try {
            byte[] iv = new byte[IV_LENGTH_BYTES];
            secureRandom.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE, dataEncryptionKey, new GCMParameterSpec(TAG_LENGTH_BITS, iv));

            byte[] ciphertext = cipher.doFinal(plaintext.getBytes());

            // Prepend IV to ciphertext: [IV][ciphertext+tag]
            byte[] combined = new byte[IV_LENGTH_BYTES + ciphertext.length];
            System.arraycopy(iv, 0, combined, 0, IV_LENGTH_BYTES);
            System.arraycopy(ciphertext, 0, combined, IV_LENGTH_BYTES, ciphertext.length);

            return Base64.getEncoder().encodeToString(combined);
        } catch (Exception e) {
            throw new IdentityException(IdentityException.ErrorCode.ENCRYPTION_FAILED,
                    "AES-256-GCM encryption failed", e);
        }
    }

    /**
     * Decrypt a base64-encoded ciphertext blob produced by {@link #encrypt}.
     */
    public String decrypt(String base64Ciphertext) {
        if (base64Ciphertext == null) return null;
        try {
            byte[] combined = Base64.getDecoder().decode(base64Ciphertext);
            byte[] iv = Arrays.copyOfRange(combined, 0, IV_LENGTH_BYTES);
            byte[] ciphertext = Arrays.copyOfRange(combined, IV_LENGTH_BYTES, combined.length);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, dataEncryptionKey, new GCMParameterSpec(TAG_LENGTH_BITS, iv));

            return new String(cipher.doFinal(ciphertext));
        } catch (Exception e) {
            throw new IdentityException(IdentityException.ErrorCode.DECRYPTION_FAILED,
                    "AES-256-GCM decryption failed — wrong key or tampered data", e);
        }
    }
}
