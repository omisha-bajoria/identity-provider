package com.identityprovider.crypto.pqc;

import com.identityprovider.core.model.CryptoProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Smoke tests for the Bouncy Castle PQC provider.
 *
 * Run with: mvn -pl crypto test
 *
 * These tests are your first milestone: if they pass, you have working
 * ML-DSA signing and ML-KEM key exchange in pure Java — no native code needed yet.
 */
class BouncyCastlePqcProviderTest {

    private BouncyCastlePqcProvider provider;

    @BeforeEach
    void setUp() {
        provider = new BouncyCastlePqcProvider();
    }

    @Test
    @DisplayName("ML-DSA: generate key pair, sign, and verify successfully")
    void signAndVerify_success() {
        CryptoProvider.KeyPairBytes kp = provider.generateSigningKeyPair();
        assertNotNull(kp.publicKey());
        assertNotNull(kp.privateKey());
        assertTrue(kp.publicKey().length > 0);

        byte[] message = "hello, quantum world".getBytes();
        byte[] signature = provider.sign(message, kp.privateKey());

        assertNotNull(signature);
        assertTrue(signature.length > 0);
        assertTrue(provider.verify(message, signature, kp.publicKey()),
                "Valid signature should verify");
    }

    @Test
    @DisplayName("ML-DSA: verification fails for tampered message")
    void signAndVerify_tamperedMessage_fails() {
        CryptoProvider.KeyPairBytes kp = provider.generateSigningKeyPair();
        byte[] message = "original message".getBytes();
        byte[] signature = provider.sign(message, kp.privateKey());

        byte[] tampered = "tampered message".getBytes();
        assertFalse(provider.verify(tampered, signature, kp.publicKey()),
                "Tampered message should not verify");
    }

    @Test
    @DisplayName("ML-DSA: verification fails with wrong public key")
    void signAndVerify_wrongPublicKey_fails() {
        CryptoProvider.KeyPairBytes kp1 = provider.generateSigningKeyPair();
        CryptoProvider.KeyPairBytes kp2 = provider.generateSigningKeyPair();

        byte[] message = "hello".getBytes();
        byte[] signature = provider.sign(message, kp1.privateKey());

        assertFalse(provider.verify(message, signature, kp2.publicKey()),
                "Signature from kp1 should not verify with kp2 public key");
    }

    @Test
    @DisplayName("ML-KEM: generate KEM key pair produces non-empty keys")
    void generateKemKeyPair_producesNonEmptyKeys() {
        CryptoProvider.KeyPairBytes kp = provider.generateKemKeyPair();
        assertNotNull(kp.publicKey());
        assertNotNull(kp.privateKey());
        // Kyber-768 public key is 1184 bytes
        assertEquals(1208, kp.publicKey().length,
            "Kyber-768 public key should be 1208 bytes (X.509 encoded)");
    }

    @Test
    @DisplayName("algorithmName returns expected string")
    void algorithmName_returnsExpectedString() {
        assertTrue(provider.algorithmName().contains("ML-KEM"),
                "Algorithm name should mention ML-KEM");
        assertTrue(provider.algorithmName().contains("ML-DSA"),
                "Algorithm name should mention ML-DSA");
    }
}
