package com.identityprovider.crypto.pqc;

import com.identityprovider.core.exception.IdentityException;
import com.identityprovider.core.model.CryptoProvider;
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec;
import org.bouncycastle.pqc.jcajce.spec.DilithiumParameterSpec;
import org.springframework.stereotype.Component;

import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * Pure-Java PQC implementation using Bouncy Castle.
 *
 * Algorithms used:
 *   Signing  : ML-DSA (Dilithium3) — NIST FIPS 204
 *   KEM      : ML-KEM (Kyber-768)  — NIST FIPS 203
 *
 * Use this in Phase 1 and 3a. In Phase 3b you'll add NativePqcProvider
 * backed by liboqs via the FFM API for production throughput.
 *
 * Note on security levels:
 *   Kyber-768 / Dilithium3 = NIST security level 3 (roughly AES-192 equivalent).
 *   Use Kyber-1024 / Dilithium5 for highest-assurance deployments.
 */
@Component("bouncyCastlePqcProvider")
public class BouncyCastlePqcProvider implements CryptoProvider {

    private static final String KEM_ALGORITHM = "KYBER768";
    private static final String SIG_ALGORITHM = "DILITHIUM3";
    private static final String PROVIDER_NAME = "BCPQC";

    static {
        // Register Bouncy Castle PQC provider with the JCA security framework.
        // This must happen before any PQC key generation or signing operations.
        if (Security.getProvider(PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastlePQCProvider());
        }
    }

    // -------------------------------------------------------------------------
    // Key generation
    // -------------------------------------------------------------------------

    @Override
    public KeyPairBytes generateSigningKeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(SIG_ALGORITHM, PROVIDER_NAME);
            kpg.initialize(DilithiumParameterSpec.dilithium3, new SecureRandom());
            KeyPair kp = kpg.generateKeyPair();
            return new KeyPairBytes(
                    kp.getPublic().getEncoded(),
                    kp.getPrivate().getEncoded()
            );
        } catch (NoSuchAlgorithmException | NoSuchProviderException | InvalidAlgorithmParameterException e) {
            throw new IdentityException(
                    IdentityException.ErrorCode.KEY_GENERATION_FAILED,
                    "ML-DSA key generation failed: " + e.getMessage(), e
            );
        }
    }

    @Override
    public KeyPairBytes generateKemKeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(KEM_ALGORITHM, PROVIDER_NAME);
            kpg.initialize(KyberParameterSpec.kyber768, new SecureRandom());
            KeyPair kp = kpg.generateKeyPair();
            return new KeyPairBytes(
                    kp.getPublic().getEncoded(),
                    kp.getPrivate().getEncoded()
            );
        } catch (NoSuchAlgorithmException | NoSuchProviderException | InvalidAlgorithmParameterException e) {
            throw new IdentityException(
                    IdentityException.ErrorCode.KEY_GENERATION_FAILED,
                    "ML-KEM key generation failed: " + e.getMessage(), e
            );
        }
    }

    // -------------------------------------------------------------------------
    // Signing / Verification
    // -------------------------------------------------------------------------

    @Override
    public byte[] sign(byte[] message, byte[] privateKeyBytes) {
        try {
            PrivateKey privateKey = decodePrivateKey(privateKeyBytes, SIG_ALGORITHM);
            Signature signer = Signature.getInstance(SIG_ALGORITHM, PROVIDER_NAME);
            signer.initSign(privateKey, new SecureRandom());
            signer.update(message);
            return signer.sign();
        } catch (Exception e) {
            throw new IdentityException(
                    IdentityException.ErrorCode.SIGNING_FAILED,
                    "ML-DSA signing failed: " + e.getMessage(), e
            );
        }
    }

    @Override
    public boolean verify(byte[] message, byte[] signature, byte[] publicKeyBytes) {
        try {
            PublicKey publicKey = decodePublicKey(publicKeyBytes, SIG_ALGORITHM);
            Signature verifier = Signature.getInstance(SIG_ALGORITHM, PROVIDER_NAME);
            verifier.initVerify(publicKey);
            verifier.update(message);
            return verifier.verify(signature);
        } catch (Exception e) {
            throw new IdentityException(
                    IdentityException.ErrorCode.VERIFICATION_FAILED,
                    "ML-DSA verification failed: " + e.getMessage(), e
            );
        }
    }

    // -------------------------------------------------------------------------
    // Key Encapsulation Mechanism (ML-KEM / Kyber)
    // -------------------------------------------------------------------------

    /**
     * Encapsulate: generate a random shared secret and encrypt it for the recipient.
     *
     * In Kyber/ML-KEM the "encapsulation" API is:
     *   KeyGenerator.getInstance("KyberKEMGenerator") → produces ciphertext + shared secret
     *
     * TODO Phase 3b: replace this with a native liboqs call via FFM for ~10x throughput.
     */
    @Override
    public EncapsulationResult encapsulate(byte[] recipientPublicKeyBytes) {
        try {
            PublicKey recipientPublicKey = decodePublicKey(recipientPublicKeyBytes, KEM_ALGORITHM);

            // Bouncy Castle KEM encapsulation via KeyAgreement
            javax.crypto.KeyAgreement kemAgreement = javax.crypto.KeyAgreement.getInstance(
                    "KyberKEMGenerator", PROVIDER_NAME);
            kemAgreement.init(recipientPublicKey, new SecureRandom());

            // The "doPhase" call for Kyber produces the encapsulated key material.
            // Bouncy Castle encodes both ciphertext and shared secret in the key material.
            // We split them using the known Kyber-768 ciphertext length (1088 bytes).
            byte[] keyMaterial = kemAgreement.generateSecret();
            int ciphertextLen = 1088; // Kyber-768 ciphertext size
            byte[] ciphertext = new byte[ciphertextLen];
            byte[] sharedSecret = new byte[keyMaterial.length - ciphertextLen];
            System.arraycopy(keyMaterial, 0, ciphertext, 0, ciphertextLen);
            System.arraycopy(keyMaterial, ciphertextLen, sharedSecret, 0, sharedSecret.length);

            return new EncapsulationResult(ciphertext, sharedSecret);
        } catch (Exception e) {
            throw new IdentityException(
                    IdentityException.ErrorCode.ENCAPSULATION_FAILED,
                    "ML-KEM encapsulation failed: " + e.getMessage(), e
            );
        }
    }

    @Override
    public byte[] decapsulate(byte[] ciphertext, byte[] privateKeyBytes) {
        try {
            PrivateKey privateKey = decodePrivateKey(privateKeyBytes, KEM_ALGORITHM);
            javax.crypto.KeyAgreement kemAgreement = javax.crypto.KeyAgreement.getInstance(
                    "KyberKEMExtractor", PROVIDER_NAME);
            kemAgreement.init(privateKey);

            // Feed ciphertext as key material — Bouncy Castle's KEM extractor API
            PublicKey ctPublicKey = decodePublicKey(ciphertext, KEM_ALGORITHM);
            kemAgreement.doPhase(ctPublicKey, true);
            return kemAgreement.generateSecret();
        } catch (Exception e) {
            throw new IdentityException(
                    IdentityException.ErrorCode.ENCAPSULATION_FAILED,
                    "ML-KEM decapsulation failed: " + e.getMessage(), e
            );
        }
    }

    @Override
    public String algorithmName() {
        return "BC-ML-KEM-768+ML-DSA-3";
    }

    // -------------------------------------------------------------------------
    // Private helpers
    // -------------------------------------------------------------------------

    private PublicKey decodePublicKey(byte[] encoded, String algorithm)
            throws NoSuchAlgorithmException, NoSuchProviderException, java.security.spec.InvalidKeySpecException {
        KeyFactory kf = KeyFactory.getInstance(algorithm, PROVIDER_NAME);
        return kf.generatePublic(new X509EncodedKeySpec(encoded));
    }

    private PrivateKey decodePrivateKey(byte[] encoded, String algorithm)
            throws NoSuchAlgorithmException, NoSuchProviderException, java.security.spec.InvalidKeySpecException {
        KeyFactory kf = KeyFactory.getInstance(algorithm, PROVIDER_NAME);
        return kf.generatePrivate(new PKCS8EncodedKeySpec(encoded));
    }
}
