package com.identityprovider.crypto.hybrid;

import com.identityprovider.core.model.CryptoProvider;
import org.springframework.beans.factory.annotation.Qualifier;
// import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * Hybrid cryptography provider: combines a classical provider (RSA) with a
 * post-quantum provider (ML-KEM / ML-DSA) for transition-period deployments.
 *
 * Why hybrid?
 * -----------
 * NIST recommends "harvest now, decrypt later" protection: even if a message
 * is captured today and a quantum computer breaks RSA in 10 years, it cannot
 * decrypt the session key if it was also protected by ML-KEM. The combined
 * shared secret is only breakable if BOTH algorithms are broken simultaneously.
 *
 * Key combination strategy (HKDF-based XOR):
 *   combinedSecret = HMAC-SHA256(classicalSecret, pqcSecret)
 * This is the approach used by Signal, TLS 1.3 hybrid drafts, and NIST guidance.
 *
 * For signing, hybrid mode means: BOTH signatures are attached, and the
 * verifier accepts the token only if both are valid.
 */
// @Component("hybridCryptoProvider")
public class HybridCryptoProvider implements CryptoProvider {

    private final CryptoProvider classical;   // RSA provider (Phase 1)
    private final CryptoProvider pqc;         // Bouncy Castle PQC (Phase 3a) or Native (Phase 3b)

    public HybridCryptoProvider(
            @Qualifier("rsaCryptoProvider") CryptoProvider classical,
            @Qualifier("bouncyCastlePqcProvider") CryptoProvider pqc) {
        this.classical = classical;
        this.pqc = pqc;
    }

    // -------------------------------------------------------------------------
    // Key generation — generate a pair from EACH provider
    // -------------------------------------------------------------------------

    @Override
    public KeyPairBytes generateSigningKeyPair() {
        // Return PQC keys as primary; RSA keys will be generated separately
        // and stored alongside them in the key management store.
        return pqc.generateSigningKeyPair();
    }

    @Override
    public KeyPairBytes generateKemKeyPair() {
        return pqc.generateKemKeyPair();
    }

    // -------------------------------------------------------------------------
    // Signing — sign with both algorithms, concatenate signatures
    // -------------------------------------------------------------------------

    /**
     * Produces a combined signature: [4-byte classicalLen][classicalSig][pqcSig]
     * This encoding allows the verifier to split them without knowing lengths ahead of time.
     */
    @Override
    public byte[] sign(byte[] message, byte[] privateKey) {
        byte[] classicalSig = classical.sign(message, privateKey);
        byte[] pqcSig = pqc.sign(message, privateKey);

        byte[] combined = new byte[4 + classicalSig.length + pqcSig.length];
        combined[0] = (byte) (classicalSig.length >> 24);
        combined[1] = (byte) (classicalSig.length >> 16);
        combined[2] = (byte) (classicalSig.length >> 8);
        combined[3] = (byte) classicalSig.length;
        System.arraycopy(classicalSig, 0, combined, 4, classicalSig.length);
        System.arraycopy(pqcSig, 0, combined, 4 + classicalSig.length, pqcSig.length);
        return combined;
    }

    /** Both signatures must be valid. Rejects if either fails. */
    @Override
    public boolean verify(byte[] message, byte[] combinedSignature, byte[] publicKey) {
        int classicalLen = ((combinedSignature[0] & 0xFF) << 24)
                | ((combinedSignature[1] & 0xFF) << 16)
                | ((combinedSignature[2] & 0xFF) << 8)
                | (combinedSignature[3] & 0xFF);

        byte[] classicalSig = Arrays.copyOfRange(combinedSignature, 4, 4 + classicalLen);
        byte[] pqcSig = Arrays.copyOfRange(combinedSignature, 4 + classicalLen, combinedSignature.length);

        return classical.verify(message, classicalSig, publicKey)
                && pqc.verify(message, pqcSig, publicKey);
    }

    // -------------------------------------------------------------------------
    // KEM — encapsulate with both, combine shared secrets via HKDF
    // -------------------------------------------------------------------------

    @Override
    public EncapsulationResult encapsulate(byte[] recipientPublicKey) {
        EncapsulationResult classicalResult = classical.encapsulate(recipientPublicKey);
        EncapsulationResult pqcResult = pqc.encapsulate(recipientPublicKey);

        byte[] combinedSecret = combineSecrets(classicalResult.sharedSecret(), pqcResult.sharedSecret());

        // Encode both ciphertexts together: [4-byte classicalCtLen][classicalCt][pqcCt]
        byte[] ct1 = classicalResult.ciphertext();
        byte[] ct2 = pqcResult.ciphertext();
        byte[] combinedCt = new byte[4 + ct1.length + ct2.length];
        combinedCt[0] = (byte) (ct1.length >> 24);
        combinedCt[1] = (byte) (ct1.length >> 16);
        combinedCt[2] = (byte) (ct1.length >> 8);
        combinedCt[3] = (byte) ct1.length;
        System.arraycopy(ct1, 0, combinedCt, 4, ct1.length);
        System.arraycopy(ct2, 0, combinedCt, 4 + ct1.length, ct2.length);

        return new EncapsulationResult(combinedCt, combinedSecret);
    }

    @Override
    public byte[] decapsulate(byte[] combinedCiphertext, byte[] privateKey) {
        int ct1Len = ((combinedCiphertext[0] & 0xFF) << 24)
                | ((combinedCiphertext[1] & 0xFF) << 16)
                | ((combinedCiphertext[2] & 0xFF) << 8)
                | (combinedCiphertext[3] & 0xFF);

        byte[] ct1 = Arrays.copyOfRange(combinedCiphertext, 4, 4 + ct1Len);
        byte[] ct2 = Arrays.copyOfRange(combinedCiphertext, 4 + ct1Len, combinedCiphertext.length);

        byte[] classicalSecret = classical.decapsulate(ct1, privateKey);
        byte[] pqcSecret = pqc.decapsulate(ct2, privateKey);

        return combineSecrets(classicalSecret, pqcSecret);
    }

    @Override
    public String algorithmName() {
        return "HYBRID-" + classical.algorithmName() + "+" + pqc.algorithmName();
    }

    // -------------------------------------------------------------------------
    // Secret combination (HKDF-style using HMAC-SHA256)
    // -------------------------------------------------------------------------

    /**
     * Combine two shared secrets into one using HMAC-SHA256.
     *
     * combinedSecret = HMAC-SHA256(key=classicalSecret, data=pqcSecret)
     *
     * This is semantically sound: the combined secret is indistinguishable from
     * random as long as EITHER input secret is indistinguishable from random.
     * If RSA is broken by a quantum computer, the PQC secret still protects it.
     * If PQC has an unknown flaw, the classical secret still protects it.
     */
    private byte[] combineSecrets(byte[] classicalSecret, byte[] pqcSecret) {
        try {
            Mac hmac = Mac.getInstance("HmacSHA256");
            hmac.init(new SecretKeySpec(classicalSecret, "HmacSHA256"));
            return hmac.doFinal(pqcSecret);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new RuntimeException("Secret combination failed", e);
        }
    }
}
