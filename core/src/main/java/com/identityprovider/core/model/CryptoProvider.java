package com.identityprovider.core.model;

/**
 * Pluggable cryptography provider interface.
 *
 * This is the central seam in the architecture. Every crypto operation
 * — key generation, signing, verification, key encapsulation — goes
 * through an implementation of this interface.
 *
 * Current implementations (in the `crypto` module):
 *   - RsaCryptoProvider     : classic RSA-2048/4096, Phase 1
 *   - BouncyCastlePqcProvider : pure-Java ML-KEM + ML-DSA via Bouncy Castle, Phase 3a
 *   - NativePqcProvider     : high-perf liboqs via FFM API, Phase 3b
 *   - HybridCryptoProvider  : delegates to both RSA + PQC, combines results
 */
public interface CryptoProvider {

    /**
     * Generate a new key pair for signing (e.g. RSA or ML-DSA).
     * Keys are returned as encoded byte arrays; the provider knows how to
     * serialise/deserialise its own key format.
     */
    KeyPairBytes generateSigningKeyPair();

    /**
     * Generate a new key pair for key encapsulation / key exchange
     * (e.g. RSA-KEM or ML-KEM/Kyber).
     */
    KeyPairBytes generateKemKeyPair();

    /**
     * Sign a message. Returns the raw signature bytes.
     * @param message   the data to sign (e.g. JWT header.payload bytes)
     * @param privateKey encoded private key bytes
     */
    byte[] sign(byte[] message, byte[] privateKey);

    /**
     * Verify a signature.
     * @return true if the signature is valid for the given message and public key
     */
    boolean verify(byte[] message, byte[] signature, byte[] publicKey);

    /**
     * Key Encapsulation Mechanism — encapsulate a shared secret.
     * Used in key exchange: the sender encapsulates a random secret using the
     * recipient's public key.
     *
     * @return an {@link EncapsulationResult} containing the ciphertext to send
     *         and the shared secret to use locally for symmetric encryption.
     */
    EncapsulationResult encapsulate(byte[] recipientPublicKey);

    /**
     * KEM — decapsulate to recover the shared secret.
     * @param ciphertext  the ciphertext received from the sender
     * @param privateKey  the recipient's private key
     * @return the recovered shared secret bytes
     */
    byte[] decapsulate(byte[] ciphertext, byte[] privateKey);

    /** Name of this provider, used in JWT headers and audit logs. */
    String algorithmName();

    /** Simple container for a key pair as raw bytes. */
    record KeyPairBytes(byte[] publicKey, byte[] privateKey) {}

    /** Result of a KEM encapsulation operation. */
    record EncapsulationResult(byte[] ciphertext, byte[] sharedSecret) {}
}
