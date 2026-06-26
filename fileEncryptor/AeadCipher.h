#pragma once
#include "Cipher.h"

/*
    AeadCipher: shared base for authenticated ciphers
    (AES-256-GCM and ChaCha20-Poly1305).

    It implements the whole common flow (the "Template Method" pattern):
    encrypt: make a random salt, derive a key from the password (Argon2),
    make a random nonce, encrypt, then output:
    [ salt ][ nonce ][ ciphertext + auth tag ]
    decrypt: read the salt + nonce back, re-derive the key, verify + decrypt.
    Subclasses only fill in the actual libsodium calls.
*/
class AeadCipher : public Cipher {
public:
    Bytes encrypt(const Bytes& plaintext, const std::string& password) const override;
    Bytes decrypt(const Bytes& payload, const std::string& password) const override;

protected:
    // These sizes are identical for both supported ciphers.
    static constexpr size_t KEY_BYTES = 32;  // 256-bit key
    static constexpr size_t NONCE_BYTES = 12;
    static constexpr size_t TAG_BYTES = 16;  // authentication tag
    static constexpr size_t SALT_BYTES = 16;

    
    virtual void encryptRaw(Bytes& out, unsigned long long& outLen,const Bytes& msg, const Bytes& nonce, const Bytes& key) const = 0;
    virtual bool decryptRaw(Bytes& out, unsigned long long& outLen,const Bytes& cipher, const Bytes& nonce, const Bytes& key) const = 0;

    // AES overrides this to check CPU support; ChaCha leaves it empty.
    virtual void checkAvailable() const {}

    static void  initSodium();
    static Bytes deriveKey(const std::string& password, const Bytes& salt);
};