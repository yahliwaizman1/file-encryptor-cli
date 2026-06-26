#include "AeadCipher.h"
#include <sodium.h>
#include <stdexcept>



void AeadCipher::initSodium() {
    static const bool ok = (sodium_init() >= 0);
    if (!ok) {
        throw std::runtime_error("libsodium failed to initialize.");
    }
}

// Turn a human password into a strong 256-bit key using Argon2 (crypto_pwhash).
// The salt makes identical passwords produce different keys.
Bytes AeadCipher::deriveKey(const std::string& password, const Bytes& salt) {
    if (password.empty()) 
    {
        throw std::runtime_error("Password cannot be empty.");
    }
    Bytes key(KEY_BYTES);
    if (crypto_pwhash(key.data(), key.size(),
        password.c_str(), password.size(),
        salt.data(),
        crypto_pwhash_OPSLIMIT_INTERACTIVE,
        crypto_pwhash_MEMLIMIT_INTERACTIVE,
        crypto_pwhash_ALG_DEFAULT) != 0) 
    {
        throw std::runtime_error("Key derivation failed (not enough memory).");
    }
    return key;
}

Bytes AeadCipher::encrypt(const Bytes& plaintext, const std::string& password) const 
{
    initSodium();
    checkAvailable();

    Bytes salt(SALT_BYTES);
    randombytes_buf(salt.data(), salt.size());

    Bytes key = deriveKey(password, salt);

    Bytes nonce(NONCE_BYTES);
    randombytes_buf(nonce.data(), nonce.size());

    Bytes cipher(plaintext.size() + TAG_BYTES);
    unsigned long long cipherLen = 0;
    encryptRaw(cipher, cipherLen, plaintext, nonce, key);
    cipher.resize(static_cast<size_t>(cipherLen));

    // Pack: [ salt ][ nonce ][ ciphertext + tag ]
    Bytes out;
    out.reserve(salt.size() + nonce.size() + cipher.size());
    out.insert(out.end(), salt.begin(), salt.end());
    out.insert(out.end(), nonce.begin(), nonce.end());
    out.insert(out.end(), cipher.begin(), cipher.end());
    return out;
}

Bytes AeadCipher::decrypt(const Bytes& payload, const std::string& password) const
{
    initSodium();
    checkAvailable();

    const size_t minSize = SALT_BYTES + NONCE_BYTES + TAG_BYTES;
    if (payload.size() < minSize)
    {
        throw std::runtime_error("Encrypted data is too short or corrupted.");
    }

    // Unpack the [ salt ][ nonce ][ ciphertext ] layout.
    auto it = payload.begin();
    Bytes salt(it, it + SALT_BYTES);    it += SALT_BYTES;
    Bytes nonce(it, it + NONCE_BYTES);  it += NONCE_BYTES;
    Bytes cipher(it, payload.end());

    Bytes key = deriveKey(password, salt);

    Bytes out(cipher.size());  // plaintext is never longer than ciphertext
    unsigned long long outLen = 0;
    if (!decryptRaw(out, outLen, cipher, nonce, key)) 
    {
        throw std::runtime_error("Decryption failed: wrong password or the file was tampered with.");
    }
    out.resize(static_cast<size_t>(outLen));
    return out;
}