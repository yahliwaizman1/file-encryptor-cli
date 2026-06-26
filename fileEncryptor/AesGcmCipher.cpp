#include "AesGcmCipher.h"
#include <sodium.h>
#include <stdexcept>

std::string   AesGcmCipher::name() const { return "AES-256-GCM"; }
unsigned char AesGcmCipher::id()   const { return CipherId::AES_256_GCM; }

void AesGcmCipher::checkAvailable() const 
{
    if (crypto_aead_aes256gcm_is_available() == 0) 
    {
        throw std::runtime_error(
            "AES-256-GCM needs hardware AES support, which this CPU lacks. "
            "Use ChaCha20-Poly1305 instead.");
    }
}

void AesGcmCipher::encryptRaw(Bytes& out, unsigned long long& outLen,const Bytes& msg, const Bytes& nonce, const Bytes& key) const 
{
    crypto_aead_aes256gcm_encrypt
    (
        out.data(), &outLen,
        msg.data(), msg.size(),
        nullptr, 0,      // no additional authenticated data
        nullptr,         // nsec is unused for this cipher
        nonce.data(), key.data());
}

bool AesGcmCipher::decryptRaw(Bytes& out, unsigned long long& outLen,const Bytes& cipher, const Bytes& nonce,const Bytes& key) const 
{
    // Returns 0 only if the tag verifies (data is authentic).
    return crypto_aead_aes256gcm_decrypt(
        out.data(), &outLen,
        nullptr,         // nsec is unused
        cipher.data(), cipher.size(),
        nullptr, 0,      // no additional authenticated data
        nonce.data(), key.data()) == 0;
}