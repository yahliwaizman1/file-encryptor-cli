#pragma once
#pragma once
#include "AeadCipher.h"

// AES-256-GCM: the industry-standard authenticated cipher.
// Needs hardware AES support (AES-NI) on the CPU.
class AesGcmCipher : public AeadCipher 
{
public:
    std::string   name() const override;
    unsigned char id()   const override;

protected:
    void checkAvailable() const override;
    void encryptRaw(Bytes& out, unsigned long long& outLen, const Bytes& msg, const Bytes& nonce, const Bytes& key) const override;
    bool decryptRaw(Bytes& out, unsigned long long& outLen, const Bytes& cipher, const Bytes& nonce, const Bytes& key) const override;
};