#pragma once
#include "AeadCipher.h"

// ChaCha20-Poly1305 (IETF): a modern authenticated cipher.
// Works fast on any CPU, even without hardware AES.
class ChaChaCipher : public AeadCipher {
public:
    std::string name() const override;
    unsigned char id()   const override;

protected:
    void encryptRaw(Bytes& out, unsigned long long& outLen, const Bytes& msg, const Bytes& nonce,const Bytes& key) const override;
    bool decryptRaw(Bytes& out, unsigned long long& outLen, const Bytes& cipher, const Bytes& nonce,const Bytes& key) const override;
};