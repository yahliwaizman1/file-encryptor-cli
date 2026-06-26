#include "ChaChaCipher.h"
#include <sodium.h>

std::string   ChaChaCipher::name() const { return "ChaCha20-Poly1305"; }
unsigned char ChaChaCipher::id()   const { return CipherId::CHACHA20_POLY1305; }

void ChaChaCipher::encryptRaw(Bytes& out, unsigned long long& outLen,const Bytes& msg, const Bytes& nonce, const Bytes& key) const 
{
    crypto_aead_chacha20poly1305_ietf_encrypt(
        out.data(), &outLen,
        msg.data(), msg.size(),
        nullptr, 0,      // no additional authenticated data
        nullptr,         // nsec is unused
        nonce.data(), key.data());
}

bool ChaChaCipher::decryptRaw(Bytes& out, unsigned long long& outLen,const Bytes& cipher, const Bytes& nonce,const Bytes& key) const 
{
    return crypto_aead_chacha20poly1305_ietf_decrypt(
        out.data(), &outLen,
        nullptr,         // nsec is unused
        cipher.data(), cipher.size(),
        nullptr, 0,      // no additional authenticated data
        nonce.data(), key.data()) == 0;
}