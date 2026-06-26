#include "CipherFactory.h"
#include "XorCipher.h"
#include "AesGcmCipher.h"
#include "ChaChaCipher.h"

std::unique_ptr<Cipher> makeCipher(unsigned char id) 
{
    switch (id) 
    {
        case CipherId::XOR:return std::make_unique<XorCipher>();
        case CipherId::AES_256_GCM: return std::make_unique<AesGcmCipher>();
        case CipherId::CHACHA20_POLY1305: return std::make_unique<ChaChaCipher>();
        default: return nullptr;
    }
}