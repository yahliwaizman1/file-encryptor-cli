#include "main.cpp"

using Bytes = std::vector<unsigned char>;

enum class CipherId : unsigned char {
    XOR = 0x01,
    AES_256_GCM = 0x02,
    CHACHA20_POLY1305 = 0x03
};

class Cipher {
public:
    virtual ~Cipher() = default;
    virtual std::string   name() const = 0;
    virtual unsigned char id()   const = 0;
    virtual Bytes encrypt(const Bytes& plaintext, const std::string& password) const = 0;
    virtual Bytes decrypt(const Bytes& payload, const std::string& password) const = 0;
};