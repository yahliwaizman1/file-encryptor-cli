#include "Cipher.h"

class XorCipher : public Cipher 
{
public:
    std::string name() const override;
    unsigned char id() const override;

    Bytes encrypt(const Bytes& data, const std::string& password) const override;
    Bytes decrypt(const Bytes& data, const std::string& password) const override;

private:
	static Bytes transform(const Bytes& data, const std::string& password);
};

