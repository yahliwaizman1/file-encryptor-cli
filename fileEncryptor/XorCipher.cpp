#include "XorCipher.h"


std::string XorCipher::name() const 
{
	return "XOR Cipher";
}

unsigned char XorCipher::id() const 
{
	return static_cast<unsigned char>(CipherId::XOR);
}
Bytes XorCipher::encrypt(const Bytes& data, const std::string& password) const 
{
	return transform(data, password);
}

Bytes XorCipher::decrypt(const Bytes& data, const std::string& password) const
{
	return transform(data, password);
}

Bytes XorCipher::transform(const Bytes& data, const std::string& password)
{
	Bytes result = data;
	for (size_t i = 0; i < data.size(); ++i) {
		result[i] ^= password[i % password.size()];
	}
	return result;
}	