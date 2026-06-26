#pragma once
#include "Cipher.h"
#include <string>

// FileVault owns our file format. It knows nothing about specific ciphers -
// it just reads/writes the header and delegates the crypto to a Cipher.
//
// File layout:  [ 'F''E''N''C' ][ version(1B) ][ cipher_id(1B) ][ payload... ]
class FileVault {
public:
    void encryptBytes(const std::string& outPath, const Cipher& cipher, const Bytes& plaintext, const std::string& password) const;
    void encryptFile(const std::string& inPath, const std::string& outPath, const Cipher& cipher, const std::string& password) const;

    // Reads the header, auto-detects the cipher, decrypts, writes output.
    // Returns the name of the detected cipher.
    std::string decryptFile(const std::string& inPath, const std::string& outPath, const std::string& password) const;

private:
    static bool readFile(const std::string& path, Bytes& data);
    static bool writeFile(const std::string& path, const Bytes& data);
};