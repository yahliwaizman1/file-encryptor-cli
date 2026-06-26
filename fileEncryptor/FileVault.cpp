#include "FileVault.h"
#include "CipherFactory.h"
#include <fstream>
#include <stdexcept>
#include <algorithm>
#include <array>
#include <memory>

namespace 
{
    constexpr std::array<unsigned char, 4> MAGIC = { 'F', 'E', 'N', 'C' };
    constexpr unsigned char VERSION = 1;
    constexpr size_t        HEADER_SIZE = 6;   // 4 magic + version + cipher id
}

bool FileVault::readFile(const std::string& path, Bytes& data)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    data.assign(std::istreambuf_iterator<char>(in),
        std::istreambuf_iterator<char>());
    return true;
}

bool FileVault::writeFile(const std::string& path, const Bytes& data) 
{
    std::ofstream out(path, std::ios::binary);
    if (!out) return false;
    out.write(reinterpret_cast<const char*>(data.data()),
        static_cast<std::streamsize>(data.size()));
    return out.good();
}

void FileVault::encryptBytes(const std::string& outPath, const Cipher& cipher, const Bytes& plaintext, const std::string& password) const 
{
    Bytes payload = cipher.encrypt(plaintext, password);

    Bytes file;
    file.insert(file.end(), MAGIC.begin(), MAGIC.end());
    file.push_back(VERSION);
    file.push_back(cipher.id());
    file.insert(file.end(), payload.begin(), payload.end());

    if (!writeFile(outPath, file)) 
    {
        throw std::runtime_error("Could not write output file: " + outPath);
    }
}

void FileVault::encryptFile(const std::string& inPath, const std::string& outPath, const Cipher& cipher, const std::string& password) const 
{
    Bytes plaintext;
    if (!readFile(inPath, plaintext)) 
    {
        throw std::runtime_error("Could not open input file: " + inPath);
    }
    encryptBytes(outPath, cipher, plaintext, password);
}

std::string FileVault::decryptFile(const std::string& inPath, const std::string& outPath, const std::string& password) const 
{
    Bytes file;
    if (!readFile(inPath, file))
    {
        throw std::runtime_error("Could not open input file: " + inPath);
    }
    if (file.size() < HEADER_SIZE ||
        !std::equal(MAGIC.begin(), MAGIC.end(), file.begin())) 
    {
        throw std::runtime_error("This is not a valid encrypted file.");
    }

    unsigned char version = file[4];
    unsigned char cipherId = file[5];
    if (version != VERSION) {
        throw std::runtime_error("Unsupported file version.");
    }

    std::unique_ptr<Cipher> cipher = makeCipher(cipherId);
    if (!cipher) {
        throw std::runtime_error("File uses an unknown or unsupported cipher.");
    }

    Bytes payload(file.begin() + HEADER_SIZE, file.end());
    Bytes plaintext = cipher->decrypt(payload, password);

    if (!writeFile(outPath, plaintext)) {
        throw std::runtime_error("Could not write output file: " + outPath);
    }
    return cipher->name();
}