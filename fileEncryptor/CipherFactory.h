#pragma once
#include "Cipher.h"
#include <memory>

// Factory: builds the right Cipher object from its ID byte.
// This is what lets decryption AUTO-DETECT the cipher from the file header.
// Returns nullptr if the ID is unknown.
std::unique_ptr<Cipher> makeCipher(unsigned char id);