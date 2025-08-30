#include <iostream>
#include <string>

#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/filters.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/sha.h>
#include <cryptopp/hex.h>

std::string deriveKeyFromPassword(const std::string& password,
                                  const std::string& salt,
                                  size_t keySize = CryptoPP::AES::MAX_KEYLENGTH) {
    using namespace CryptoPP;
    SecByteBlock key(keySize);

    PKCS5_PBKDF2_HMAC<SHA256> pbkdf;
    pbkdf.DeriveKey(
        key, key.size(),
        0,  
        reinterpret_cast<const byte*>(password.data()), password.size(),
        reinterpret_cast<const byte*>(salt.data()), salt.size(),
        100000 
    );

    return std::string(reinterpret_cast<const char*>(key.data()), key.size());
}


std::string aesEncrypt(const std::string& plaintext, const std::string& password) {
    using namespace CryptoPP;

    AutoSeededRandomPool prng;


    SecByteBlock salt(16), iv(AES::BLOCKSIZE);
    prng.GenerateBlock(salt, salt.size());
    prng.GenerateBlock(iv, iv.size());


    std::string strSalt(reinterpret_cast<const char*>(salt.data()), salt.size());
    std::string strIV(reinterpret_cast<const char*>(iv.data()), iv.size());
    std::string key = deriveKeyFromPassword(password, strSalt);


    std::string ciphertext;
    CBC_Mode<AES>::Encryption enc;
    enc.SetKeyWithIV(reinterpret_cast<const byte*>(key.data()), key.size(),
                     reinterpret_cast<const byte*>(strIV.data()));

    StringSource(plaintext, true,
        new StreamTransformationFilter(enc,
            new StringSink(ciphertext),
            StreamTransformationFilter::PKCS_PADDING
        )
    );


    return strSalt + strIV + ciphertext;
}


std::string aesDecrypt(const std::string& encrypted, const std::string& password) {
    using namespace CryptoPP;


    std::string salt = encrypted.substr(0, 16);
    std::string iv   = encrypted.substr(16, 16);
    std::string ciphertext = encrypted.substr(32);


    std::string key = deriveKeyFromPassword(password, salt);

    std::string recovered;
    CBC_Mode<AES>::Decryption dec;
    dec.SetKeyWithIV(reinterpret_cast<const byte*>(key.data()), key.size(),
                     reinterpret_cast<const byte*>(iv.data()));

    StringSource(ciphertext, true,
        new StreamTransformationFilter(dec,
            new StringSink(recovered),
            StreamTransformationFilter::PKCS_PADDING
        )
    );

    return recovered;
}


int main() {
    std::string password;
    std::cout << "Enter password: ";
    std::getline(std::cin, password);

    std::string plaintext = "This is a secret message!";
    std::cout << "Plaintext: " << plaintext << "\n";


    std::string encrypted = aesEncrypt(plaintext, password);


    std::string hexEncrypted;
    CryptoPP::StringSource(encrypted, true,
        new CryptoPP::HexEncoder(new CryptoPP::StringSink(hexEncrypted))
    );
    std::cout << "Encrypted (hex): " << hexEncrypted << "\n";


    std::string decrypted = aesDecrypt(encrypted, password);
    std::cout << "Decrypted: " << decrypted << "\n";
}
