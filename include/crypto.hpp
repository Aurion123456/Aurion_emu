#pragma once

#include "win.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace crypto {

bool sha256(const uint8_t* data, size_t len, uint8_t out[32]);
bool sha256_file(const wchar_t* path, uint8_t out[32], uint64_t* size_out = nullptr);

bool random_bytes(void* out, size_t len);
bool hmac_sha256(const uint8_t* key, size_t key_len, const uint8_t* data, size_t len, uint8_t out[32]);

bool aes_gcm_encrypt(const uint8_t* key, size_t key_len, const uint8_t* nonce, size_t nonce_len,
                     const uint8_t* aad, size_t aad_len, const uint8_t* input, size_t input_len,
                     uint8_t* output, uint8_t tag[16]);
bool aes_gcm_decrypt(const uint8_t* key, size_t key_len, const uint8_t* nonce, size_t nonce_len,
                     const uint8_t* aad, size_t aad_len, const uint8_t* input, size_t input_len,
                     const uint8_t tag[16], uint8_t* output);

// P-256 ECDH. Public blobs are BCRYPT_ECCPUBLIC_BLOB: 8-byte header + X || Y.
bool p256_key_pair(BCRYPT_KEY_HANDLE* private_key, std::vector<uint8_t>& public_blob);
bool p256_public_blob(const uint8_t x[32], const uint8_t y[32], std::vector<uint8_t>& blob);
bool p256_shared_secret(BCRYPT_KEY_HANDLE private_key, const uint8_t* peer_blob, size_t peer_blob_len,
                        uint8_t out[32]);
void p256_free(BCRYPT_KEY_HANDLE key);

} // namespace crypto
