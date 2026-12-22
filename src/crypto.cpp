#include "crypto.hpp"

#include "win.hpp"

#include <algorithm>
#include <cstring>
#include <vector>

namespace crypto {

namespace {

constexpr size_t FILE_CHUNK = 64 * 1024;

bool open_hash(BCRYPT_ALG_HANDLE& alg, bool hmac) {
    NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr,
                                              hmac ? BCRYPT_ALG_HANDLE_HMAC_FLAG : 0u);
    return st >= 0 && alg != nullptr;
}

bool finish_hash(BCRYPT_ALG_HANDLE alg, BCRYPT_HASH_HANDLE handle, uint8_t out[32]) {
    NTSTATUS st = BCryptFinishHash(handle, out, 32, 0);
    BCryptDestroyHash(handle);
    BCryptCloseAlgorithmProvider(alg, 0);
    return st >= 0;
}

bool valid_gcm(size_t key_len, size_t nonce_len) {
    return (key_len == 16 || key_len == 24 || key_len == 32) && nonce_len >= 1 && nonce_len <= 64;
}

bool gcm_crypt(const uint8_t* key, size_t key_len, const uint8_t* nonce, size_t nonce_len,
               const uint8_t* aad, size_t aad_len, const uint8_t* input, size_t input_len,
               uint8_t tag[16], uint8_t* output, bool encrypt) {
    if (!valid_gcm(key_len, nonce_len) || !key || !nonce || !tag) return false;
    if ((input_len > 0 && !input) || (aad_len > 0 && !aad)) return false;
    if (input_len > 0xFFFFFFFFull || aad_len > 0xFFFFFFFFull) return false;

    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) < 0) return false;
    NTSTATUS st = BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                                    reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                                    static_cast<ULONG>((wcslen(BCRYPT_CHAIN_MODE_GCM) + 1) * sizeof(wchar_t)), 0);

    BCRYPT_KEY_HANDLE key_handle = nullptr;
    if (st >= 0) {
        st = BCryptGenerateSymmetricKey(alg, &key_handle, nullptr, 0, const_cast<PUCHAR>(key),
                                        static_cast<ULONG>(key_len), 0);
    }
    if (st < 0 || !key_handle) {
        if (key_handle) BCryptDestroyKey(key_handle);
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = const_cast<PUCHAR>(nonce);
    info.cbNonce = static_cast<ULONG>(nonce_len);
    info.pbAuthData = aad ? const_cast<PUCHAR>(aad) : nullptr;
    info.cbAuthData = aad ? static_cast<ULONG>(aad_len) : 0;
    info.pbTag = tag;
    info.cbTag = 16;

    ULONG done = 0;
    st = encrypt
             ? BCryptEncrypt(key_handle, const_cast<PUCHAR>(input), static_cast<ULONG>(input_len), &info,
                             nullptr, 0, output, static_cast<ULONG>(input_len), &done, 0)
             : BCryptDecrypt(key_handle, const_cast<PUCHAR>(input), static_cast<ULONG>(input_len), &info,
                             nullptr, 0, output, static_cast<ULONG>(input_len), &done, 0);
    bool ok = st >= 0 && done == input_len;
    BCryptDestroyKey(key_handle);
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

} // namespace

bool sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
    if (!data || !out || len > 0xFFFFFFFFull) return false;
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (!open_hash(alg, false)) return false;
    BCRYPT_HASH_HANDLE handle = nullptr;
    NTSTATUS st = BCryptCreateHash(alg, &handle, nullptr, 0, nullptr, 0, 0);
    if (st < 0 || !handle) {
        if (handle) BCryptDestroyHash(handle);
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    st = BCryptHashData(handle, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0);
    if (st < 0) {
        BCryptDestroyHash(handle);
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    return finish_hash(alg, handle, out);
}

bool sha256_file(const wchar_t* path, uint8_t out[32], uint64_t* size_out) {
    if (!path || !out) return false;
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (!file || file == INVALID_HANDLE_VALUE) return false;

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE handle = nullptr;
    bool ok = open_hash(alg, false);
    if (ok) ok = BCryptCreateHash(alg, &handle, nullptr, 0, nullptr, 0, 0) >= 0 && handle != nullptr;

    uint64_t total = 0;
    std::vector<uint8_t> buffer(FILE_CHUNK);
    while (ok) {
        DWORD got = 0;
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &got, nullptr)) {
            ok = false;
            break;
        }
        if (got == 0) break;
        total += got;
        if (BCryptHashData(handle, buffer.data(), got, 0) < 0) {
            ok = false;
            break;
        }
    }
    CloseHandle(file);

    if (!handle) {
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    if (ok) ok = finish_hash(alg, handle, out);
    else {
        BCryptDestroyHash(handle);
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    if (ok && size_out) *size_out = total;
    return ok;
}

bool random_bytes(void* out, size_t len) {
    if (!out || len == 0 || len > 0xFFFFFFFFull) return false;
    return BCryptGenRandom(nullptr, static_cast<PUCHAR>(out), static_cast<ULONG>(len),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0;
}

bool hmac_sha256(const uint8_t* key, size_t key_len, const uint8_t* data, size_t len, uint8_t out[32]) {
    if (!key || !data || !out || key_len == 0 || key_len > 0xFFFFFFFFull || len > 0xFFFFFFFFull) return false;
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (!open_hash(alg, true)) return false;
    BCRYPT_HASH_HANDLE handle = nullptr;
    NTSTATUS st = BCryptCreateHash(alg, &handle, nullptr, 0, const_cast<PUCHAR>(key),
                                   static_cast<ULONG>(key_len), 0);
    if (st < 0 || !handle) {
        if (handle) BCryptDestroyHash(handle);
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    st = BCryptHashData(handle, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0);
    if (st < 0) {
        BCryptDestroyHash(handle);
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    return finish_hash(alg, handle, out);
}

bool aes_gcm_encrypt(const uint8_t* key, size_t key_len, const uint8_t* nonce, size_t nonce_len,
                     const uint8_t* aad, size_t aad_len, const uint8_t* input, size_t input_len,
                     uint8_t* output, uint8_t tag[16]) {
    if (!output) return false;
    return gcm_crypt(key, key_len, nonce, nonce_len, aad, aad_len, input, input_len, tag, output, true);
}

bool aes_gcm_decrypt(const uint8_t* key, size_t key_len, const uint8_t* nonce, size_t nonce_len,
                     const uint8_t* aad, size_t aad_len, const uint8_t* input, size_t input_len,
                     const uint8_t tag[16], uint8_t* output) {
    if (!tag || !output) return false;
    uint8_t tag_copy[16];
    std::memcpy(tag_copy, tag, 16);
    return gcm_crypt(key, key_len, nonce, nonce_len, aad, aad_len, input, input_len, tag_copy, output, false);
}

bool p256_public_blob(const uint8_t x[32], const uint8_t y[32], std::vector<uint8_t>& blob) {
    if (!x || !y) return false;
    BCRYPT_ECCKEY_BLOB header{};
    header.dwMagic = BCRYPT_ECDH_PUBLIC_P256_MAGIC;
    header.cbKey = 32;
    blob.assign(sizeof(header) + 64, 0);
    std::memcpy(blob.data(), &header, sizeof(header));
    std::memcpy(blob.data() + sizeof(header), x, 32);
    std::memcpy(blob.data() + sizeof(header) + 32, y, 32);
    return true;
}

bool p256_key_pair(BCRYPT_KEY_HANDLE* private_key, std::vector<uint8_t>& public_blob) {
    if (!private_key) return false;
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDH_P256_ALGORITHM, nullptr, 0) < 0) return false;

    BCRYPT_KEY_HANDLE key = nullptr;
    NTSTATUS st = BCryptGenerateKeyPair(alg, &key, 256, 0);
    if (st >= 0) st = BCryptFinalizeKeyPair(key, 0);
    if (st < 0 || !key) {
        if (key) BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }

    DWORD cb = 0;
    st = BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB, nullptr, 0, &cb, 0);
    const NTSTATUS buffer_too_small = static_cast<NTSTATUS>(0xC0000023L);
    if ((st >= 0 || st == buffer_too_small) && cb >= sizeof(BCRYPT_ECCKEY_BLOB) && cb <= 4096) {
        public_blob.resize(cb);
        DWORD written = cb;
        st = BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB, public_blob.data(), cb, &written, 0);
        if (st >= 0 && written >= sizeof(BCRYPT_ECCKEY_BLOB) && written <= cb) {
            public_blob.resize(written);
        } else {
            st = -1;
            public_blob.clear();
        }
    } else {
        st = -1;
    }
    if (st < 0) {
        BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    *private_key = key;
    return true;
}

bool p256_shared_secret(BCRYPT_KEY_HANDLE private_key, const uint8_t* peer_blob, size_t peer_blob_len,
                        uint8_t out[32]) {
    if (!private_key || !peer_blob || !out || peer_blob_len > 0xFFFFFFFFull) return false;
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDH_P256_ALGORITHM, nullptr, 0) < 0) return false;

    BCRYPT_KEY_HANDLE peer = nullptr;
    NTSTATUS st = BCryptImportKeyPair(alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &peer, const_cast<PUCHAR>(peer_blob),
                                      static_cast<ULONG>(peer_blob_len), 0);
    if (st < 0 || !peer) {
        if (peer) BCryptDestroyKey(peer);
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }

    BCRYPT_SECRET_HANDLE secret = nullptr;
    st = BCryptSecretAgreement(private_key, peer, &secret, 0);
    if (st >= 0 && secret) {
        BCryptBuffer param{};
        param.BufferType = KDF_HASH_ALGORITHM;
        param.pvBuffer = const_cast<wchar_t*>(BCRYPT_SHA256_ALGORITHM);
        param.cbBuffer = static_cast<ULONG>((wcslen(BCRYPT_SHA256_ALGORITHM) + 1) * sizeof(wchar_t));
        BCryptBufferDesc desc{};
        desc.ulVersion = 0;
        desc.cBuffers = 1;
        desc.pBuffers = &param;

        DWORD cb = 0;
        st = BCryptDeriveKey(secret, BCRYPT_KDF_HASH, &desc, out, 32, &cb, 0);
        if (st < 0 || cb != 32) st = -1;
    } else {
        st = -1;
    }
    if (secret) BCryptDestroySecret(secret);
    BCryptDestroyKey(peer);
    BCryptCloseAlgorithmProvider(alg, 0);
    return st >= 0;
}

void p256_free(BCRYPT_KEY_HANDLE key) {
    if (key) BCryptDestroyKey(key);
}

} // namespace crypto
