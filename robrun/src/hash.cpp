#include "hash.h"
#include <windows.h>
#include <bcrypt.h>
#include <cstdio>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace {

std::string to_hex(const unsigned char* p, size_t n) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(digits[p[i] >> 4]);
        out.push_back(digits[p[i] & 0xF]);
    }
    return out;
}

std::string digest(const void* data, size_t len) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE h = nullptr;
    std::string result;

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return result;

    DWORD obj = 0, cb = 0, hash_len = 0;
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj), sizeof(obj), &cb, 0) < 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return result;
    }
    if (BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hash_len), sizeof(hash_len), &cb, 0) < 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return result;
    }

    std::vector<unsigned char> obj_buf(obj);
    std::vector<unsigned char> out(hash_len);

    if (BCryptCreateHash(alg, &h, obj_buf.data(), obj, nullptr, 0, 0) >= 0) {
        if (BCryptHashData(h, static_cast<PUCHAR>(const_cast<void*>(data)),
                           static_cast<ULONG>(len), 0) >= 0) {
            if (BCryptFinishHash(h, out.data(), hash_len, 0) >= 0)
                result = to_hex(out.data(), hash_len);
        }
        BCryptDestroyHash(h);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return result;
}

} // namespace

namespace hash {

std::string sha256(const void* data, size_t len) { return digest(data, len); }

std::string sha256_file(const std::wstring& path) {
    FILE* f = nullptr;
    if (_wfopen_s(&f, path.c_str(), L"rb") != 0 || !f) return {};
    std::vector<unsigned char> buf;
    unsigned char chunk[65536];
    size_t got = 0;
    while ((got = fread(chunk, 1, sizeof(chunk), f)) > 0)
        buf.insert(buf.end(), chunk, chunk + got);
    std::fclose(f);
    if (buf.empty()) return {};
    return digest(buf.data(), buf.size());
}

} // namespace hash
