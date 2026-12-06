#pragma once
#include <string>

namespace hash {
// Lowercase hex SHA-256 of a buffer or a file. Empty string on failure.
std::string sha256(const void* data, size_t len);
std::string sha256_file(const std::wstring& path);
}
