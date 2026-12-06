#pragma once
#include <string>

namespace http {
// GET a URL into memory. Fails closed: empty buffer on any error.
bool get(const std::string& url, std::string& body, std::string& err);

// GET a URL straight to a file. Returns false and leaves no partial file.
bool download(const std::string& url, const std::wstring& path, std::string& err);
}
