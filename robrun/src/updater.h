#pragma once
#include <string>
#include <vector>

namespace updater {

struct File {
    std::string name;
    std::string url;
    std::string sha256;
};

struct Info {
    std::string version;
    std::string notes;
    std::vector<File> files;
    bool valid = false;
};

// Fetches and parses the manifest. Fails closed: valid stays false on any error.
bool check(const std::string& manifest_url, Info& out, std::string& err);

// True when candidate is a higher semantic version than current.
bool is_newer(const std::string& candidate, const std::string& current);

// Downloads every file next to the exe as <name>.new, verifies each hash, then
// spawns a batch that swaps the files once this process exits and relaunches.
bool apply(const Info& info, const std::wstring& app_dir, std::string& err);

} // namespace updater
