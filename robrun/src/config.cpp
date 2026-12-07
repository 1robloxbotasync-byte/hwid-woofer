#include "config.h"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <sstream>

namespace {

std::string trim(std::string s) {
    const char* ws = " \t\r\n";
    size_t b = s.find_first_not_of(ws);
    if (b == std::string::npos) return {};
    size_t e = s.find_last_not_of(ws);
    return s.substr(b, e - b + 1);
}

std::string strip_comment(const std::string& s) {
    size_t p = s.find(';');
    return p == std::string::npos ? s : s.substr(0, p);
}

uint64_t to_u64(const std::string& s, uint64_t def) {
    std::string t = trim(s);
    if (t.empty()) return def;
    errno = 0;
    char* end = nullptr;
    unsigned long long v = std::strtoull(t.c_str(), &end, 0);
    if (errno != 0 || end == t.c_str()) return def;
    return static_cast<uint64_t>(v);
}

std::vector<uint64_t> to_chain(const std::string& s) {
    std::vector<uint64_t> out;
    std::stringstream ss(s);
    std::string part;
    while (std::getline(ss, part, ',')) {
        std::string t = trim(part);
        if (t.empty()) continue;
        out.push_back(to_u64(t, 0));
    }
    return out;
}

std::string u64_str(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(v));
    return buf;
}

std::string chain_str(const std::vector<uint64_t>& c) {
    std::string out;
    for (size_t i = 0; i < c.size(); ++i) {
        if (i) out += ", ";
        out += u64_str(c[i]);
    }
    return out;
}

using Ini = std::map<std::string, std::string>;

bool parse_ini(const std::string& path, Ini& out) {
    std::ifstream f(path);
    if (!f) return false;
    std::string line;
    while (std::getline(f, line)) {
        line = trim(line);
        if (line.empty() || line[0] == ';' || line[0] == '#' || line[0] == '[') continue;
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        out[trim(line.substr(0, eq))] = trim(strip_comment(line.substr(eq + 1)));
    }
    return true;
}

const std::string& get(const Ini& m, const char* k) {
    static const std::string empty;
    auto it = m.find(k);
    return it == m.end() ? empty : it->second;
}

} // namespace

bool Config::load(const std::string& path) {
    Ini m;
    if (!parse_ini(path, m)) return false;

    auto str = [&](const char* k, const std::string& def) -> std::string {
        const std::string& v = get(m, k);
        return v.empty() ? def : v;
    };
    auto u = [&](const char* k, uint64_t def) { return to_u64(get(m, k), def); };
    auto i = [&](const char* k, int def) {
        return static_cast<int>(to_u64(get(m, k), static_cast<uint64_t>(def)));
    };
    auto b = [&](const char* k, bool def) {
        const std::string& v = get(m, k);
        if (v.empty()) return def;
        return v == "1" || v == "true" || v == "yes" || v == "on";
    };
    auto f = [&](const char* k, float def) {
        const std::string& v = get(m, k);
        if (v.empty()) return def;
        return static_cast<float>(std::atof(v.c_str()));
    };

    process_name = str("process_name", process_name);
    module_name  = str("module_name", module_name);

    local_player_rva   = u("local_player_rva", local_player_rva);
    local_player_chain = to_chain(str("local_player_chain", chain_str(local_player_chain)));
    entity_list_rva    = u("entity_list_rva", entity_list_rva);
    entity_list_chain  = to_chain(str("entity_list_chain", chain_str(entity_list_chain)));

    entity_count_off = u("entity_count_off", entity_count_off);
    entity_stride    = u("entity_stride", entity_stride);
    max_entities     = i("max_entities", max_entities);

    off_pos     = u("off_pos", off_pos);
    off_health  = u("off_health", off_health);
    off_team    = u("off_team", off_team);
    off_dormant = u("off_dormant", off_dormant);
    off_name    = u("off_name", off_name);

    view_matrix_rva = u("view_matrix_rva", view_matrix_rva);
    matrix_mode     = i("matrix_mode", matrix_mode);
    units_to_m      = f("units_to_m", units_to_m);
    box_height      = f("box_height", box_height);

    esp_enabled       = b("esp_enabled", esp_enabled);
    esp_box           = b("esp_box", esp_box);
    esp_health        = b("esp_health", esp_health);
    esp_name          = b("esp_name", esp_name);
    esp_distance      = b("esp_distance", esp_distance);
    esp_team_check    = b("esp_team_check", esp_team_check);
    esp_dormant_check = b("esp_dormant_check", esp_dormant_check);
    esp_max_dist      = f("esp_max_dist", esp_max_dist);
    esp_scale         = f("esp_scale", esp_scale);

    aim_enabled    = b("aim_enabled", aim_enabled);
    aim_key        = i("aim_key", aim_key);
    aim_fov_px     = f("aim_fov_px", aim_fov_px);
    aim_smooth     = f("aim_smooth", aim_smooth);
    aim_head       = b("aim_head", aim_head);
    aim_team_check = b("aim_team_check", aim_team_check);
    aim_max_dist   = f("aim_max_dist", aim_max_dist);

    trigger_enabled    = b("trigger_enabled", trigger_enabled);
    trigger_key        = i("trigger_key", trigger_key);
    trigger_radius_px  = f("trigger_radius_px", trigger_radius_px);
    trigger_delay_ms   = i("trigger_delay_ms", trigger_delay_ms);
    trigger_team_check = b("trigger_team_check", trigger_team_check);

    update_url  = str("update_url", update_url);
    update_auto = b("update_auto", update_auto);

    auto_attach = b("auto_attach", auto_attach);
    auto_inject = b("auto_inject", auto_inject);
    auto_launch = b("auto_launch", auto_launch);
    probe_path  = str("probe_path", probe_path);
    esp_thickness = f("esp_thickness", esp_thickness);
    target_mode   = i("target_mode", target_mode);
    profile       = str("profile", profile);

    auto vec4 = [&](const char* k, float* out) {
        const std::string& v = get(m, k);
        if (v.empty()) return;
        std::stringstream ss(v);
        std::string part;
        int idx = 0;
        while (std::getline(ss, part, ',') && idx < 4) out[idx++] = static_cast<float>(std::atof(trim(part).c_str()));
    };
    vec4("col_enemy", col_enemy);
    vec4("col_team", col_team);

    return true;
}

void Config::save(const std::string& path) const {
    FILE* f = nullptr;
    if (fopen_s(&f, path.c_str(), "w") != 0 || !f) return;

    std::fprintf(f, "; ROB RUN external - rewritten by the menu Config tab\n");
    std::fprintf(f, "process_name = %s\n", process_name.c_str());
    std::fprintf(f, "module_name = %s\n\n", module_name.c_str());

    std::fprintf(f, "local_player_rva = %s\n", u64_str(local_player_rva).c_str());
    std::fprintf(f, "local_player_chain = %s\n", chain_str(local_player_chain).c_str());
    std::fprintf(f, "entity_list_rva = %s\n", u64_str(entity_list_rva).c_str());
    std::fprintf(f, "entity_list_chain = %s\n\n", chain_str(entity_list_chain).c_str());

    std::fprintf(f, "entity_count_off = %s\n", u64_str(entity_count_off).c_str());
    std::fprintf(f, "entity_stride = %llu\n", static_cast<unsigned long long>(entity_stride));
    std::fprintf(f, "max_entities = %d\n\n", max_entities);

    std::fprintf(f, "off_pos = %s\n", u64_str(off_pos).c_str());
    std::fprintf(f, "off_health = %s\n", u64_str(off_health).c_str());
    std::fprintf(f, "off_team = %s\n", u64_str(off_team).c_str());
    std::fprintf(f, "off_dormant = %s\n", u64_str(off_dormant).c_str());
    std::fprintf(f, "off_name = %s\n\n", u64_str(off_name).c_str());

    std::fprintf(f, "view_matrix_rva = %s\n", u64_str(view_matrix_rva).c_str());
    std::fprintf(f, "matrix_mode = %d\n", matrix_mode);
    std::fprintf(f, "units_to_m = %.4f\n", units_to_m);
    std::fprintf(f, "box_height = %.3f\n\n", box_height);

    std::fprintf(f, "esp_enabled = %d\n", esp_enabled ? 1 : 0);
    std::fprintf(f, "esp_box = %d\n", esp_box ? 1 : 0);
    std::fprintf(f, "esp_health = %d\n", esp_health ? 1 : 0);
    std::fprintf(f, "esp_name = %d\n", esp_name ? 1 : 0);
    std::fprintf(f, "esp_distance = %d\n", esp_distance ? 1 : 0);
    std::fprintf(f, "esp_team_check = %d\n", esp_team_check ? 1 : 0);
    std::fprintf(f, "esp_dormant_check = %d\n", esp_dormant_check ? 1 : 0);
    std::fprintf(f, "esp_max_dist = %.1f\n", esp_max_dist);
    std::fprintf(f, "esp_scale = %.2f\n\n", esp_scale);

    std::fprintf(f, "aim_enabled = %d\n", aim_enabled ? 1 : 0);
    std::fprintf(f, "aim_key = %d\n", aim_key);
    std::fprintf(f, "aim_fov_px = %.1f\n", aim_fov_px);
    std::fprintf(f, "aim_smooth = %.1f\n", aim_smooth);
    std::fprintf(f, "aim_head = %d\n", aim_head ? 1 : 0);
    std::fprintf(f, "aim_team_check = %d\n", aim_team_check ? 1 : 0);
    std::fprintf(f, "aim_max_dist = %.1f\n\n", aim_max_dist);

    std::fprintf(f, "trigger_enabled = %d\n", trigger_enabled ? 1 : 0);
    std::fprintf(f, "trigger_key = %d\n", trigger_key);
    std::fprintf(f, "trigger_radius_px = %.1f\n", trigger_radius_px);
    std::fprintf(f, "trigger_delay_ms = %d\n", trigger_delay_ms);
    std::fprintf(f, "trigger_team_check = %d\n\n", trigger_team_check ? 1 : 0);
    std::fprintf(f, "update_url = %s\n", update_url.c_str());
    std::fprintf(f, "update_auto = %d\n\n", update_auto ? 1 : 0);

    std::fprintf(f, "auto_attach = %d\n", auto_attach ? 1 : 0);
    std::fprintf(f, "auto_inject = %d\n", auto_inject ? 1 : 0);
    std::fprintf(f, "auto_launch = %d\n", auto_launch ? 1 : 0);
    std::fprintf(f, "probe_path = %s\n", probe_path.c_str());
    std::fprintf(f, "esp_thickness = %.2f\n", esp_thickness);
    std::fprintf(f, "target_mode = %d\n", target_mode);
    std::fprintf(f, "col_enemy = %.3f, %.3f, %.3f, %.3f\n", col_enemy[0], col_enemy[1], col_enemy[2], col_enemy[3]);
    std::fprintf(f, "col_team = %.3f, %.3f, %.3f, %.3f\n", col_team[0], col_team[1], col_team[2], col_team[3]);
    std::fprintf(f, "profile = %s\n", profile.c_str());

    std::fclose(f);
}
