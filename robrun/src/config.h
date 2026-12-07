#pragma once
#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

// Every value that moves between game builds lives here, not in the code.
// Chains resolve as: cur = module.base + rva; then cur = *(cur + chain[i]).
struct Config {
    std::string process_name = "ROB RUN.exe";
    std::string module_name  = "GameAssembly.dll";

    uint64_t local_player_rva = 0;
    std::vector<uint64_t> local_player_chain;
    uint64_t entity_list_rva = 0;
    std::vector<uint64_t> entity_list_chain;

    uint64_t entity_count_off = 0;
    uint64_t entity_stride    = 8;    // 8 on x64 pointer arrays
    int      max_entities     = 512;  // hard ceiling on the entity walk

    uint64_t off_pos     = 0;   // Vec3 float[3]
    uint64_t off_health  = 0;   // float
    uint64_t off_team    = 0;   // int32
    uint64_t off_dormant = 0;   // bool/uint8, 0 disables the check
    uint64_t off_name    = 0;   // char[32]

    uint64_t view_matrix_rva = 0;
    int      matrix_mode     = 0;    // 0 row-vector (Unity/D3D), 1 transposed (UE)
    float    units_to_m      = 0.01f;
    float    box_height      = 1.8f; // world units, drives box + head aim

    bool  esp_enabled       = true;
    bool  esp_box           = true;
    bool  esp_health        = true;
    bool  esp_name          = true;
    bool  esp_distance      = true;
    bool  esp_team_check    = true;
    bool  esp_dormant_check = true;
    float esp_max_dist      = 300.f;
    float esp_scale         = 1.0f;
    bool  crosshair         = true;
    bool  radar_enabled     = true;
    float radar_size        = 170.f;
    float radar_scale       = 0.35f;   // pixels per metre
    int   panic_key         = VK_DELETE;

    bool  aim_enabled    = false;
    int   aim_key        = VK_XBUTTON2;
    float aim_fov_px     = 120.f;
    float aim_smooth     = 6.f;
    bool  aim_head       = true;
    bool  aim_team_check = true;
    float aim_max_dist   = 200.f;

    bool  trigger_enabled    = false;
    int   trigger_key        = VK_MENU;
    float trigger_radius_px  = 4.f;
    int   trigger_delay_ms   = 25;
    bool  trigger_team_check = true;

    std::string update_url;      // manifest.json, https only
    bool        update_auto = true;

    bool        auto_attach = true;    // keep trying to find the game
    bool        auto_inject = true;    // inject probe.dll once on attach
    bool        auto_launch = false;   // start the game through Steam
    std::string probe_path  = "probe.dll";

    float esp_thickness = 1.5f;
    int   target_mode   = 0;           // 0 crosshair, 1 nearest, 2 lowest hp
    float col_enemy[4]  = {1.0f, 0.27f, 0.27f, 1.0f};
    float col_team[4]   = {0.35f, 0.78f, 1.0f, 1.0f};
    std::string profile = "default";

    bool load(const std::string& path);
    void save(const std::string& path) const;
};
