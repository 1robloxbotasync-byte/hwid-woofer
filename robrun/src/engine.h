#pragma once
#include <cstdint>
#include <vector>
#include "config.h"
#include "mem.h"

struct Vec3 { float x, y, z; };

struct Player {
    uintptr_t addr = 0;
    Vec3      pos{};
    float     health = 0.f;
    int       team = 0;
    bool      dormant = false;
    char      name[32] = {};
};

// Turns a config pointer chain into a live entity list. Read-only, every hop
// validated, hard ceiling on the walk so a bad count can never spin.
class Engine {
public:
    void init(const Config* cfg, uintptr_t module_base);
    void update(const mem::Process& proc);
    void set_screen(int w, int h) { sw_ = w; sh_ = h; }

    bool inited() const { return base_ != 0; }
    uintptr_t base() const { return base_; }
    const std::vector<Player>& players() const { return players_; }
    Vec3 local_pos() const { return local_; }
    int  local_team() const { return local_team_; }
    bool have_local() const { return have_local_; }
    bool world_to_screen(const Vec3& world, float& sx, float& sy) const;

private:
    uintptr_t resolve(const mem::Process& proc, uintptr_t rva,
                      const std::vector<uint64_t>& chain) const;

    const Config* cfg_ = nullptr;
    uintptr_t base_ = 0;
    int sw_ = 1920;
    int sh_ = 1080;
    Vec3 local_{};
    int  local_team_ = 0;
    bool have_local_ = false;
    float matrix_[16]{};
    std::vector<Player> players_;
};
