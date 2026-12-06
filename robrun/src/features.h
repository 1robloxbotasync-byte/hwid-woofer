#pragma once
#include <windows.h>
#include <vector>
#include "config.h"
#include "engine.h"

struct EspEntry {
    float x0 = 0.f, y0 = 0.f, x1 = 0.f, y1 = 0.f;
    float health = 0.f;
    float dist = 0.f;
    bool  enemy = true;
    char  name[32] = {};
};

class Features {
public:
    void build(const Engine& eng, const Config& cfg, int sw, int sh, std::vector<EspEntry>& out);
    void aimbot(const Engine& eng, const Config& cfg, int sw, int sh);
    void triggerbot(const Engine& eng, const Config& cfg, int sw, int sh);

private:
    ULONGLONG trigger_at_ = 0;
    bool trigger_held_ = false;
};
