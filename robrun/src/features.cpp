#include "features.h"
#include <cmath>
#include <cstring>

namespace {

float dist3(const Vec3& a, const Vec3& b) {
    const float dx = a.x - b.x, dy = a.y - b.y, dz = a.z - b.z;
    return std::sqrt(dx * dx + dy * dy + dz * dz);
}

bool usable(const Player& p, const Config& cfg, const Engine& eng, bool team_check) {
    if (p.addr == 0) return false;
    if (p.health <= 0.f || p.health > 1000.f) return false;
    if (cfg.esp_dormant_check && p.dormant) return false;
    if (team_check && eng.have_local() && p.team == eng.local_team()) return false;
    return true;
}

void mouse_move(float dx, float dy) {
    INPUT in{};
    in.type = INPUT_MOUSE;
    in.mi.dx = static_cast<LONG>(dx);
    in.mi.dy = static_cast<LONG>(dy);
    in.mi.dwFlags = MOUSEEVENTF_MOVE;
    SendInput(1, &in, sizeof(INPUT));
}

void mouse_button(bool down) {
    INPUT in{};
    in.type = INPUT_MOUSE;
    in.mi.dwFlags = down ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP;
    SendInput(1, &in, sizeof(INPUT));
}

} // namespace

void Features::build(const Engine& eng, const Config& cfg, int sw, int sh,
                     std::vector<EspEntry>& out) {
    (void)sw;
    out.clear();
    if (!cfg.esp_enabled || !eng.inited() || !eng.have_local()) return;

    const Vec3 lp = eng.local_pos();
    for (const Player& p : eng.players()) {
        if (!usable(p, cfg, eng, cfg.esp_team_check)) continue;

        const float d = dist3(lp, p.pos) * cfg.units_to_m;
        if (d > cfg.esp_max_dist) continue;

        const Vec3 feet = p.pos;
        const Vec3 head{ p.pos.x, p.pos.y, p.pos.z + cfg.box_height };

        float fx, fy, hx, hy;
        if (!eng.world_to_screen(feet, fx, fy)) continue;
        if (!eng.world_to_screen(head, hx, hy)) continue;

        const float h = fy - hy;
        if (h < 2.f || h > static_cast<float>(sh)) continue;
        const float w = h * 0.45f;

        EspEntry e;
        e.x0 = fx - w * 0.5f;
        e.x1 = fx + w * 0.5f;
        e.y0 = hy;
        e.y1 = fy;
        e.health = p.health;
        e.dist = d;
        e.enemy = eng.have_local() ? (p.team != eng.local_team()) : true;
        std::memcpy(e.name, p.name, sizeof(e.name));
        e.name[sizeof(e.name) - 1] = '\0';
        out.push_back(e);
    }
}

void Features::aimbot(const Engine& eng, const Config& cfg, int sw, int sh) {
    if (!cfg.aim_enabled || !eng.inited() || !eng.have_local()) return;
    if (!(GetAsyncKeyState(cfg.aim_key) & 0x8000)) return;

    const float cx = static_cast<float>(sw) * 0.5f;
    const float cy = static_cast<float>(sh) * 0.5f;
    const float fov2 = cfg.aim_fov_px * cfg.aim_fov_px;

    const Vec3 lp = eng.local_pos();
    float best = 1e9f;
    float tx = 0.f, ty = 0.f;
    bool found = false;

    for (const Player& p : eng.players()) {
        if (!usable(p, cfg, eng, cfg.aim_team_check)) continue;
        const float world_d = dist3(lp, p.pos) * cfg.units_to_m;
        if (world_d > cfg.aim_max_dist) continue;

        Vec3 aim = p.pos;
        if (cfg.aim_head) aim.z += cfg.box_height * 0.9f;

        float sx, sy;
        if (!eng.world_to_screen(aim, sx, sy)) continue;

        const float dx = sx - cx, dy = sy - cy;
        const float d2 = dx * dx + dy * dy;
        if (d2 > fov2) continue;

        float score = d2;
        if (cfg.target_mode == 1) score = world_d;
        else if (cfg.target_mode == 2) score = p.health * 10.f + d2 * 0.0001f;

        if (score >= best) continue;
        best = score;
        tx = dx;
        ty = dy;
        found = true;
    }

    if (!found) return;
    const float smooth = cfg.aim_smooth < 1.f ? 1.f : cfg.aim_smooth;
    mouse_move(tx / smooth, ty / smooth);
}

void Features::triggerbot(const Engine& eng, const Config& cfg, int sw, int sh) {
    const bool held = (GetAsyncKeyState(cfg.trigger_key) & 0x8000) != 0;
    if (!held) {
        if (trigger_held_) { mouse_button(false); trigger_held_ = false; }
        return;
    }
    if (!cfg.trigger_enabled || !eng.inited() || !eng.have_local()) return;

    const ULONGLONG now = GetTickCount64();
    if (now < trigger_at_) return;

    const float cx = static_cast<float>(sw) * 0.5f;
    const float cy = static_cast<float>(sh) * 0.5f;
    const float r = cfg.trigger_radius_px;

    for (const Player& p : eng.players()) {
        if (!usable(p, cfg, eng, cfg.trigger_team_check)) continue;

        Vec3 aim = p.pos;
        if (cfg.aim_head) aim.z += cfg.box_height * 0.9f;

        float sx, sy;
        if (!eng.world_to_screen(aim, sx, sy)) continue;
        if (std::fabs(sx - cx) > r || std::fabs(sy - cy) > r) continue;

        mouse_button(true);
        trigger_held_ = true;
        trigger_at_ = now + static_cast<ULONGLONG>(cfg.trigger_delay_ms);
        return;
    }
}
