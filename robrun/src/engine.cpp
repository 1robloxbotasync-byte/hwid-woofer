#include "engine.h"
#include <cmath>

namespace {

// Anything below 64k or above the user-mode ceiling is a bogus pointer.
bool plausible(uintptr_t p) {
    return p > 0x10000 && p < 0x00007FFFFFFFFFFFULL;
}

float dist3(const Vec3& a, const Vec3& b) {
    const float dx = a.x - b.x, dy = a.y - b.y, dz = a.z - b.z;
    return std::sqrt(dx * dx + dy * dy + dz * dz);
}

} // namespace

void Engine::init(const Config* cfg, uintptr_t module_base) {
    cfg_ = cfg;
    base_ = module_base;
    players_.clear();
    have_local_ = false;
    for (float& f : matrix_) f = 0.f;
}

uintptr_t Engine::resolve(const mem::Process& proc, uintptr_t rva,
                          const std::vector<uint64_t>& chain) const {
    if (!base_) return 0;
    uintptr_t cur = base_ + rva;
    if (!plausible(cur)) return 0;
    for (uint64_t off : chain) {
        const uintptr_t next = proc.read_ptr(cur + off);
        if (!plausible(next)) return 0;
        cur = next;
    }
    return cur;
}

void Engine::update(const mem::Process& proc) {
    players_.clear();
    have_local_ = false;
    if (!cfg_ || !base_ || !proc.alive()) return;

    const uintptr_t lp = resolve(proc, cfg_->local_player_rva, cfg_->local_player_chain);
    if (lp) {
        Vec3 pos{};
        if (proc.read(lp + cfg_->off_pos, pos)) {
            local_ = pos;
            have_local_ = true;
        }
        local_team_ = proc.read_or<int>(lp + cfg_->off_team, 0);
    }

    // A stale matrix draws nothing rather than drawing garbage.
    if (!proc.read(base_ + cfg_->view_matrix_rva, matrix_, sizeof(matrix_))) {
        for (float& f : matrix_) f = 0.f;
    }

    const uintptr_t list = resolve(proc, cfg_->entity_list_rva, cfg_->entity_list_chain);
    if (!list) return;

    int count = proc.read_or<int>(list + cfg_->entity_count_off, 0);
    if (count <= 0) return;
    if (count > cfg_->max_entities) count = cfg_->max_entities;

    players_.reserve(static_cast<size_t>(count));
    for (int i = 0; i < count; ++i) {
        const uintptr_t ent = proc.read_ptr(list + static_cast<uint64_t>(i) * cfg_->entity_stride);
        if (!plausible(ent)) continue;

        Player p;
        p.addr = ent;
        if (!proc.read(ent + cfg_->off_pos, p.pos)) continue;
        if (p.pos.x == 0.f && p.pos.y == 0.f && p.pos.z == 0.f) continue;
        if (!std::isfinite(p.pos.x) || !std::isfinite(p.pos.y) || !std::isfinite(p.pos.z)) continue;

        p.health  = proc.read_or<float>(ent + cfg_->off_health, 100.f);
        p.team    = proc.read_or<int>(ent + cfg_->off_team, 0);
        p.dormant = cfg_->off_dormant ? proc.read_or<uint8_t>(ent + cfg_->off_dormant, 0) != 0 : false;
        if (cfg_->off_name) proc.read(ent + cfg_->off_name, p.name, sizeof(p.name) - 1);

        players_.push_back(p);
    }
}

bool Engine::world_to_screen(const Vec3& w, float& sx, float& sy) const {
    const float* m = matrix_;
    float cx = 0.f, cy = 0.f, cw = 0.f;

    if (cfg_ && cfg_->matrix_mode == 1) {
        // Transposed layout (Unreal): translation lives in the last column.
        cw = m[12] * w.x + m[13] * w.y + m[14] * w.z + m[15];
        if (cw < 0.001f) return false;
        cx = (m[0] * w.x + m[1] * w.y + m[2] * w.z + m[3]) / cw;
        cy = (m[4] * w.x + m[5] * w.y + m[6] * w.z + m[7]) / cw;
    } else {
        // Row-vector layout (Unity / D3D convention).
        cw = m[3] * w.x + m[7] * w.y + m[11] * w.z + m[15];
        if (cw < 0.001f) return false;
        cx = (m[0] * w.x + m[4] * w.y + m[8] * w.z + m[12]) / cw;
        cy = (m[1] * w.x + m[5] * w.y + m[9] * w.z + m[13]) / cw;
    }

    if (cx < -1.f || cx > 1.f || cy < -1.f || cy > 1.f) return false;
    sx = (static_cast<float>(sw_) * 0.5f) * (cx + 1.f);
    sy = (static_cast<float>(sh_) * 0.5f) * (1.f - cy);
    return true;
}
