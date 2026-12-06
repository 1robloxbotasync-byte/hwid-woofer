#pragma once
#include "config.h"

namespace overlay {
// Creates the transparent overlay, attaches to the game, and blocks until the
// process exits. Returns 0 on a clean shutdown.
int run(Config* cfg);
}
