#include <windows.h>
#include "config.h"
#include "overlay.h"

int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) {
    SetProcessDPIAware();

    Config cfg;
    if (!cfg.load("config.ini")) {
        cfg.save("config.ini");
        cfg.load("config.ini");
    }

    return overlay::run(&cfg);
}
