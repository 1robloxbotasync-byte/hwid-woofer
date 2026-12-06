# ROB RUN external + probe

Target: ROB RUN (Steam 4262460), Unity 6 IL2CPP, metadata v39, EasyAntiCheat (EOS).

## Build

    cmake -B build_cpp -A x64
    cmake --build build_cpp --config Release

Outputs in build_cpp/Release:
- robruncheat.exe   overlay, menu, ESP, aimbot, triggerbot, radar, injector
- probe.dll         injected IL2CPP class dumper

Driver: driver/build_driver.bat -> driver/robrun_driver.sys

## Order of operations

1. Build driver, load it (test signing or a mapper).
2. Start ROB RUN.
3. Start robruncheat.exe, INSERT for the menu.
4. Config tab -> "inject probe.dll". probe.dll writes probe_out.txt next to itself.
5. Open probe_out.txt: every class, every field offset, every static block address.
6. Fill config.ini with the player/registry/camera values.
7. Probe tab tests any chain live before you commit it.

## Driver IOCTLs

0x801 map process, 0x802 read, 0x803 write, 0x805 alloc, 0x806 thread,
0x807 query base. METHOD_BUFFERED, range checked, unload releases everything.

## Detection surface

- Reads go through the mapped view, not ReadProcessMemory, when the driver is loaded.
- Overlay window: random class name, no title, WDA_EXCLUDEFROMCAPTURE.
- Injection uses LoadLibraryW started by the driver's thread IOCTL, not CreateRemoteThread.
- Unsigned .sys is still unsigned: EAC's kernel driver can block the load itself.
