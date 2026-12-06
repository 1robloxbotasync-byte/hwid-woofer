cmake_minimum_required(VERSION 3.20)
project(robruncheat LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

include(FetchContent)
FetchContent_Declare(imgui
    GIT_REPOSITORY https://github.com/ocornut/imgui.git
    GIT_TAG        v1.90.9
    GIT_SHALLOW    TRUE)
FetchContent_MakeAvailable(imgui)

add_library(imgui_lib STATIC
    ${imgui_SOURCE_DIR}/imgui.cpp
    ${imgui_SOURCE_DIR}/imgui_draw.cpp
    ${imgui_SOURCE_DIR}/imgui_tables.cpp
    ${imgui_SOURCE_DIR}/imgui_widgets.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_dx11.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_win32.cpp)
target_include_directories(imgui_lib PUBLIC
    ${imgui_SOURCE_DIR}
    ${imgui_SOURCE_DIR}/backends)
target_link_libraries(imgui_lib PUBLIC d3d11 dxgi)

add_executable(robruncheat WIN32
    src/main.cpp
    src/mem.cpp
    src/driver.cpp
    src/config.cpp
    src/engine.cpp
    src/features.cpp
    src/inject.cpp
    src/http.cpp
    src/hash.cpp
    src/updater.cpp
    src/overlay.cpp)
target_include_directories(robruncheat PRIVATE src)
target_link_libraries(robruncheat PRIVATE imgui_lib d3d11 dxgi dwmapi user32 gdi32 winhttp bcrypt)
target_compile_options(robruncheat PRIVATE /W4 /permissive- /MP)

# Injected probe: resolves IL2CPP classes by name inside the game and writes
# probe_out.txt next to the DLL.
add_library(probe SHARED internal/probe.cpp)
set_target_properties(probe PROPERTIES OUTPUT_NAME "probe" PREFIX "")
target_compile_options(probe PRIVATE /W4 /permissive- /MP)
target_link_libraries(probe PRIVATE user32)
