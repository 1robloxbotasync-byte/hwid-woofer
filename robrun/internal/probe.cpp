// probe.dll - runs inside ROB RUN, resolves IL2CPP classes by name, and writes
// every class, field offset and static-field address to a text file. That file
// is what fills config.ini without guessing.
#include <windows.h>
#include <cstdio>
#include <string>
#include <vector>

namespace {

typedef void* (__stdcall* DomainGet)();
typedef void** (__stdcall* DomainGetAssemblies)(void*, size_t*);
typedef void* (__stdcall* AssemblyGetImage)(void*);
typedef size_t (__stdcall* ImageGetClassCount)(void*);
typedef void* (__stdcall* ImageGetClass)(void*, size_t);
typedef const char* (__stdcall* ClassGetName)(void*);
typedef const char* (__stdcall* ClassGetNamespace)(void*);
typedef void* (__stdcall* ClassGetFields)(void*, void**);
typedef const char* (__stdcall* FieldGetName)(void*);
typedef size_t (__stdcall* FieldGetOffset)(void*);
typedef void* (__stdcall* ClassGetStaticData)(void*);

struct Api {
    DomainGet domain_get = nullptr;
    DomainGetAssemblies domain_get_assemblies = nullptr;
    AssemblyGetImage assembly_get_image = nullptr;
    ImageGetClassCount image_get_class_count = nullptr;
    ImageGetClass image_get_class = nullptr;
    ClassGetName class_get_name = nullptr;
    ClassGetNamespace class_get_namespace = nullptr;
    ClassGetFields class_get_fields = nullptr;
    FieldGetName field_get_name = nullptr;
    FieldGetOffset field_get_offset = nullptr;
    ClassGetStaticData class_get_static_data = nullptr;
    bool ok = false;
};

template <typename T>
T bind(HMODULE mod, const char* name) {
    return reinterpret_cast<T>(GetProcAddress(mod, name));
}

Api load_api() {
    Api a;
    HMODULE ga = GetModuleHandleA("GameAssembly.dll");
    if (!ga) return a;
    a.domain_get = bind<DomainGet>(ga, "il2cpp_domain_get");
    a.domain_get_assemblies = bind<DomainGetAssemblies>(ga, "il2cpp_domain_get_assemblies");
    a.assembly_get_image = bind<AssemblyGetImage>(ga, "il2cpp_assembly_get_image");
    a.image_get_class_count = bind<ImageGetClassCount>(ga, "il2cpp_image_get_class_count");
    a.image_get_class = bind<ImageGetClass>(ga, "il2cpp_image_get_class");
    a.class_get_name = bind<ClassGetName>(ga, "il2cpp_class_get_name");
    a.class_get_namespace = bind<ClassGetNamespace>(ga, "il2cpp_class_get_namespace");
    a.class_get_fields = bind<ClassGetFields>(ga, "il2cpp_class_get_fields");
    a.field_get_name = bind<FieldGetName>(ga, "il2cpp_field_get_name");
    a.field_get_offset = bind<FieldGetOffset>(ga, "il2cpp_field_get_offset");
    a.class_get_static_data = bind<ClassGetStaticData>(ga, "il2cpp_class_get_static_field_data");
    a.ok = a.domain_get && a.domain_get_assemblies && a.assembly_get_image &&
           a.image_get_class_count && a.image_get_class && a.class_get_name &&
           a.class_get_fields && a.field_get_name && a.field_get_offset;
    return a;
}

std::string out_path() {
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring p(self);
    const size_t slash = p.find_last_of(L"\\/");
    if (slash != std::wstring::npos) p = p.substr(0, slash + 1);
    p += L"probe_out.txt";
    char buf[MAX_PATH * 2]{};
    WideCharToMultiByte(CP_ACP, 0, p.c_str(), -1, buf, sizeof(buf), nullptr, nullptr);
    return std::string(buf);
}

DWORD WINAPI worker(LPVOID) {
    Api api = load_api();
    FILE* f = nullptr;
    const std::string path = out_path();
    if (fopen_s(&f, path.c_str(), "w") != 0 || !f) return 0;

    if (!api.ok) {
        std::fprintf(f, "GameAssembly exports missing - is this IL2CPP?\n");
        std::fclose(f);
        return 0;
    }

    void* domain = api.domain_get();
    if (!domain) {
        std::fprintf(f, "no domain\n");
        std::fclose(f);
        return 0;
    }

    size_t asm_count = 0;
    void** assemblies = api.domain_get_assemblies(domain, &asm_count);
    std::fprintf(f, "assemblies: %zu\n\n", asm_count);

    size_t total = 0;
    for (size_t i = 0; i < asm_count; ++i) {
        void* image = api.assembly_get_image(assemblies[i]);
        if (!image) continue;
        const size_t count = api.image_get_class_count(image);
        for (size_t c = 0; c < count; ++c) {
            void* klass = api.image_get_class(image, c);
            if (!klass) continue;
            const char* name = api.class_get_name(klass);
            const char* ns = api.class_get_namespace ? api.class_get_namespace(klass) : "";
            if (!name) continue;

            std::fprintf(f, "class %s%s%s\n", ns ? ns : "", (ns && *ns) ? "." : "", name);

            if (api.class_get_static_data) {
                void* statics = api.class_get_static_data(klass);
                if (statics) std::fprintf(f, "  statics @ %p\n", statics);
            }

            void* iter = nullptr;
            void* field = nullptr;
            while ((field = api.class_get_fields(klass, &iter)) != nullptr) {
                const char* fname = api.field_get_name(field);
                const size_t off = api.field_get_offset(field);
                std::fprintf(f, "  +0x%zX %s\n", off, fname ? fname : "?");
            }
            ++total;
        }
    }

    std::fprintf(f, "\ntotal classes: %zu\n", total);
    std::fclose(f);
    return 0;
}

} // namespace

BOOL APIENTRY DllMain(HMODULE mod, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(mod);
        HANDLE h = CreateThread(nullptr, 0, worker, nullptr, 0, nullptr);
        if (h) CloseHandle(h);
    }
    return TRUE;
}
