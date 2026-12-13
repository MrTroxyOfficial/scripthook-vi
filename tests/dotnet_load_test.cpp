// Exercise the .NET supervisor with real file locks and the simulator's clock.
#include "engine/host.h"
#include "engine/plugin_loader.h"

#include <windows.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

namespace fs = std::filesystem;
using namespace shvi::engine;

enum class Lock { Exclusive, FirstByte };

static void Check(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

static void Run(const fs::path& dir, const char* plugin, const char* probe, bool reload) {
    const auto script = dir / "locked.dll";
    fs::copy_file(probe, script);
    fs::copy_file(probe, dir / "other.dll");
    if (!reload) std::ofstream(dir / "hot_reload.off").close();
    Check(_putenv_s("SHVI_SCRIPTS", dir.string().c_str()) == 0, "cannot set scripts folder");

    std::uint64_t now = 0;
    int starts = 0, otherStarts = 0, badImages = 0, diagnostics = 0;
    HostConfig config;
    config.clock = [&] { return now; };
    config.log = [&](const char* text) {
        std::puts(text);
        const std::string_view line(text);
        if (line.ends_with("loaded locked.dll")) ++starts;
        if (line.ends_with("loaded other.dll")) ++otherStarts;
        if (line.find("BadImageFormatException") != std::string_view::npos) ++badImages;
        if (line.find("locked.dll:") != std::string_view::npos) ++diagnostics;
    };
    Host host(config);
    PluginSet plugins(host);
    Check(plugins.LoadFile(plugin) == SHVI_OK, "cannot load the .NET plugin");
    auto scan = [&](int count) {
        for (int i = 0; i < count; ++i) {
            host.Frame();
            host.Frame();  // Run any script registered by this scan.
            now += 1000;
        }
        Check(host.Scripts().Crashed() == 0, "a script or supervisor crashed");
    };
    auto scanLocked = [&](Lock lock) {
        const DWORD share = lock == Lock::FirstByte ? FILE_SHARE_READ : 0;
        HANDLE file = CreateFileW(script.c_str(), GENERIC_READ, share, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        Check(file != INVALID_HANDLE_VALUE, "cannot lock the script");
        std::unique_ptr<void, decltype(&CloseHandle)> handle(file, CloseHandle);
        if (lock == Lock::FirstByte) Check(LockFile(file, 0, 0, 1, 0), "cannot lock the first byte");
        scan(5);
        if (lock == Lock::FirstByte) Check(UnlockFile(file, 0, 0, 1, 0), "cannot unlock the first byte");
    };

    const auto stamp = fs::last_write_time(script);
    scanLocked(Lock::Exclusive);
    Check(starts == 0 && otherStarts == 1, "a locked script must not block other scripts");
    Check(diagnostics == 1, "a persistent lock should be reported once");
    Check(fs::last_write_time(script) == stamp, "unlock changed the timestamp");
    scan(1);
    Check(starts == 1, "the first scan after unlock must start the script");
    scan(2);
    Check(starts == 1, "the unlocked script must run once without a timestamp change");

    fs::last_write_time(script, stamp + std::chrono::seconds(5));
    scanLocked(Lock::FirstByte);
    Check(starts == 1, "the replacement ran while locked");
    const int expected = reload ? 2 : 1;
    Check(diagnostics == expected, "a rebuild must respect hot_reload.off");
    scan(3);
    Check(starts == expected, "unexpected number of starts after a locked rebuild");

    fs::remove(script);
    scan(1);
    std::ofstream(script) << "not an assembly";
    scanLocked(Lock::Exclusive);
    Check(badImages == 0, "attempted to parse a locked DLL");
    scan(4);
    Check(badImages == 1, "a bad image after a lock must be reported only once");
    Check(starts == expected && otherStarts == 1, "an unrelated script restarted");
}

int main(int argc, char** argv) {
    if (argc != 4 || (std::string_view(argv[3]) != "reload" && std::string_view(argv[3]) != "disabled")) return 2;
    const auto dir = fs::temp_directory_path() / ("shvi-dotnet-" + std::to_string(GetCurrentProcessId()));
    if (!fs::create_directory(dir)) return 1;
    int status = 0;
    try {
        Run(dir, argv[1], argv[2], std::string_view(argv[3]) == "reload");
    } catch (const std::exception& e) {
        std::fprintf(stderr, "FAIL: %s\n", e.what());
        status = 1;
    }
    fs::remove_all(dir);
    return status;
}
