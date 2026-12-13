// PORTABLE. Finds, starts, reloads and stops the scripts of one language.
//
// Layout (next to the plugin that hosts the language, <shvi>\plugins\shvi_lua.asi):
//   <shvi>\scripts\hello.lua          a script: one file
//   <shvi>\scripts\pack\main.lua      a script: a folder with a main.<ext>; the rest of the folder is its library
// A script runs on a fiber of its own, like any plugin script. Saving a script file reloads it (the old
// instance stops at its next Wait), unless shvi\scripts\hot_reload.off exists.
#pragma once
#include "env.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <vector>

namespace shvi::script {

// What a language implements: run one script on the calling fiber until it ends or `stop` is set.
class ScriptEngine {
public:
    virtual ~ScriptEngine() = default;
    // `path`: the script's entry file; `dir`: the folder that holds it (for require / import).
    virtual void Run(const std::filesystem::path& path, const std::atomic<bool>& stop) = 0;
};

struct ManagerConfig {
    std::vector<std::string> extensions;  // ".lua"
    std::function<std::unique_ptr<ScriptEngine>(Env&, const std::filesystem::path& scriptsDir)> make;
};

class Manager {
public:
    Manager(Env& env, ManagerConfig cfg);
    ~Manager();
    // Registers the supervisor script under `module` (SHVI_THIS_MODULE). Returns a SHVI_* status.
    int Start(void* module);
    // Marks every instance stopped; the plugin is being unloaded.
    void Shutdown();
    const std::filesystem::path& ScriptsDir() const { return dir_; }
    // Scripts found in a folder, in start order (tests and tools).
    std::vector<std::filesystem::path> Discover() const;

private:
    struct FileId {
        std::uint64_t volume;
        std::array<std::uint64_t, 2> index;
        bool operator==(const FileId&) const = default;
    };
    struct FileStamp {
        std::uint64_t modified;
        std::uint64_t size;
        std::optional<FileId> id;

        bool ChangedSince(const FileStamp& previous) const {
            return modified != previous.modified || size != previous.size || (id && previous.id && id != previous.id);
        }
    };
    struct Instance {
        FileStamp stamp{};
        std::atomic<bool> stop{false}, done{false};
        Manager* owner = nullptr;
    };
    using Instances = std::map<std::filesystem::path, Instance>;
    static std::optional<FileStamp> ReadStamp(const std::filesystem::path& path);
    static void SupervisorMain(void* self);
    static void InstanceMain(void* inst);
    void Supervise();
    void Refresh(const std::vector<std::filesystem::path>& found);
    std::vector<std::filesystem::path> Discover(std::error_code& ec) const;
    bool HasExt(const std::filesystem::path& p) const;

    Env& env_;
    ManagerConfig cfg_;
    std::filesystem::path dir_;
    void* module_ = nullptr;
    Instances instances_;
    std::atomic<bool> shutdown_{false};
    bool reload_ = true;
};

// The folder of the binary that contains `address` (the plugin).
std::filesystem::path ModuleFolder(const void* address);
// <shvi>\scripts, honouring the SHVI_SCRIPTS environment variable (tests, tools).
std::filesystem::path DefaultScriptsDir(const void* inModule);
bool ReadTextFile(const std::filesystem::path& p, std::string& out);

}  // namespace shvi::script
