#include "manager.h"
#include "guard.h"

#include <algorithm>
#include <bit>
#include <cstdlib>
#include <fstream>
#include <sstream>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#else
#  include <dlfcn.h>
#  include <sys/stat.h>
#endif

namespace shvi::script {

namespace fs = std::filesystem;

fs::path ModuleFolder(const void* address) {
#if defined(_WIN32)
    HMODULE m = nullptr;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, static_cast<LPCWSTR>(address), &m)) {
        wchar_t buf[MAX_PATH * 4];
        DWORD n = GetModuleFileNameW(m, buf, static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])));
        if (n) return fs::path(std::wstring(buf, n)).parent_path();
    }
#else
    Dl_info info;
    if (dladdr(address, &info) && info.dli_fname) return fs::absolute(fs::path(info.dli_fname)).parent_path();
#endif
    return fs::current_path();
}

fs::path DefaultScriptsDir(const void* inModule) {
    if (const char* env = std::getenv("SHVI_SCRIPTS")) {
        if (*env) return fs::path(env);
    }
    return ModuleFolder(inModule).parent_path() / "scripts";  // <shvi>\plugins\x.asi -> <shvi>\scripts
}

bool ReadTextFile(const fs::path& p, std::string& out) {
    std::ifstream f(p, std::ios::binary);
    if (!f) return false;
    std::ostringstream ss;
    ss << f.rdbuf();
    out = ss.str();
    if (out.size() >= 3 && static_cast<unsigned char>(out[0]) == 0xEF && static_cast<unsigned char>(out[1]) == 0xBB && static_cast<unsigned char>(out[2]) == 0xBF) out.erase(0, 3);  // UTF-8 BOM
    return true;
}

Manager::Manager(Env& env, ManagerConfig cfg) : env_(env), cfg_(std::move(cfg)) { dir_ = DefaultScriptsDir(reinterpret_cast<const void*>(&ReadTextFile)); }
Manager::~Manager() { Shutdown(); }

bool Manager::HasExt(const fs::path& p) const {
    const std::string x = p.extension().string();
    return std::find(cfg_.extensions.begin(), cfg_.extensions.end(), x) != cfg_.extensions.end();
}

std::vector<fs::path> Manager::Discover() const {
    std::error_code ec;
    return Discover(ec);
}

std::vector<fs::path> Manager::Discover(std::error_code& ec) const {
    std::vector<fs::path> found;
    fs::directory_iterator it(dir_, ec), end;
    if (ec) {
        std::error_code check;
        if (!fs::exists(dir_, check) && !check) ec.clear();
        return {};
    }
    for (; it != end; it.increment(ec)) {
        const auto status = it->status(ec);
        if (ec && status.type() != fs::file_type::not_found) return {};
        if (fs::is_regular_file(status) && HasExt(it->path())) {
            found.push_back(it->path());
        } else if (fs::is_directory(status)) {
            for (const std::string& x : cfg_.extensions) {
                fs::path main = it->path() / ("main" + x);
                const auto entry = fs::status(main, ec);
                if (ec && entry.type() != fs::file_type::not_found) return {};
                if (fs::is_regular_file(entry)) { found.push_back(main); break; }
            }
        }
    }
    if (ec) return {};
    std::sort(found.begin(), found.end());
    return found;
}

int Manager::Start(void* module) {
    module_ = module;
    std::error_code ec;
    reload_ = !fs::exists(dir_ / "hot_reload.off", ec);
    return env_.api->script_register(module, &Manager::SupervisorMain, this);
}

void Manager::Shutdown() {
    shutdown_ = true;
    for (auto& [path, inst] : instances_) inst.stop = true;
}

void Manager::SupervisorMain(void* self) { static_cast<Manager*>(self)->Supervise(); }

void Manager::InstanceMain(void* p) {
    auto& [path, inst] = *static_cast<Instances::value_type*>(p);
    if (inst.stop) {
        inst.done = true;
        return;
    }
    Manager* m = inst.owner;
    const std::string name = path.lexically_relative(m->dir_).string();
    struct Job {
        Manager* m;
        const fs::path& path;
        const std::atomic<bool>& stop;
        const std::string& name;
    } job{m, path, inst.stop, name};
    ScriptScope scope(m->env_.runtime.c_str(), name);
    Fault fault;
    // A hardware fault in the script's interpreter or in a native it called ends this script, not the game.
    const bool ok = GuardedCall(
        [](void* p) {
            Job& j = *static_cast<Job*>(p);
            try {
                std::unique_ptr<ScriptEngine> engine = j.m->cfg_.make(j.m->env_, j.m->dir_);
                j.m->env_.Log("start " + j.name);
                engine->Run(j.path, j.stop);
                j.m->env_.Log("end " + j.name);
            } catch (const std::exception& e) {
                j.m->env_.Log(j.name + ": " + e.what());
            } catch (...) {
                j.m->env_.Log(j.name + ": unknown error");
            }
        },
        &job, &fault);
    if (!ok) m->env_.Log(name + ": script stopped after a " + Describe(fault) + "; the game and the other scripts go on");
    inst.done = true;
}

void Manager::Supervise() {
    env_.Log("scripts in " + dir_.string() + (reload_ ? " (reload on save)" : ""));
    while (!shutdown_) {
        std::error_code ec;
        const auto found = Discover(ec);
        if (!ec) Refresh(found);
        env_.api->script_wait(1000);
    }
}

std::optional<Manager::FileStamp> Manager::ReadStamp(const fs::path& path) {
    FileStamp stamp{};
#if defined(_WIN32)
    // Query the same file even if an editor replaces the path during the scan.
    constexpr DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    HANDLE file = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, share, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return std::nullopt;
    BY_HANDLE_FILE_INFORMATION info{};
    FILE_ID_INFO id{};
    const bool ok = GetFileInformationByHandle(file, &info) != FALSE;
    const bool hasId = GetFileInformationByHandleEx(file, FileIdInfo, &id, sizeof(id)) != FALSE;
    CloseHandle(file);
    if (!ok || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return std::nullopt;

    auto combine = [](DWORD high, DWORD low) { return (std::uint64_t{high} << 32) | low; };
    stamp.modified = combine(info.ftLastWriteTime.dwHighDateTime, info.ftLastWriteTime.dwLowDateTime);
    stamp.size = combine(info.nFileSizeHigh, info.nFileSizeLow);
    if (hasId) stamp.id = FileId{id.VolumeSerialNumber, std::bit_cast<decltype(FileId::index)>(id.FileId)};
#else
    struct stat info{};
    if (::stat(path.c_str(), &info) != 0 || !S_ISREG(info.st_mode)) return std::nullopt;
#  if defined(__APPLE__)
    const auto time = info.st_mtimespec;
#  else
    const auto time = info.st_mtim;
#  endif
    stamp.modified = static_cast<std::uint64_t>(time.tv_sec) * 1'000'000'000 + time.tv_nsec;
    stamp.size = static_cast<std::uint64_t>(info.st_size);
    stamp.id = FileId{static_cast<std::uint64_t>(info.st_dev), {info.st_ino, 0}};
#endif
    return stamp;
}

void Manager::Refresh(const std::vector<fs::path>& found) {
    for (auto& [path, inst] : instances_) {
        if (!std::binary_search(found.begin(), found.end(), path)) inst.stop = true;
    }
    // A fiber retains its map entry until it returns. Forget stopped entries even
    // if the file reappeared with its original timestamp while the fiber was asleep.
    std::erase_if(instances_, [](const auto& entry) { return entry.second.stop && entry.second.done; });

    for (const auto& path : found) {
        auto current = instances_.find(path);
        if (current != instances_.end() && (!reload_ || current->second.stop)) continue;
        const auto stamp = ReadStamp(path);
        if (!stamp) continue;
        if (current != instances_.end()) {
            auto& previous = current->second.stamp;
            if (!stamp->ChangedSince(previous)) {
                // Keep the last known identity across intermittent query failures.
                if (!previous.id) previous.id = stamp->id;
                continue;
            }
            if (!current->second.done) {
                current->second.stop = true;
                continue;
            }
        } else {
            current = instances_.try_emplace(path).first;
        }

        auto& inst = current->second;
        inst.stamp = *stamp;
        inst.owner = this;
        inst.done = false;
        if (env_.api->script_register(module_, &Manager::InstanceMain, &*current) != SHVI_OK)
            instances_.erase(current);
    }
}

}  // namespace shvi::script
