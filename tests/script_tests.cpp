// Unit tests of the script core (src/script): name hashes, native name lookup, argument and result marshalling,
// the entity handle table and the GTA V-shaped helpers. The script manager runs on the simulator's scheduler.
#include "../runtimes/dotnet/host/net_request.h"
#include "engine/host.h"
#include "script/env.h"
#include "script/guard.h"
#include "script/hash.h"
#include "script/manager.h"

#include <chrono>
#include <cmath>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <cstdio>
#include <cstring>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

using namespace shvi::script;

static int g_failures = 0;
#define CHECK(c)                                                      \
    do {                                                              \
        if (!(c)) {                                                   \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);  \
            ++g_failures;                                             \
        }                                                             \
    } while (0)

// ---- a recording host
namespace {
std::uint64_t g_hash;
std::vector<std::uint64_t> g_pushed;
std::uint64_t g_ret[16];
std::vector<std::string> g_log;
std::vector<std::uint64_t> g_unbound;
std::uint64_t g_pointerOut[3];  // what a native writes through its first pointer argument, when set
bool g_writePointer = false;

void NativeInit(std::uint64_t h) { g_hash = h; g_pushed.clear(); }  // g_ret keeps what a test set for the next call
void NativePush(std::uint64_t v) { g_pushed.push_back(v); }
std::uint64_t* NativeCall() {
    if (g_writePointer && !g_pushed.empty())
        for (std::uint64_t v : g_pushed)
            if (v > 0x10000) {  // the pointer argument
                std::memcpy(reinterpret_cast<void*>(v), g_pointerOut, sizeof(g_pointerOut));
                break;
            }
    return g_ret;
}
int NativeExists(std::uint64_t h) {
    for (std::uint64_t u : g_unbound)
        if (u == h) return 0;
    return 1;
}
void Log(const char* s) { g_log.emplace_back(s); }
const char* GameName() { return "test"; }
std::uint32_t GameBuild() { return 7; }
int Blocked() { return 0; }
void Wait(std::uint32_t) {}

shvi_api MakeApi() {
    shvi_api a{};
    a.size = sizeof(shvi_api);
    a.abi_major = SHVI_ABI_MAJOR;
    a.abi_minor = SHVI_ABI_MINOR;
    a.log = Log;
    a.game_name = GameName;
    a.game_build = GameBuild;
    a.is_blocked = Blocked;
    a.script_wait = Wait;
    a.native_init = NativeInit;
    a.native_push64 = NativePush;
    a.native_call = NativeCall;
    a.native_exists = NativeExists;
    return a;
}

std::uint64_t F(float f) { return shvi_f2u(f); }

bool Call(Env& e, const char* name, const Args& args, Args& out) {
    const Function* f = e.Find(name);
    if (!f) return false;
    std::string err;
    bool ok = e.Call(*f, args, out, err);
    if (!ok) std::printf("call %s: %s\n", name, err.c_str());
    return ok;
}
}  // namespace

static void TestHashes() {
    // The rage.tools example model: its joaat is the hash the examples write as a literal.
    CHECK(Joaat("a_f_x_aa_activewear_casual_mixed_low_00") == 0xE674C64Fu);
    CHECK(Joaat("A_F_X_AA_ACTIVEWEAR_CASUAL_MIXED_LOW_00") == 0xE674C64Fu);  // case folds
    CHECK(Joaat("") == 0u);
    // Model keys from nativedb/db/1794606036/names/ped_models.tsv (mm3 low 64 bits of the lower-cased name).
    CHECK(Mm3("a_c_alligator_01") == 0xE16499EB1B7A6734ull);
    CHECK(Mm3("a_c_bat_01") == 0x75DC0C5E975003E9ull);
    CHECK(Mm3("A_C_BAT_01") == Mm3("a_c_bat_01"));
    CHECK(Mm3("a_f_x_aa_activewear_casual_mixed_low_00") != 0);
    static_assert(Joaat("a") == 0xCA2E9442u);  // usable at compile time
}

static void TestNames() {
    CHECK(PascalName("SET_ENTITY_COORDS") == "SetEntityCoords");
    CHECK(PascalName("_GET_ASPECT_RATIO") == "_GetAspectRatio");
    CHECK(NameKey("SET_ENTITY_COORDS") == NameKey("SetEntityCoords"));
    const Sig* a = FindSig("SET_ENTITY_COORDS");
    CHECK(a && std::strcmp(a->name, "SET_ENTITY_COORDS") == 0);
    CHECK(FindSig("SetEntityCoords") == a);
    CHECK(FindSig("setEntityCoords") == a);
    CHECK(FindSig("set_entity_coords") == a);
    CHECK(FindSig("NoSuchNative") == nullptr);
    std::size_t n = 0;
    Sigs(&n);
    CHECK(n > 2000);
    // Every signature explains its cell count.
    std::size_t bad = 0;
    const Sig* s = Sigs(&n);
    for (std::size_t i = 0; i < n; ++i) {
        unsigned cells = 0;
        for (const char* p = s[i].params; *p; ++p) cells += *p == '*' ? (++p, 1) : (*p == 'e' || *p == 'v') ? 2 : 1;
        if (cells != s[i].cells) ++bad;
    }
    CHECK(bad == 0);
}

static void TestMarshalling() {
    shvi_api api = MakeApi();
    Env env(&api, "test");

    // Vector3 arguments are flat x, y, z (entity = two cells, bool = 0/1, float = bits).
    g_pushed.clear();
    Args out;
    CHECK(Call(env, "SetEntityCoords", {Value::Int(0), Value::Float(1.5), Value::Float(2.5), Value::Float(3.5), Value::Bool(false), Value::Bool(false), Value::Bool(true), Value::Bool(false), Value::Float(0)}, out));
    CHECK(g_pushed.size() == 9);
    CHECK(g_hash == shvi_engine_hash("SET_ENTITY_COORDS"));
    CHECK(g_pushed.size() == 9 && g_pushed[2] == (F(1.5f) | (F(2.5f) << 32)) && g_pushed[3] == F(3.5f));
    CHECK(g_pushed.size() == 9 && g_pushed[6] == 1);

    // The same call with one vector value.
    CHECK(Call(env, "SET_ENTITY_COORDS", {Value::Int(0), Value::Vec(1.5f, 2.5f, 3.5f), Value::Bool(false), Value::Bool(false), Value::Bool(true), Value::Bool(false), Value::Float(0)}, out));
    CHECK(g_pushed.size() == 9 && g_pushed[2] == (F(1.5f) | (F(2.5f) << 32)));

    // A Vector3 result.
    g_ret[0] = F(1.0f) | (F(2.0f) << 32);
    g_ret[1] = F(3.0f);
    CHECK(Call(env, "GetEntityCoords", {Value::Int(0), Value::Bool(true)}, out));
    CHECK(out.size() == 1 && out[0].kind == Value::Kind::Vec && out[0].v[0] == 1.0f && out[0].v[1] == 2.0f && out[0].v[2] == 3.0f);

    // Entity results become int handles, the same reference the same handle, and handles go back as 16-byte references.
    g_ret[0] = 0xAAAA; g_ret[1] = 0xBBBB;
    CHECK(Call(env, "PlayerPedId", {}, out));
    CHECK(out.size() == 1 && out[0].kind == Value::Kind::Int && out[0].i == 1);
    const std::int64_t me = out[0].i;
    CHECK(Call(env, "PLAYER_PED_ID", {}, out) && out[0].i == me);
    g_ret[0] = 0xCCCC; g_ret[1] = 0xDDDD;
    CHECK(Call(env, "PlayerPedId", {}, out) && out[0].i == 2);
    CHECK(Call(env, "GetEntityHeading", {Value::Int(me)}, out));
    CHECK(g_pushed.size() == 2 && g_pushed[0] == 0xAAAA && g_pushed[1] == 0xBBBB);
    CHECK(Call(env, "GetEntityHeading", {Value::Int(0)}, out));  // 0 is the null reference
    CHECK(g_pushed.size() == 2 && g_pushed[0] == 0 && g_pushed[1] == 0);

    // Results: bool, float, int.
    g_ret[0] = 1;
    CHECK(Call(env, "DoesEntityExist", {Value::Int(me)}, out) && out.size() == 1 && out[0].kind == Value::Kind::Bool && out[0].i == 1);
    g_ret[0] = F(90.0f);
    CHECK(Call(env, "GetEntityHeading", {Value::Int(me)}, out) && out[0].kind == Value::Kind::Float && out[0].f == 90.0);

    // Out parameters come back after the result: GET_CURRENT_PED_WEAPON(ped, Hash* weapon, int, bool) -> bool, weapon.
    g_writePointer = true;
    g_pointerOut[0] = 0x1234;
    g_ret[0] = 1;
    CHECK(Call(env, "GetCurrentPedWeapon", {Value::Int(me), Value::Int(0), Value::Int(0), Value::Bool(false)}, out));
    CHECK(out.size() == 2 && out[0].kind == Value::Kind::Bool && out[1].i == 0x1234);
    g_writePointer = false;

    // A native the build does not bind logs once and still returns zeros.
    g_unbound.push_back(shvi_engine_hash("GET_ENTITY_HEADING"));
    g_log.clear();
    CHECK(Call(env, "GetEntityHeading", {Value::Int(me)}, out));
    CHECK(Call(env, "GetEntityHeading", {Value::Int(me)}, out));
    CHECK(g_log.size() == 1 && g_log[0].find("not bound") != std::string::npos);
    g_unbound.clear();
}

static void TestDotNetNativeReturn() {
    shvi_api api = MakeApi();
    api.native_call = [] {
        // Nonzero padding makes an oversized copy observable without reading outside the test array.
        static std::uint64_t slots[16] = {11, 22, 33, 44, 55};
        return slots;
    };

    NetRequest request{};
    request.n = 1;
    request.InvokeNative(&api);

    CHECK(request.ret[0] == 11 && request.ret[1] == 22 && request.ret[2] == 33 && request.ret[3] == 44);
    CHECK(request.ret[4] == 0);
}

static void TestModels() {
    shvi_api api = MakeApi();
    Env env(&api, "test");
    Args out;
    // GetHashKey returns the joaat and teaches the registry the 64-bit key behind it.
    CHECK(Call(env, "GetHashKey", {Value::Str("a_f_x_aa_activewear_casual_mixed_low_00")}, out));
    CHECK(out.size() == 1 && out[0].i == 0xE674C64F);
    const std::uint64_t key = Mm3("a_f_x_aa_activewear_casual_mixed_low_00");
    CHECK(Call(env, "RequestModel", {Value::Int(0xE674C64F)}, out));
    CHECK(g_hash == shvi_engine_hash("REQUEST_MODEL") && g_pushed.size() == 2 && g_pushed[0] == key);
    // A 64-bit key passes through; an unknown 32-bit hash stays as written.
    CHECK(Call(env, "RequestModel", {Value::Int(static_cast<std::int64_t>(key))}, out) && g_pushed[0] == key);
    CHECK(Call(env, "RequestModel", {Value::Int(0x11223344)}, out) && g_pushed[0] == 0x11223344);
    // Known ped names resolve without GetHashKey.
    CHECK(Call(env, "HasModelLoaded", {Value::Int(Joaat("a_c_alligator_01"))}, out) && g_pushed[0] == Mm3("a_c_alligator_01"));
    CHECK(Call(env, "GetModelKey", {Value::Str("a_c_alligator_01")}, out) && static_cast<std::uint64_t>(out[0].i) == 0xE16499EB1B7A6734ull);
}

static void TestSpawnNeedsKnownBuild() {
    shvi_api api = MakeApi();  // game_build() is 7: not a build the wrapper offsets are known for
    api.script_function_call = [](std::uint32_t, std::uint32_t, const std::uint64_t*, std::uint32_t, std::uint64_t*, std::uint32_t) { return 0; };
    api.script_object_pin = [](std::uint64_t, std::uint64_t*) { return 0; };
    Env env(&api, "test");
    g_log.clear();
    Args out;
    CHECK(Call(env, "CreatePed", {Value::Int(5), Value::Int(0xE674C64F), Value::Float(0), Value::Float(0), Value::Float(0), Value::Float(0), Value::Bool(true), Value::Bool(false)}, out));
    CHECK(out.size() == 1 && out[0].i == 0);
    bool said = false;
    for (const std::string& l : g_log)
        if (l.find("wrapper offsets are known for game build 1794606036, not 7") != std::string::npos) said = true;
    CHECK(said);
}

namespace {
struct PedCreateCall { std::uint64_t model; float x, y, z, heading; int calls; } g_pc;
int g_pcResult = SHVI_OK;
}  // namespace

static void TestSpawnPrefersPedCreate() {
    // ABI 1.12: a host with ped_create creates the ped itself, on any build; the wrapper path is not touched.
    shvi_api api = MakeApi();
    api.script_function_call = [](std::uint32_t, std::uint32_t, const std::uint64_t*, std::uint32_t, std::uint64_t*, std::uint32_t) { return -99; };
    api.script_object_pin = [](std::uint64_t, std::uint64_t*) { return 0; };
    api.ped_create = [](std::uint64_t model, float x, float y, float z, float heading, std::uint32_t, shvi_entity_ref* out) {
        g_pc = {model, x, y, z, heading, g_pc.calls + 1};
        if (g_pcResult != SHVI_OK) return g_pcResult;
        out->lo = 0x1111;
        out->hi = 0x2222;
        return SHVI_OK;
    };
    Env env(&api, "test");
    Args out;
    g_pc = {};
    g_pcResult = SHVI_OK;
    CHECK(Call(env, "CreatePed", {Value::Int(5), Value::Str("a_c_alligator_01"), Value::Float(1), Value::Float(2), Value::Float(3), Value::Float(180), Value::Bool(true), Value::Bool(false)}, out));
    CHECK(g_pc.calls == 1 && g_pc.model == Mm3("a_c_alligator_01") && g_pc.x == 1.0f && g_pc.y == 2.0f && g_pc.z == 3.0f);
    CHECK(std::fabs(g_pc.heading - 3.14159265f) < 1e-4f);  // degrees in, radians to the host
    CHECK(out.size() == 1 && out[0].i != 0);
    // A host that cannot on this build falls back to the wrapper (here: refused for build 7, so the handle is 0).
    g_pcResult = SHVI_E_UNSUPPORTED;
    g_log.clear();
    out.clear();
    CHECK(Call(env, "CreatePed", {Value::Int(5), Value::Int(0xE674C64F), Value::Float(0), Value::Float(0), Value::Float(0), Value::Float(0), Value::Bool(true), Value::Bool(false)}, out));
    CHECK(g_pc.calls == 2 && out.size() == 1 && out[0].i == 0);
    bool fellBack = false;
    for (const std::string& l : g_log)
        if (l.find("wrapper offsets are known for game build") != std::string::npos) fellBack = true;
    CHECK(fellBack);
    // Any other failure is the answer: no second attempt through the wrapper.
    g_pcResult = SHVI_E_FAILED;
    g_log.clear();
    out.clear();
    CHECK(Call(env, "CreatePed", {Value::Int(5), Value::Int(0xE674C64F), Value::Float(0), Value::Float(0), Value::Float(0), Value::Float(0), Value::Bool(true), Value::Bool(false)}, out));
    CHECK(out.size() == 1 && out[0].i == 0);
    bool said = false;
    for (const std::string& l : g_log)
        if (l.find("the host could not create the ped") != std::string::npos) said = true;
    CHECK(said);
}

static void TestLookup() {
    shvi_api api = MakeApi();
    Env env(&api, "test");
    CHECK(env.Find("PED.CREATE_PED") == env.Find("CreatePed"));
    CHECK(env.Find("PED::CREATE_PED") == env.Find("CreatePed"));
    CHECK(env.Find("CreatePed") && env.Find("CreatePed")->compat);          // GTA V's CreatePed is a compat function
    CHECK(env.Find("GetHashKey") && env.Find("GetHashKey")->compat);
    CHECK(env.Find("Joaat") && env.Find("joaat") == env.Find("Joaat"));
    CHECK(env.Find("SetEntityCoords") && env.Find("SetEntityCoords")->sig);
    CHECK(env.Find("DefinitelyNotANative") == nullptr);
    // Compat names shadow the native with the same spelling as a global, never as a namespace member.
    bool shadowed = false;
    for (const Function& f : env.Functions())
        if (f.sig && std::strcmp(f.sig->name, "GET_HASH_KEY") == 0) shadowed = f.shadowed;
    CHECK(shadowed);
}

// ---- the game-code functions (ABI 1.14) for Lua and JavaScript
namespace {
std::uint64_t Sum3(std::uint64_t a, std::uint64_t b, std::uint64_t c) { return a + b + c; }
unsigned char g_image[32];
void* FakeImage(std::size_t* size) { if (size) *size = sizeof(g_image); return g_image; }
void* FakeFind(const char* pattern, std::uint32_t* matches) {
    const bool hit = std::strcmp(pattern, "48 8D ? E8") == 0;
    if (matches) *matches = hit ? 1 : 0;
    return hit ? g_image + 4 : nullptr;
}
int FakeCall(void* fn, std::uint32_t flags, const std::uint64_t* args, std::uint32_t argc, std::uint64_t* ret) {
    if (flags) return SHVI_E_UNSUPPORTED;
    if (argc != 3) return SHVI_E_INVALID_ARG;
    *ret = reinterpret_cast<std::uint64_t (*)(std::uint64_t, std::uint64_t, std::uint64_t)>(fn)(args[0], args[1], args[2]);
    return SHVI_OK;
}
void* g_hookTarget = nullptr;
void* g_hookDetour = nullptr;
int g_unhooks = 0;
int FakeHook(void*, void* target, void* detour, void** original) {
    g_hookTarget = target;
    g_hookDetour = detour;
    *original = target;  // the fake "game function" is the target itself
    return SHVI_OK;
}
int FakeUnhook(void* target) { if (target == g_hookTarget) ++g_unhooks; return SHVI_OK; }
std::int64_t I(void* p) { return static_cast<std::int64_t>(reinterpret_cast<std::uintptr_t>(p)); }
}  // namespace

static void TestGameCode() {
    shvi_api api = MakeApi();
    api.game_image = FakeImage;
    api.game_find = FakeFind;
    api.game_call = FakeCall;
    api.game_hook = FakeHook;
    api.game_unhook = FakeUnhook;
    {
        Env env(&api, "test");
        Args out;
        CHECK(Call(env, "GameImage", {}, out) && out.size() == 2 && out[0].i == I(g_image) && out[1].i == sizeof(g_image));
        out.clear();
        CHECK(Call(env, "GameFind", {Value::Str("48 8D ? E8")}, out) && out[0].i == I(g_image + 4) && out[1].i == 1);
        out.clear();
        CHECK(Call(env, "GAME_FIND", {Value::Str("CC")}, out) && out[0].i == 0 && out[1].i == 0);

        // Memory: a block, integers of each size, a float, a string, a relative operand.
        out.clear();
        CHECK(Call(env, "MemoryAlloc", {Value::Int(32)}, out) && out[0].i != 0);
        const Value mem = out[0];
        CHECK(Call(env, "MemoryWrite", {mem, Value::Int(0x1122334455667788), Value::Int(8)}, out));
        out.clear();
        CHECK(Call(env, "MemoryRead", {mem, Value::Int(4)}, out) && out[0].i == 0x55667788);
        out.clear();
        CHECK(Call(env, "MemoryRead", {mem}, out) && out[0].i == 0x1122334455667788);
        CHECK(Call(env, "MemoryWriteFloat", {mem, Value::Float(1.5)}, out));
        out.clear();
        CHECK(Call(env, "MemoryReadFloat", {mem}, out) && out[0].f == 1.5);
        CHECK(Call(env, "MemoryWrite", {mem, Value::Int(0x10), Value::Int(4)}, out));
        out.clear();
        CHECK(Call(env, "GameRelative", {mem, Value::Int(1)}, out) && out[0].i == mem.i + 4 + 1 + 0x10);
        CHECK(Call(env, "MemoryFree", {mem}, out));
        out.clear();
        CHECK(Call(env, "MemoryAllocString", {Value::Str("phone")}, out));
        const Value text = out[0];
        out.clear();
        CHECK(Call(env, "MemoryReadString", {text}, out) && out[0].s == "phone");
        CHECK(Call(env, "MemoryFree", {text}, out));
        std::string err;
        out.clear();
        CHECK(!env.Call(*env.Find("MemoryRead"), {Value::Int(8), Value::Int(3)}, out, err) && !err.empty());  // a size that is not one

        // A call: arguments in, the result out, a refusal as an error.
        void* sum = reinterpret_cast<void*>(&Sum3);
        out.clear();
        CHECK(Call(env, "GameCall", {Value::Int(I(sum)), Value::Int(40), Value::Int(1), Value::Int(1)}, out) && out[0].i == 42);
        out.clear();
        err.clear();
        CHECK(!env.Call(*env.Find("GameCallInScriptHeap"), {Value::Int(I(sum)), Value::Int(1), Value::Int(1), Value::Int(1)}, out, err));
        CHECK(err.find("not supported") != std::string::npos);

        // A hook: the detour notes the call and runs the game's function, or answers for it.
        CHECK(Call(env, "GameHook", {Value::Int(I(sum))}, out) && g_hookTarget == sum && g_hookDetour != nullptr);
        auto detour = reinterpret_cast<std::uint64_t (*)(std::uint64_t, std::uint64_t, std::uint64_t)>(g_hookDetour);
        CHECK(detour(1, 2, 3) == 6);
        out.clear();
        CHECK(Call(env, "GameHookCalls", {Value::Int(I(sum))}, out) && out.size() == 2 && out[0].items.size() == 1 && out[1].i == 0);
        CHECK(out[0].items[0].items.size() == 6 && out[0].items[0].items[0].i == 1 && out[0].items[0].items[2].i == 3);
        out.clear();
        CHECK(Call(env, "GameHookCalls", {Value::Int(I(sum))}, out) && out[0].items.empty());  // read once
        CHECK(Call(env, "GameHookReturn", {Value::Int(I(sum)), Value::Int(99)}, out));
        CHECK(detour(1, 2, 3) == 99);
        CHECK(Call(env, "GameHookReturn", {Value::Int(I(sum))}, out));
        CHECK(detour(1, 2, 3) == 6);
        for (int i = 0; i < 300; ++i) detour(static_cast<std::uint64_t>(i), 0, 0);  // more than the queue keeps
        out.clear();
        CHECK(Call(env, "GameHookCalls", {Value::Int(I(sum))}, out) && out[0].items.size() == 256 && out[1].i == 46);
        CHECK(out[0].items.back().items[0].i == 299);
        out.clear();
        err.clear();
        CHECK(!env.Call(*env.Find("GameHookCalls"), {Value::Int(1234)}, out, err) && !err.empty());  // not a hook of ours
        out.clear();
        CHECK(Call(env, "GameUnhook", {Value::Int(I(sum))}, out) && out[0].i == 1 && g_unhooks == 1);
        out.clear();
        CHECK(Call(env, "GameUnhook", {Value::Int(I(sum))}, out) && out[0].i == 0);
        CHECK(Call(env, "GameHook", {Value::Int(I(sum))}, out));  // left in place: the Env removes it
    }
    CHECK(g_unhooks == 2);

    // A host older than ABI 1.14: nothing found, calls and hooks refused with an error.
    shvi_api old = MakeApi();
    old.size = static_cast<std::uint32_t>(offsetof(shvi_api, game_find));
    Env env(&old, "test");
    Args out;
    std::string err;
    CHECK(Call(env, "GameFind", {Value::Str("48 8D ? E8")}, out) && out[0].i == 0);
    CHECK(!env.Call(*env.Find("GameCall"), {Value::Int(8)}, out, err) && err.find("ABI 1.14") != std::string::npos);
    err.clear();
    CHECK(!env.Call(*env.Find("GameHook"), {Value::Int(8)}, out, err) && err.find("ABI 1.14") != std::string::npos);
}

// ---- the script manager: discovery, start, reload on save
namespace {
struct StopSupervisor {};
int g_waitsLeft = 0;
std::vector<std::pair<shvi_script_fn, void*>> g_registered;
int RegisterScript(void*, shvi_script_fn fn, void* user) { g_registered.emplace_back(fn, user); return SHVI_OK; }
void CountedWait(std::uint32_t) { if (--g_waitsLeft < 0) throw StopSupervisor{}; }
int g_runs = 0;
using RunCounts = std::map<std::filesystem::path, int>;

class RecordingEngine final : public ScriptEngine {
public:
    explicit RecordingEngine(RunCounts& runs) : runs_(runs) {}
    void Run(const std::filesystem::path& path, const std::atomic<bool>& stop) override {
        ++runs_[path];
        if (path.filename() == "active.lua")
            while (!stop) shvi::engine::Scheduler::Wait(3000);
    }

private:
    RunCounts& runs_;
};
void Touch(const std::filesystem::path& p, const char* text) { std::ofstream(p) << text; }
}  // namespace

static void TestManager(bool reload) {
    namespace fs = std::filesystem;
    const auto id = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto root = fs::temp_directory_path() / ("shvi_script_test_" + std::to_string(id));
    if (!fs::create_directory(root)) throw std::runtime_error("Could not create script test directory");
    const auto dir = root / "scripts";
    fs::create_directories(dir / "pack");
    fs::create_directories(dir / "lib");  // a library folder without main.<ext>: not a script
    const auto script = dir / "a.lua";
    const auto main = dir / "pack" / "main.lua";
    const auto active = dir / "active.lua";
    if (!reload) Touch(dir / "hot_reload.off", "");
    Touch(script, "-- a");
    Touch(dir / "b.txt", "not a script");
    Touch(main, "-- pack");
    Touch(dir / "pack" / "util.lua", "-- library of pack");
#if defined(_WIN32)
    _putenv_s("SHVI_SCRIPTS", dir.string().c_str());
#else
    setenv("SHVI_SCRIPTS", dir.string().c_str(), 1);
#endif
    std::uint64_t now = 0;
    shvi::engine::HostConfig hostConfig;
    hostConfig.clock = [&] { return now; };
    hostConfig.log = Log;
    shvi::engine::Host host(hostConfig);
    shvi_api api = *host.Api();
    Env env(&api, "test");
    RunCounts runs;
    ManagerConfig cfg;
    cfg.extensions = {".lua"};
    cfg.make = [&](Env&, const fs::path&) { return std::make_unique<RecordingEngine>(runs); };
    Manager m(env, std::move(cfg));
    CHECK(m.ScriptsDir() == dir);
    CHECK(m.Discover().size() == 2);  // a.lua and pack/main.lua

    CHECK(m.Start(&m) == SHVI_OK);
    auto scan = [&](int passes = 1) {
        for (int i = 0; i < passes; ++i) {
            host.Frame();
            host.Frame();  // Run the scripts registered by this scan.
            now += 1000;
            CHECK(host.Scripts().Crashed() == 0);
        }
    };
    scan();
    CHECK(runs.size() == 2 && runs[script] == 1 && runs[main] == 1);
    const auto added = dir / "c.lua";
    Touch(added, "-- c");
    api.script_register = [](void*, shvi_script_fn, void*) { return SHVI_E_NOT_READY; };
    scan();
    CHECK(runs.count(added) == 0);
    api.script_register = host.Api()->script_register;
    scan();
    CHECK(runs[added] == 1);

    // A failed directory scan must not look like every script was deleted.
    fs::rename(dir, root / "saved");
    Touch(dir, "unavailable");
    scan();
    fs::remove(dir);
    fs::rename(root / "saved", dir);
    scan();
    CHECK(runs[script] == 1 && runs[main] == 1 && runs[added] == 1);

    // Save and restore the first of three finished scripts, including a backwards timestamp.
    const auto original = fs::last_write_time(script);
    int expected = 1;
    for (auto stamp : {original + std::chrono::seconds(5), original}) {
        fs::last_write_time(script, stamp);
        scan(2);
        if (reload) ++expected;
        CHECK(runs[script] == expected && runs[main] == 1 && runs[added] == 1);
    }

    // An in-place write can preserve the timestamp while changing the size.
    Touch(script, "-- longer");
    fs::last_write_time(script, original);
    scan(2);
    if (reload) ++expected;
    CHECK(runs[script] == expected);

    // Create the replacement first so both files have distinct identities.
    const auto replacement = dir / "replacement.tmp";
    Touch(replacement, "-- edited");
    fs::last_write_time(replacement, original);
    CHECK(fs::file_size(replacement) == fs::file_size(script));
    CHECK(fs::last_write_time(replacement) == fs::last_write_time(script));
    fs::remove(script);
    fs::rename(replacement, script);
    scan(2);
    if (reload) ++expected;
    CHECK(runs[script] == expected && runs[main] == 1 && runs[added] == 1);

    fs::remove(script);
    scan();
    Touch(script, "-- restored");
    fs::last_write_time(script, original);
    Touch(active, "-- active");
    scan();
    CHECK(runs[script] == expected + 1 && runs[active] == 1);

    // Two changes in one scan, then another save while the old fiber is still asleep.
    const auto activeStamp = fs::last_write_time(active);
    fs::last_write_time(main, fs::last_write_time(main) + std::chrono::seconds(5));
    fs::last_write_time(active, activeStamp + std::chrono::seconds(5));
    scan();
    CHECK(runs[main] == (reload ? 2 : 1) && runs[active] == 1);
    fs::last_write_time(active, activeStamp);
    scan();
    CHECK(runs[active] == 1);
    scan(3);
    const int starts = reload ? 2 : 1;
    CHECK(runs[active] == starts);

    fs::remove(active);
    scan();
    Touch(active, "-- recreated");
    fs::last_write_time(active, activeStamp);
    scan(4);
    CHECK(runs[active] == starts + 1);
    CHECK(host.Scripts().Live() == 2);  // supervisor and a single active script

    const auto pending = dir / "pending.lua";
    Touch(pending, "-- pending");
    host.Frame();
    m.Shutdown();
    now += 3000;
    host.Frame();
    CHECK(runs.count(pending) == 0);
    CHECK(host.Scripts().Live() == 0);
    fs::remove_all(root);
}

// ---- crash handling: a fault in a script ends that script only
namespace {
class FaultingEngine final : public ScriptEngine {
public:
    void Run(const std::filesystem::path& p, const std::atomic<bool>&) override {
        if (p.filename() == "bad.lua") {
            NativeScope n("SET_ENTITY_COORDS");
            volatile int* nothing = nullptr;
            *nothing = 1;  // a hardware fault, as a bad pointer in a native would be
        }
        if (p.filename() == "throws.lua") throw std::runtime_error("boom");
        ++g_runs;
    }
};
}  // namespace

static void TestCrashHandling() {
    namespace fs = std::filesystem;
    // GuardedCall: a normal call, a C++ exception passing through, and (MSVC) a hardware fault.
    int ran = 0;
    Fault f;
    CHECK(GuardedCall([](void* p) { ++*static_cast<int*>(p); }, &ran, &f) && ran == 1);
    bool thrown = false;
    try {
        GuardedCall([](void*) { throw std::runtime_error("x"); }, nullptr, &f);
    } catch (const std::runtime_error&) { thrown = true; }
    CHECK(thrown);
#if defined(_MSC_VER)
    CHECK(!GuardedCall([](void*) { *static_cast<volatile int*>(nullptr) = 1; }, nullptr, &f));
    CHECK(f.code == 0xC0000005u && !f.where.empty());
#endif
    {
        std::string name = "x.lua";
        ScriptScope s("lua", name);
        NativeScope n("GET_ENTITY_COORDS");
        CHECK(CurrentContext() == "lua x.lua, in native GET_ENTITY_COORDS");
    }
    CHECK(CurrentContext().empty());

    // The manager: a faulting script and a throwing script are logged and ended; the good script still runs.
    fs::path dir = fs::temp_directory_path() / "shvi_script_crash_test";
    fs::remove_all(dir);
    fs::create_directories(dir);
#if defined(_MSC_VER)
    Touch(dir / "bad.lua", "-");  // only where GuardedCall catches hardware faults (SEH): elsewhere it would end the test process
    const std::size_t expectRegistered = 4;  // the supervisor + 3 scripts
#else
    const std::size_t expectRegistered = 3;
#endif
    Touch(dir / "throws.lua", "-");
    Touch(dir / "good.lua", "-");
#if defined(_WIN32)
    _putenv_s("SHVI_SCRIPTS", dir.string().c_str());
#else
    setenv("SHVI_SCRIPTS", dir.string().c_str(), 1);
#endif
    shvi_api api = MakeApi();
    api.script_register = RegisterScript;
    api.script_wait = CountedWait;
    Env env(&api, "test");
    ManagerConfig cfg;
    cfg.extensions = {".lua"};
    cfg.make = [](Env&, const fs::path&) -> std::unique_ptr<ScriptEngine> { return std::make_unique<FaultingEngine>(); };
    Manager m(env, std::move(cfg));
    g_registered.clear();
    g_runs = 0;
    g_log.clear();
    m.Start(&dir);
    g_waitsLeft = 1;
    try { g_registered[0].first(g_registered[0].second); } catch (const StopSupervisor&) {}
    CHECK(g_registered.size() == expectRegistered);
    for (std::size_t i = 1; i < g_registered.size(); ++i) g_registered[i].first(g_registered[i].second);
    CHECK(g_runs == 1);
    bool threw = false, faulted = false;
    for (const std::string& l : g_log) {
        if (l.find("throws.lua: boom") != std::string::npos) threw = true;
        if (l.find("bad.lua: script stopped after a fault 0xC0000005") != std::string::npos && l.find("in native SET_ENTITY_COORDS") != std::string::npos) faulted = true;
    }
    CHECK(threw);
#if defined(_MSC_VER)
    CHECK(faulted);
#else
    (void)faulted;
#endif
    m.Shutdown();
    fs::remove_all(dir);
}

int main() {
    TestHashes();
    TestNames();
    TestMarshalling();
    TestDotNetNativeReturn();
    TestModels();
    TestLookup();
    TestGameCode();
    TestSpawnNeedsKnownBuild();
    TestSpawnPrefersPedCreate();
    TestManager(true);
    TestManager(false);
    TestCrashHandling();
    if (g_failures) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("script tests passed\n");
    return 0;
}
