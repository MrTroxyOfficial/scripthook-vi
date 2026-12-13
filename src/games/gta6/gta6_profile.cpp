// GAME-SPECIFIC: GTA VI.
//
// Two profiles:
//
//  * Gta6Xbox: the Xbox Series build (game_scarlett_master.exe, PE timestamp
//    1794606036, RSG-LLVM 0.0.55 / clang 19.1.7, GXDK April 2025). Every
//    pattern below was taken from that binary in IDA and is re-checked
//    offline by `shvi_scan devbuild\game_scarlett_master.exe`. The console
//    exe can't run on PC by itself, so this profile is mainly the verified
//    signature set and the engine-call table that a PC build will start from.
//    Tick: a MinHook detour on the script manager's update (Q7 option (b)).
//    Guard: the game-mode object's current/requested mode hashes (Q10);
//    Offline only while both hold the story-boot value. Both are derived
//    statically and have not been observed in a running game.
//
//  * Gta6PcPlaceholder: matches nothing until the PC build exists.
//
// What the Xbox binary showed (docs/RESEARCH_PLAN.md, Q4 findings, third pass):
//   - there IS a script VM, with a new ABI (outcome (b)):
//       script_call 0x143DE1F10 pushes args onto the thread's 8-byte-slot
//         stack (+0x90), saves/sets TLS +0x1478 = current script thread, and
//         runs the VM (thunk 0x143DE2540 -> 0x143DE2550);
//       the VM reads 16-bit opcodes and dispatches on (u16)(op * 0x3315)
//         through a 530-entry jump table (an opcode permutation, likely
//         per build), with operands de-obfuscated (xor/mul/pshufb);
//   - natives: VM case 139 calls handler = [native_base] + u32 operand;
//     there is no name/hash registry for them (Q5);
//   - the runtime is .NET-like: 102 built-in types registered under
//     joaat("System.Object") etc., programs are linked modules with imports
//     and their own types, and the engine has its own script patch system
//     (tail jumps, case 505). See games/gta6/vi_script.h and Q4 fourth pass;
//   - mission structure is also data: PSIN state machines keyed by
//     case-folded joaat (Leonida/docs/mission_logic.md);
//   - ScriptStore is a streaming asset store (type id 89);
//   - the script manager's per-frame update 0x1429DFAF0 is registered with
//     the game-skeleton registrar under hash 0x0B3A5867 (tick candidate, Q7).
// Engine functions are bound by signature through core/engine_call.h; RAGE
// handlers will join them once the VM's native dispatch is found.
#include "core/engine_call.h"
#include "core/game_profile.h"
#include "core/log.h"
#include "core/pattern.h"
#include "core/probes.h"
#include "games/gta6/gta6_mode.h"
#include "games/gta6/vi_ecs.h"
#include "games/gta6/vi_hud.h"
#include "games/gta6/vi_native_lock.h"
#include "games/gta6/vi_script.h"
#include "games/gta6/vi_vehicle_experiment.h"
#include "games/gta6/vi_native_task.h"
#include "games/gta6/vi_task_arena.h"
#include "games/gta6/vi_thread_context.h"
#include "games/gta6/vi_ui_adapters.h"
#include "core/native_table.h"
#include "engine/draw.h"

#include <unordered_map>
#include "shvi/shvi.h"
#include <mutex>
#include <MinHook.h>
#include <intrin.h>
#include <windows.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <string>

namespace shvi {
std::atomic<void (*)()> g_postPhysicsHook{};
namespace {

bool IEquals(std::wstring_view a, std::wstring_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i)
        if (std::towlower(a[i]) != std::towlower(b[i])) return false;
    return true;
}

namespace target {
constexpr std::string_view kStringHash = "string_hash";          // u32(const char*, u32 seed)
constexpr std::string_view kScriptStore = "script_store";        // streaming module object, type 89
constexpr std::string_view kParamFloat = "param_get_float";      // float(u32 hash)
constexpr std::string_view kParamInt = "param_get_int";          // i32(u32 hash)
constexpr std::string_view kParamVector = "param_get_vector";    // (out*, u32 hash), layout unverified
constexpr std::string_view kParamTable = "param_table";          // global the getters read
constexpr std::string_view kScriptCall = "script_call";          // (thread, fnRef*, argc, args*, ret*, retc)
constexpr std::string_view kScriptVmEntry = "script_vm_entry";   // VM run(thread), via its thunk
constexpr std::string_view kVmOpcodeMul = "vm_opcode_multiplier"; // VALUE: opcode = (u16)(raw * mul)
constexpr std::string_view kTlsScriptThread = "tls_script_thread"; // VALUE: TLS block offset of current thread
constexpr std::string_view kScriptMgrUpdate = "script_mgr_update"; // per-frame update, tick candidate (Q7)
constexpr std::string_view kGameModeObj = "game_mode_obj";        // address of the global holding the mode object*
constexpr std::string_view kModeLayout = "game_mode_layout";      // anchor: mov dword [rcx+48h], joaat("DefaultGameMode")
constexpr std::string_view kProgramLink = "script_program_link";  // void(program*): imports, types, engine patches
constexpr std::string_view kBuiltinTypes = "script_builtin_types"; // 102 x 136-byte type records
constexpr std::string_view kNativeBase = "script_native_base";    // global: handler = [base] + operand
constexpr std::string_view kOperandKeyA = "script_operand_key";   // 8-byte xor key for the first operand block
constexpr std::string_view kOperandMul = "script_operand_mul";    // u16 per-byte multiplier (0x6D)
// Script instances and the engine's run-as-script-thread scope (TASKS T1.3)
constexpr std::string_view kInstanceGet = "script_instance_get";   // instance*(program*, u32 tls slot): get or create
constexpr std::string_view kInstances = "script_instances";        // {u32 cap, u32 count, slot** items}; *item = instance*
constexpr std::string_view kScopeEnter = "script_scope_enter";     // (instance*, thread* or 0, scope*, bool activate, u32 id)
constexpr std::string_view kScopeLeave = "script_scope_leave";     // (scope*)
// Entities (TASKS T1.7/T1.8, vi_ecs.h)
constexpr std::string_view kEntityResolve = "entity_resolve";       // object*(const ref16*): any script object, or 0
constexpr std::string_view kEntityResolvePed = "entity_resolve_ped"; // object*(const ref16*): IsA(CPed) or 0
constexpr std::string_view kEntityMakeRef = "entity_make_ref";      // (object*, ref16* out, 2): object -> reference
constexpr std::string_view kEcsMainWorld = "ecs_main_world";        // world record the fixed-slot lookups read
constexpr std::string_view kPlayerPedObj = "player_ped_object";     // global: the player's CPed object* (0 when none)
constexpr std::string_view kPoolPeds = "pool_peds";                 // global: pool* holding CPed objects (vi_ecs.h pool::)
constexpr std::string_view kPoolVehicles = "pool_vehicles";         // global: pool* of the "Vehicles" pool config
constexpr std::string_view kPoolObjects = "pool_objects";           // global: pool* of the "Object" pool config
// Build id (T1.13): char[64] the platform init copies the title version into (0x143DA1560)
constexpr std::string_view kVersionString = "game_version_string";
// Streaming (T1.10): (strIndex* out, const char* path) -> strIndex of an already registered object, or
// 0x3FFFFF. Extension -> type -> module, slot 2 = find by name hash (ScriptStore's 0x141D3D110 only looks up).
constexpr std::string_view kStreamingFind = "streaming_find_object";
// Streaming registration (T1.10): module* modules[type]; a module (fwAssetStore-like) registers a
// name with vtable slot 28: AddSlot(module, strIndex* out, u32 nameHash), which pops a free slot and
// inserts name -> index into the module's name map (streaming_name_map_insert). Slot 2 finds.
constexpr std::string_view kStreamingModules = "streaming_modules";        // module* [type], index 255 = none
constexpr std::string_view kStreamingMapInsert = "streaming_name_map_insert"; // (map* = module + 0x80, u32 hash, u32 index)
// HUD text (ABI 1.8, vi_hud.h)
constexpr std::string_view kObjectiveSetText = "hud_objective_set_text"; // (objective*, const char*)
constexpr std::string_view kHudMessageCtor = "hud_message_ctor";         // msg*(msg*, fields*, scriptObject*)
constexpr std::string_view kStringAssign = "game_string_assign";         // (char** field, const char*)
constexpr std::size_t kModuleSlotFind = 2;   // (module, strIndex* out, {u32 kind, u32 hash}*) -> 0x3FFFFF if absent
constexpr std::size_t kModuleSlotAdd = 28;   // (module, strIndex* out, u32 hash), ScriptStore 0x142994200
}  // namespace target


std::vector<scan::Target> XboxTargets() {
    using namespace scan;
    std::vector<Target> t;
    // atStringHash-shaped: wrapper calls the partial hash, then the joaat
    // finalisation (key*9; key ^= key>>11; key += key<<15). The binary has
    // THREE wrappers of this exact shape. Called through `shvi_scan --hash`:
    // 0x144FC21D0 and 0x14221F180 both behave as atStringHash (case fold,
    // '\' = '/', quote-aware); 0x144DD1900 is a raw case-sensitive data hash.
    // Candidate 0 pins 0x144FC21D0's inner prologue (null check, '"' test);
    // candidate 1 is the bare shape, which leaves the two equivalent
    // functions and so stays ambiguous (by design: the scanner wants one).
    // Either way the validator calls the function and keeps only what equals Joaat().
    // That needs executable code: true in-game, and shvi_scan maps the image
    // executable before scanning.
    t.push_back({target::kStringHash,
                 {{"48 83 EC 28 E8 17 00 00 00 8D 04 C0 89 C1 C1 E9 0B 31 C1 89 C8 C1 E0 0F 01 C8 48 83 C4 28 C3 "
                   "CC 48 85 C9 74 ? 44 0F B6 01 89 D0 41 83 F8 22",
                   {}, "0x144FC21D0, Xbox ts 1794606036"},
                  {"48 83 EC 28 E8 ? ? ? ? 8D 04 C0 89 C1 C1 E9 0B 31 C1 89 C8 C1 E0 0F 01 C8 48 83 C4 28 C3",
                   {}, "bare wrapper shape; validator picks the case-folding one"}},
                 true,
                 [](std::uintptr_t fn) { return probes::StringHashMatchesJoaat(fn, nullptr); }});
    // ScriptStore static init: lea rcx, store; lea rdx, "ScriptStore"; mov r8d, 89; mov r9d, 1
    t.push_back({target::kScriptStore,
                 {{"48 8D 0D ? ? ? ? 48 8D 15 ? ? ? ? 41 B8 59 00 00 00 41 B9 01 00 00 00",
                   {Add(3), Rip()}, "0x149DD7BC8 via 0x145CD9BA0, Xbox ts 1794606036"},
                  {"48 8D 0D ? ? ? ? 48 8D 15 ? ? ? ? 41 B8 ? 00 00 00 41 B9 01 00 00 00 C7 44 24 28 31 00 00 00",
                   {Add(3), Rip()}, "type id changed"}},
                 true});
    // Hash-keyed parameter getters, called as `mov ecx, hash; call` from hot
    // SIMD code (0x1417CBB00). Value semantics unverified at runtime.
    t.push_back({target::kParamFloat,
                 {{"56 48 8B 15 ? ? ? ? 8B 02 48 85 C0 74 ? 41 89 C8 48 8B 52 08", {}, "0x141B89C10, Xbox ts 1794606036"}},
                 false});
    t.push_back({target::kParamInt,
                 {{"56 48 8B 15 ? ? ? ? 8B 42 20 48 85 C0 74 ? 41 89 C8 48 8B 52 28", {}, "0x141B89E10, Xbox ts 1794606036"}},
                 false});
    t.push_back({target::kParamVector,
                 {{"56 57 4C 8B 05 ? ? ? ? 41 8B 40 10 48 85 C0 74 ? 41 89 D1 4D 8B 40 18", {}, "0x141B89D10, Xbox ts 1794606036"}},
                 false});
    t.push_back({target::kParamTable,
                 {{"56 48 8B 15 ? ? ? ? 8B 02 48 85 C0 74 ? 41 89 C8 48 8B 52 08", {Add(4), Rip()},
                   "rip global read by param_get_float"}},
                 false});

    // --- script VM (outcome (b)); optional until the native path is known ---
    t.push_back({target::kScriptCall,
                 {{"41 57 41 56 41 54 56 57 55 53 48 83 EC 30 48 8B 41 08 48 89 CE 65 48 8B 0C 25 58 00 00 00 "
                   "4C 89 CB 44 89 C5 49 89 D6",
                   {}, "0x143DE1F10, Xbox ts 1794606036"},
                  // VIctory rewrites the 9-byte gs:[58h] read (call rel32 + 4-byte nop); same length.
                  {"41 57 41 56 41 54 56 57 55 53 48 83 EC 30 48 8B 41 08 48 89 CE ? ? ? ? ? ? ? ? ? "
                   "4C 89 CB 44 89 C5 49 89 D6",
                   {}, "same, TLS read rewritten by a host (VIctory)"}},
                 false});
    // mov r12,[r14+tls]; mov [r14+tls],rsi; call vm; mov [r14+tls],r12
    t.push_back({target::kScriptVmEntry,
                 {{"49 89 B6 ? ? ? ? E8 ? ? ? ? 4D 89 A6", {Add(8), Rip()}, "thunk 0x143DE2540 in script_call"}},
                 false});
    t.push_back({target::kTlsScriptThread,
                 {{"4C 8B 30 4D 8B A6 ? ? ? ? 49 89 B6 ? ? ? ? E8", {Add(6), ReadI32()},
                   "0x1478 in script_call, Xbox ts 1794606036"}},
                 false,
                 [](std::uintptr_t off) { return off >= 0x100 && off < 0x10000 && (off & 7) == 0; }});
    // movzx eax, word [rsi]; ...; imul eax, eax, MUL; movzx ebx, ax; jmp [r12+rbx*8]
    t.push_back({target::kVmOpcodeMul,
                 {{"0F B7 06 4C 89 FE 69 C0 ? ? ? ? 0F B7 D8 41 FF 24 DC", {Add(8), ReadI32()},
                   "0x3315 at 0x143DE266B, Xbox ts 1794606036"},
                  {"69 C7 ? ? ? ? 48 89 8C 24 ? ? ? ? 0F B7 D8 41 FF 24 DC", {Add(2), ReadI32()},
                   "first-dispatch copy at 0x143DE2601"}},
                 false,
                 [](std::uintptr_t mul) { return (mul & 1) != 0 && mul < 0x10000; }});  // odd = bijection on u16
    // lea rcx, update; mov edx, 0x0B3A5867; call skeleton_register (two update groups, same function)
    t.push_back({target::kScriptMgrUpdate,
                 {{"48 8D 0D ? ? ? ? BA 67 58 3A 0B E8", {Add(3), Rip()},
                   "0x1429DFAF0 registered in 0x1458A04D0 and 0x1458A1490"}},
                 false});

    // --- game mode (guard, Q10) ---
    // init phase 8: mov rcx, [g_mode]; add rsp, 28h; pop rdi; pop rsi; jmp setup (sub_141DB2820)
    t.push_back({target::kGameModeObj,
                 {{"48 8B 0D ? ? ? ? 48 83 C4 28 5F 5E E9", {Add(3), Rip()}, "qword_14AAE3B70, Xbox ts 1794606036"},
                  {"48 8B 35 ? ? ? ? 48 89 F1 E8 ? ? ? ? 8B 4E 40", {Add(3), Rip()}, "phase 16: mov rsi,[g]; ...; mov ecx,[rsi+40h]"}},
                 false});
    // sub_141B6B6B0: mov rsi, rcx; mov dword [rcx+48h], 31B22B23h. Proves the +0x48 field for this build.
    t.push_back({target::kModeLayout,
                 {{"48 89 CE C7 41 48 23 2B B2 31", {}, "0x141B6B6BE, Xbox ts 1794606036"}},
                 false});

    // --- script runtime (Q4 fourth pass); optional, used by the inventory and tools ---
    // cmp word [rcx+18h], 6Fh (resource version 111); int3; mov rax, [rsi+148h] (imports)
    t.push_back({target::kProgramLink,
                 {{"56 57 53 48 83 EC 30 66 83 79 18 6F 48 89 CE 74 01 CC 48 8B 86 48 01 00 00",
                   {}, "0x143E09470, Xbox ts 1794606036"}},
                 false});
    // &table[17 * i]: shl rcx, 7; lea rcx, [rcx+rax*8]; lea rax, table; add rax, rcx; ret
    t.push_back({target::kBuiltinTypes,
                 {{"89 C8 48 89 C1 48 C1 E1 07 48 8D 0C C1 48 8D 05 ? ? ? ? 48 01 C8 C3", {Add(16), Rip()},
                   "0x14ABC3CB0 via 0x14121E850, Xbox ts 1794606036"}},
                 false});
    // first program load: lea rcx, anchor; sub rcx, rax; mov [base], rcx
    t.push_back({target::kNativeBase,
                 {{"48 8D 0D ? ? ? ? 48 29 C1 48 89 0D", {Add(13), Rip()}, "0x1498C1810 in 0x141C18340, Xbox ts 1794606036"}},
                 false});
    // VM prologue: lea rsi, [rcx+2]; vpxor xmm0, xmm0, [key]; vpmovzxbw; vpmullw
    t.push_back({target::kOperandKeyA,
                 {{"48 8D 71 02 C5 F9 EF 05 ? ? ? ? C4 E2 79 30 C0 C5 F9 D5 C6", {Add(8), Rip()},
                   "0x146178EE0 in 0x143DE2550, Xbox ts 1794606036"}},
                 false});
    // VM prologue: vpbroadcastw xmm6, [mul]; mov rcx, [rax]
    t.push_back({target::kOperandMul,
                 {{"C4 E2 79 79 35 ? ? ? ? 48 8B 08 48 8B 40 08", {Add(5), Rip()}, "word_14615957C, Xbox ts 1794606036"}},
                 false});

    // --- script instances and thread scope (T1.3); optional, nothing uses them yet ---
    // gs:58h TLS block; lea r14, [rax+r8*8+0F80h]; mov rax, [same]; test; jz; cmp [rax+380h], rcx
    t.push_back({target::kInstanceGet,
                 {{"41 57 41 56 56 57 48 83 EC 28 65 48 8B 04 25 58 00 00 00 41 89 D0 48 8B 00 4E 8D B4 C0 ? ? 00 00 "
                   "4A 8B 84 C0 ? ? 00 00 48 85 C0 74 ? 48 39 88",
                   {}, "0x144EAC510, Xbox ts 1794606036"}},
                 false});
    // clear pass over all instances: mov esi, [vec+4]; test rsi,rsi; jz; mov rdi, [vec+8]
    t.push_back({target::kInstances,
                 {{"8B 35 ? ? ? ? 48 85 F6 74 ? 48 8B 3D ? ? ? ? 31 DB 48 8B 04 DF 48 8B 00", {Add(2), Rip(), Add(-4)},
                   "xmmword_1498FADC8 via 0x143EFA130, Xbox ts 1794606036"},
                  {"4D 89 3E E8 ? ? ? ? 8B 05 ? ? ? ? 3B 05", {Add(10), Rip(), Add(-4)}, "push in script_instance_get"}},
                 false});
    t.push_back({target::kScopeEnter,
                 {{"41 57 41 56 41 54 56 57 53 48 83 EC 28 4C 8D 7C 24 ? 49 89 CE 44 89 CB 4C 89 C7 48 89 D6 4C 89 F9 E8",
                   {}, "0x140066080, Xbox ts 1794606036"}},
                 false});
    // mov rsi,[rcx+10h]; ...; mov rax,[r14+tls]; cmp byte [rax+11h], 0
    t.push_back({target::kScopeLeave,
                 {{"41 56 56 57 55 53 48 83 EC 20 65 48 8B 04 25 58 00 00 00 48 8B 71 10 48 89 CF 4C 8B 30 49 8B 86 ? ? 00 00 "
                   "80 78 11 00",
                   {}, "0x140065FD0, Xbox ts 1794606036"},
                  // VIctory rewrites the 9-byte gs:[58h] read here too (seen live 2026-11-25): without this
                  // candidate the leave function is not found and the scope mode silently falls back to none.
                  {"41 56 56 57 55 53 48 83 EC 20 ? ? ? ? ? ? ? ? ? 48 8B 71 10 48 89 CF 4C 8B 30 49 8B 86 ? ? 00 00 "
                   "80 78 11 00",
                   {}, "same, TLS read rewritten by a host (VIctory)"}},
                 false});

    // --- entities (T1.7/T1.8); optional, used by the entity API ---
    // cmp qword [rcx], 0; jz; mov eax, [gen]; mov rsi, rcx; mov r15, FFFFFFFF00000000h; mov r12, 1_00000000h
    t.push_back({target::kEntityResolve,
                 {{"41 57 41 56 41 54 56 57 53 48 83 EC 38 48 83 39 00 0F 84 ? ? ? ? 8B 05 ? ? ? ? 48 89 CE "
                   "49 BF 00 00 00 00 FF FF FF FF 49 BC 00 00 00 00 01 00 00 00 48 8D 3D",
                   {}, "0x1404372D0, Xbox ts 1794606036"}},
                 false});
    // call entity_resolve; test; jz; mov rsi, rax; mov rax, [rax]; mov edx, atStringHash("CPed"); call [rax+8]
    t.push_back({target::kEntityResolvePed,
                 {{"56 48 83 EC 20 E8 ? ? ? ? 48 85 C0 74 ? 48 89 C6 48 8B 00 BA 59 16 82 94 48 89 F1 FF 50 08 "
                   "84 C0 74 ? 48 89 F0",
                   {}, "0x14526E340, Xbox ts 1794606036"}},
                 false});
    // zero a 16-byte temp; cmp r8d, 2; jz; cmp r8d, 1; jnz; mov rcx, rdi; call
    t.push_back({target::kEntityMakeRef,
                 {{"41 56 56 57 53 48 83 EC 38 C5 F8 57 C0 48 89 D6 48 89 CF C5 F8 29 44 24 20 41 83 F8 02 74 ? "
                   "41 83 F8 01 75 ? 48 89 F9 E8",
                   {}, "0x1402A6520, Xbox ts 1794606036"}},
                 false});
    // Every fixed-slot lookup: and eax, 3E0000h; cmp eax, 60000h; jnz; and ecx, 1FFFFh;
    // imul ecx, [record+14h]. All hits must agree on the record (record = disp target - 0x14).
    t.push_back({target::kEcsMainWorld,
                 {{"89 C8 25 00 00 3E 00 3D 00 00 06 00 75 ? 81 E1 FF FF 01 00 0F AF 0D", {Add(23), Rip(), Add(-0x14)},
                   "ymmword_14ABBEEB8 via 0x144D9F7C0, Xbox ts 1794606036"}},
                 false});
    // Handler 0x144504480's command 0x145172940: zero out; mov rcx, [player]; test; jz; mov r8d, 2; jmp entity_make_ref
    t.push_back({target::kPlayerPedObj,
                 {{"C5 F8 57 C0 48 89 CA C5 F8 11 01 48 8B 0D ? ? ? ? 48 85 C9 74 ? 41 B8 02 00 00 00 E9", {Add(14), Rip()},
                   "qword_14AB56E38 via 0x145172940, Xbox ts 1794606036"}},
                 false});
    // 0x140D36890 turns a CPed (from entity_resolve_ped) into a pool handle:
    // mov rcx, [pool]; xor edx, edx; sub rbx, [rcx]; mov r8d, [rcx+8]; mov rax, rbx; div r8; mov rcx, [rcx+28h]
    t.push_back({target::kPoolPeds,
                 {{"48 89 C3 EB ? 48 8B 0D ? ? ? ? 31 D2 48 2B 19 44 8B 41 08 48 89 D8 49 F7 F0 48 8B 49 28", {Add(8), Rip()},
                   "qword_14ABB6918 via 0x140D36890, Xbox ts 1794606036"}},
                 false});
    // Pool creation (T1.8): size = pool_config_size(cfg, n, atStringHash(name), 1); pool = new(56);
    // pool_init(pool, size, item size); mov [global], pool. The name hash pins the pool:
    // "Vehicles" 0x74B31BE3 (0x1424DE2E0), "Object" 0x39958261 (0x145AD8EC0). Same shape
    // and pool_init (0x1416CBE00) as the "Peds" pool 0x8DA12117 (0x141D811A0).
    t.push_back({target::kPoolVehicles,
                 {{"41 B8 E3 1B B3 74 41 B9 01 00 00 00 48 8B 48 08 8B 50 10 E8 ? ? ? ? B9 38 00 00 00 89 C6 E8 ? ? ? ? "
                   "48 89 C7 48 85 C0 74 ? 48 89 F9 89 F2 41 B8 ? ? 00 00 48 C7 47 20 00 00 00 00 E8 ? ? ? ? 48 89 3D",
                   {Add(71), Rip()}, "qword_14ABBE8C8 via 0x1424DE2E0, Xbox ts 1794606036"}},
                 false});
    t.push_back({target::kPoolObjects,
                 {{"41 B8 61 82 95 39 41 B9 01 00 00 00 48 8B 48 08 8B 50 10 E8 ? ? ? ? 31 C9 B2 05 89 C6 E8 ? ? ? ? "
                   "48 8D 4C 24 20 48 89 C2 E8 ? ? ? ? B9 38 00 00 00 E8 ? ? ? ? 48 89 C7 48 85 C0 74 ? 48 89 F9 89 F2 "
                   "41 B8 ? ? 00 00 48 C7 47 20 00 00 00 00 E8 ? ? ? ? 48 8B 4C 24 20 48 89 3D",
                   {Add(98), Rip()}, "qword_14ABBE2E8 via 0x145AD8EC0, Xbox ts 1794606036"}},
                 false});
    // Build id (T1.13). The exe has no version resource; the title version
    // ("major.minor.patch...") is copied from the platform's init parameters at
    // boot: lea rcx, version; lea rdx, src; mov r8d, 64; ...; call strncpy-like.
    // The engine reads it back with sscanf("%d.%d.%d") (0x145C38400). Empty
    // until then, so the profile reads it on the game thread, not at Resolve.
    t.push_back({target::kVersionString,
                 {{"48 8D 0D ? ? ? ? 48 8D 15 ? ? ? ? 41 B8 40 00 00 00 48 89 3D ? ? ? ? E8", {Add(3), Rip()},
                   "0x146C32222 in 0x143DA1560, Xbox ts 1794606036"},
                  {"48 8D 0D ? ? ? ? 48 8D 15 ? ? ? ? 49 89 D8 4D 89 F1 89 03 41 89 06 41 89 07", {Add(3), Rip()},
                   "sscanf(version, \"%d.%d.%d\") in 0x145C38400"}},
                 false});
    // Streaming lookup (T1.10): *out = 0xFFFFFFF; ext = strrchr(path, '.'); type = ext_to_type(ext)
    // (0x14056EE50); module = modules[type] (0x1455AEC90, table qword_14764AA10);
    // module->vtable[2](&index, {3, hash(name)}). Slot 2 is a pure lookup in the module's name map
    // (ScriptStore 0x141D3D110: hash chain at +0x90/+0x98, entries at +0x80, miss = 0x3FFFFF), so this
    // finds objects; it does not register new ones. Nothing calls it yet.
    // Registration half (T1.10, q73/q74): modules[type] is read by 0x1455AEC90
    // (cmp ecx, 255; jz; movsxd rax, ecx; lea rdx, table; mov rax, [rdx+rax*8]; ret).
    t.push_back({target::kStreamingModules,
                 {{"81 F9 FF 00 00 00 74 0F 48 63 C1 48 8D 15 ? ? ? ? 48 8B 04 C2 C3", {Add(14), Rip()},
                   "qword_14764AA10 via 0x1455AEC90, Xbox ts 1794606036"}},
                 false});
    // The name-map insert every AddSlot (vtable slot 28) ends with: map = module + 0x80,
    // buckets at map +0x10, bucket count at map +0x18, free entry at map +0x1C.
    t.push_back({target::kStreamingMapInsert,
                 {{"44 8B 51 1C 41 89 D1 41 83 FA FF 74 ? 44 89 C8 31 D2 45 89 D2 F7 71 18", {},
                   "0x1455AA720, Xbox ts 1794606036"}},
                 false});
    t.push_back({target::kStreamingFind,
                 {{"41 56 56 57 55 53 48 81 EC 50 01 00 00 49 89 D6 48 89 CE C7 01 FF FF FF 0F E8 ? ? ? ? 4C 89 F1 E8",
                   {}, "0x142756B60, Xbox ts 1794606036"}},
                 false});

    // --- HUD text (ABI 1.8, vi_hud.h); optional ---
    // lea rax,[rsp+20h]; lea rdi,[rcx+130h]; mov rsi,rcx; mov r8d,200h: copy into the objective's 512-byte text
    t.push_back({target::kObjectiveSetText,
                 {{"56 57 48 83 EC 28 48 8D 44 24 20 48 8D B9 30 01 00 00 48 89 CE 41 B8 00 02 00 00 48 89 10 "
                   "48 89 F9 48 89 C2 E8",
                   {}, "0x141504870, Xbox ts 1794606036"}},
                 false});
    // mov r9,[r8+20h]; mov rbx,rdx; mov rdi,r8; mov edx,4; ...; call base ctor; lea rax, vtable
    t.push_back({target::kHudMessageCtor,
                 {{"56 57 53 48 83 EC 30 4D 8B 48 20 48 89 D3 4C 89 C7 BA 04 00 00 00 48 89 CE 49 89 D8 E8 ? ? ? ? "
                   "48 8D 05",
                   {}, "0x145CA74D0, Xbox ts 1794606036"}},
                 false});
    // mov rsi,rcx; mov rcx,rdx; mov edx,-1; call strdup; free the old string; store
    t.push_back({target::kStringAssign,
                 {{"56 57 48 83 EC 28 48 89 CE 48 89 D1 BA FF FF FF FF E8 ? ? ? ? 48 8B 0E 48 85 C9 75 0A 48 89 06 "
                   "48 83 C4 28 5F 5E C3",
                   {}, "0x140C1B970, Xbox ts 1794606036"}},
                 false});
    return t;
}

// --- script inventory: a read-only detour on program link ---
// Logs each program as it is linked (name hash, code, types, imports, patches)
// so the first runtime session shows which scripts exist and checks the
// layout in vi_script.h. It never writes to the program.
struct LinkHook {
    void* target = nullptr;
    void (*original)(void*) = nullptr;
    std::atomic<int> logged{0};
};
LinkHook g_link;
constexpr int kMaxInventoryLines = 4000;

struct ProgramInfo {
    std::uint32_t name, types, imports, patches;
    std::uintptr_t code;
    bool obfuscated, valid;
};

// No C++ objects in here: __try can't coexist with unwinding in one frame.
bool ReadProgram(std::uintptr_t p, ProgramInfo* out) {
    __try {
        gta6::script::ProgramView v(p);
        out->valid = v.LooksValid();
        out->name = v.NameHash();
        out->types = v.TypeCount();
        out->imports = v.ImportCount();
        out->patches = v.PatchCount();
        out->code = v.Code();
        out->obfuscated = v.Obfuscated();
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// --- case-139 census (TASKS T2.2): off unless <game>\shvi\native_census.on exists ---
// For each linked program: walk its code, list every native call as
// {program, site, handler rva, argc, retc, handler id} in shvi\native_census.tsv.
// The program's code size is not known statically (RESEARCH_PLAN Q4, T1.11):
// the walk is bounded by the data block that follows the code (+0xF0 - +0xE8),
// and the log line says how many 2-byte resyncs that took, which shows whether
// the bound was right.
struct Census {
    std::FILE* out = nullptr;
    std::uintptr_t nativeBaseGlobal = 0, imageBase = 0;
    std::size_t imageSize = 0;
    std::atomic<int> programs{0};
};
Census g_census;
constexpr int kMaxCensusPrograms = 2000;
constexpr std::size_t kMaxCodeBytes = 64u << 20;
constexpr std::size_t kMaxCallsPerProgram = 1u << 16;
gta6::script::NativeCall g_censusCalls[kMaxCallsPerProgram];

struct CensusResult {
    std::uint32_t name;
    std::size_t calls, instructions, resyncs, codeSize;
    std::uintptr_t nativeBase;
    bool ok;
};

// No C++ objects with destructors in here (__try).
bool SehCensus(std::uintptr_t p, CensusResult* r) {
    __try {
        namespace sc = gta6::script;
        sc::ProgramView v(p);
        r->name = v.NameHash();
        std::uintptr_t code = v.Code(), data = v.Data();
        if (!v.LooksValid() || !code || data <= code || data - code > kMaxCodeBytes) return false;
        r->codeSize = data - code;
        r->nativeBase = *reinterpret_cast<const std::uintptr_t*>(g_census.nativeBaseGlobal);
        std::size_t n = 0;
        auto st = sc::ForEachNativeCall(reinterpret_cast<const std::uint8_t*>(code), r->codeSize, v.Obfuscated(),
                                        sc::kXboxKeys, sc::kXboxOpcodeMul, [&](const sc::NativeCall& c) {
                                            if (n < kMaxCallsPerProgram) g_censusCalls[n++] = c;
                                        });
        r->calls = n;
        r->instructions = st.instructions;
        r->resyncs = st.resyncs;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool SehHandlerId(std::uintptr_t fn, std::uint64_t* id) {
    __try {
        // The id sits in the cold block the `js` jumps to, which is past the handler's body: 64 bytes
        // reached none of them on the live image (run of 2026-11-25). A page is enough for a short jump;
        // a read past the mapping is caught below.
        auto v = gta6::script::HandlerId(reinterpret_cast<const std::uint8_t*>(fn), 4096);
        if (!v) return false;
        *id = *v;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void CensusProgram(void* program) {
    if (!g_census.out || g_census.programs.fetch_add(1) >= kMaxCensusPrograms) return;
    CensusResult r{};
    if (!SehCensus(reinterpret_cast<std::uintptr_t>(program), &r)) {
        std::fprintf(g_census.out, "# program %p: unreadable or no code/data bound, skipped\n", program);
        return;
    }
    std::fprintf(g_census.out, "# program 0x%08X: %zu bytes, %zu instructions, %zu resyncs, %zu native calls\n", r.name,
                 r.codeSize, r.instructions, r.resyncs, r.calls);
    for (std::size_t i = 0; i < r.calls; ++i) {
        const auto& c = g_censusCalls[i];
        std::uintptr_t fn = r.nativeBase + c.handlerOffset;
        std::uint64_t id = 0;
        bool haveId = fn > g_census.imageBase && fn < g_census.imageBase + g_census.imageSize && SehHandlerId(fn, &id);
        std::fprintf(g_census.out, "%08X\t%X\t%llX\t%u\t%u\t%s%016llX\n", r.name, c.site,
                     static_cast<unsigned long long>(fn - g_census.imageBase), c.argc, c.retc, haveId ? "" : "?",
                     static_cast<unsigned long long>(id));
    }
    std::fflush(g_census.out);
}

// The vehicle wrapper: only bytecode of our own is written. Existing code, sizes and frame PCs stay intact.
bool SehVehicleDonor(std::uintptr_t program, std::uint8_t* donor, std::uintptr_t* code) {
    __try {
        namespace ve = gta6::vehicle_experiment;
        const auto count = *reinterpret_cast<const std::uint32_t*>(program + 0x2C);
        const auto types = *reinterpret_cast<const std::uintptr_t*>(program + 0x30);
        if (!types || count <= ve::kTaskType ||
            *reinterpret_cast<const std::uint32_t*>(program + 0xF8) != ve::kCodeSize) return false;
        const auto record = types + ve::kTaskType * gta6::script::type::kStride;
        const auto base = *reinterpret_cast<const std::uintptr_t*>(record + 0x20);
        if (!base || !ve::ValidTaskType(*reinterpret_cast<const std::uint32_t*>(record + 0x1C),
                                      *reinterpret_cast<const std::uint32_t*>(record + 0x34),
                                      *reinterpret_cast<const std::uint32_t*>(base + 0x1C))) return false;
        *code = *reinterpret_cast<const std::uintptr_t*>(program + 0xE8);
        if (!*code) return false;
        std::memcpy(donor, reinterpret_cast<const void*>(*code + ve::kPedOffset), ve::kPedWrapper.size());
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// Last 256 bytes of the committed read-write view holding the program's end; they and at least 4 KiB
// before them must be zero. The program ends at the larger of its code end and its import table end.
bool SehVehicleTail(std::uintptr_t program, std::uintptr_t code, const std::uint8_t* bytes, std::size_t n,
                    std::uintptr_t* out) {
    __try {
        namespace ve = gta6::vehicle_experiment;
        const auto imports = *reinterpret_cast<const std::uintptr_t*>(program + gta6::script::program::kImports);
        const auto importCount = *reinterpret_cast<const std::uint32_t*>(program + gta6::script::program::kImportCount);
        std::uintptr_t last = code + ve::kCodeSize;
        if (imports > last && importCount < 4096) last = std::max(last, imports + importCount * 24u);
        MEMORY_BASIC_INFORMATION memory{};
        if (!VirtualQuery(reinterpret_cast<void*>(last), &memory, sizeof(memory)) || memory.State != MEM_COMMIT ||
            memory.Protect != PAGE_READWRITE) return false;
        const auto regionEnd = reinterpret_cast<std::uintptr_t>(memory.BaseAddress) + memory.RegionSize;
        const auto stub = regionEnd - 0x100;
        if (stub < last + 0x1000 || stub - code > UINT32_MAX) return false;
        const auto* p = reinterpret_cast<const std::uint8_t*>(stub - 0x1000);
        bool zero = true, ours = std::equal(bytes, bytes + n, reinterpret_cast<const std::uint8_t*>(stub));
        for (std::size_t i = 0; i < 0x1100 && !ours; ++i) zero = zero && p[i] == 0;
        if (!zero && !ours) return false;
        if (!ours) std::memcpy(reinterpret_cast<void*>(stub), bytes, n);
        *out = stub;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool VehicleStubOffset(std::uintptr_t program, std::uint32_t* offset) {
    namespace ve = gta6::vehicle_experiment;
    std::array<std::uint8_t, ve::kPedWrapper.size()> donor{};
    std::uintptr_t code = 0;
    if (!SehVehicleDonor(program, donor.data(), &code)) {
        SHVI_LOG("vehicle wrapper:program or task metadata validation failed");
        return false;
    }
    auto bytes = ve::Build(donor.data(), donor.size());
    if (!bytes) {
        SHVI_LOG("vehicle wrapper:donor bytecode differs from expected wrapper");
        return false;
    }
    struct Stub { std::uintptr_t code; std::uint32_t offset; };
    static std::mutex mutex;
    static std::unordered_map<std::uintptr_t, Stub> stubs;
    std::lock_guard lock(mutex);
    if (auto i = stubs.find(program); i != stubs.end() && i->second.code == code) {
        *offset = i->second.offset;
        return true;
    }
    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    const auto granularity = static_cast<std::uintptr_t>(info.dwAllocationGranularity);
    const auto end = code + UINT32_MAX;
    auto candidate = (code + ve::kCodeSize + granularity - 1) & ~(granularity - 1);
    while (candidate < end && end - candidate >= info.dwPageSize) {
        MEMORY_BASIC_INFORMATION memory{};
        if (!VirtualQuery(reinterpret_cast<void*>(candidate), &memory, sizeof(memory))) break;
        if (memory.State == MEM_FREE) {
            void* stub = VirtualAlloc(reinterpret_cast<void*>(candidate), info.dwPageSize,
                                      MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (stub) {
                const auto address = reinterpret_cast<std::uintptr_t>(stub);
                if (address < code || address - code > UINT32_MAX) {
                    VirtualFree(stub, 0, MEM_RELEASE);
                    return false;
                }
                std::memcpy(stub, bytes->data(), bytes->size());
                DWORD old = 0;
                if (!VirtualProtect(stub, info.dwPageSize, PAGE_READONLY, &old)) {
                    VirtualFree(stub, 0, MEM_RELEASE);
                    return false;
                }
                *offset = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(stub) - code);
                stubs[program] = {code, *offset}; // The VM may retain the bytecode, so keep it for the process.
                SHVI_LOG("vehicle wrapper:standalone wrapper offset 0x%X, original code unchanged", *offset);
                return true;
            }
        }
        const auto next = reinterpret_cast<std::uintptr_t>(memory.BaseAddress) + memory.RegionSize;
        if (next <= candidate || next > end) break;
        candidate = (next + granularity - 1) & ~(granularity - 1);
    }
    // Emulated guest memory reserves the whole window, so nothing is MEM_FREE. Fall back to the zero
    // tail of the committed view that ends the program (after its import table), far from its last byte.
    std::uintptr_t tail = 0;
    if (!SehVehicleTail(program, code, bytes->data(), bytes->size(), &tail)) {
        SHVI_LOG("vehicle wrapper:no free page near the code and no usable zero tail");
        return false;
    }
    *offset = static_cast<std::uint32_t>(tail - code);  // not cached: re-checked on every call
    SHVI_LOG("vehicle wrapper:wrapper in program tail at %p, offset 0x%X, original code unchanged",
             reinterpret_cast<void*>(tail), *offset);
    return true;
}

// --- ABI 1.9 native tasks: wrappers built like native.func_0044C5, kept in an arena near the program code ---
struct TaskProgram {
    std::uintptr_t code;
    std::uint32_t typeCount;
    std::uintptr_t types;
    bool obfuscated;
};
bool SehReadTaskProgram(std::uintptr_t program, TaskProgram* out) {
    __try {
        out->code = *reinterpret_cast<const std::uintptr_t*>(program + gta6::script::program::kCodeBase);
        out->typeCount = *reinterpret_cast<const std::uint32_t*>(program + gta6::script::program::kTypeCount);
        out->types = *reinterpret_cast<const std::uintptr_t*>(program + gta6::script::program::kTypes);
        out->obfuscated = (*reinterpret_cast<const std::uint8_t*>(program + gta6::script::program::kFlags + 1) & 1) != 0;
        return out->code && out->types && out->typeCount <= 0x100000;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// Index of the closed Task<T> record whose 64-bit hash is `hash`; -1 when none.
std::int64_t SehFindTaskType(const TaskProgram& tp, std::uint64_t hash) {
    __try {
        namespace nt = gta6::native_task;
        namespace ty = gta6::script::type;
        for (std::uint32_t i = 0; i < tp.typeCount; ++i) {
            const auto r = tp.types + static_cast<std::uintptr_t>(i) * ty::kStride;
            if (*reinterpret_cast<const std::uint64_t*>(r + ty::kShortHash) != hash) continue;
            const auto base = *reinterpret_cast<const std::uintptr_t*>(r + ty::kBase);
            if (*reinterpret_cast<const std::uint32_t*>(r + ty::kHandle) != i || !base ||
                *reinterpret_cast<const std::uint32_t*>(r + nt::kGenericBase) != nt::kTaskOfT ||
                *reinterpret_cast<const std::uint32_t*>(base + ty::kHandle) != nt::kTask) continue;
            return i;
        }
        return -1;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return -1; }
}
bool SehBytesEqual(std::uintptr_t at, const std::uint8_t* bytes, std::size_t n) {
    __try {
        return std::memcmp(reinterpret_cast<const void*>(at), bytes, n) == 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
std::uint64_t SehRead64(std::uintptr_t at) {
    __try {
        return *reinterpret_cast<const std::uint64_t*>(at);
    } __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
}
// A zero 2 KiB arena below the vehicle stub's 4 KiB. On failure, return the reason
// and the first address eligible for a separate reservation, if the layout is known.
const char* SehTaskTail(std::uintptr_t program, std::uintptr_t code, std::uintptr_t* arena, std::size_t* size,
                        std::uintptr_t* nearStart) {
    // Set only once the header and import fields are read: a later fault (in the zero scan) keeps it.
    *nearStart = 0;
    __try {
        const auto imports = *reinterpret_cast<const std::uintptr_t*>(program + gta6::script::program::kImports);
        const auto importCount = *reinterpret_cast<const std::uint32_t*>(program + gta6::script::program::kImportCount);
        const auto codeSize = *reinterpret_cast<const std::uint32_t*>(program + 0xF8);
        std::uintptr_t last = code + codeSize;
        if (imports > last && importCount < 4096) last = std::max(last, imports + importCount * 24u);
        *nearStart = gta6::native_task::NearStart(code, codeSize, imports, importCount);
        MEMORY_BASIC_INFORMATION memory{};
        if (!VirtualQuery(reinterpret_cast<void*>(last), &memory, sizeof(memory))) return "query failed";
        if (memory.State != MEM_COMMIT) return "not committed";
        if (memory.Protect != PAGE_READWRITE) return "not read-write";
        const auto regionEnd = reinterpret_cast<std::uintptr_t>(memory.BaseAddress) + memory.RegionSize;
        const auto end = regionEnd - 0x1100;
        const auto start = end - 0x800;
        if (start < last + 0x1000) return "insufficient space";
        if (end - code > UINT32_MAX) return "out of range";
        const auto* p = reinterpret_cast<const std::uint8_t*>(start - 0x1000);
        for (std::size_t i = 0; i < 0x1800; ++i)
            if (p[i]) return "nonzero";
        *arena = start;
        *size = end - start;
        return nullptr;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return "read fault";
    }
}
struct TaskArena {
    std::uintptr_t code = 0, base = 0;
    std::size_t size = 0, used = 0;
    bool page = false;
    std::unordered_map<std::string, std::uint32_t> stubs;  // wrapper bytes -> code offset
};
std::mutex g_taskMu;
std::unordered_map<std::uintptr_t, TaskArena> g_taskArenas;

bool OpenTaskArena(std::uintptr_t program, std::uintptr_t code, TaskArena* a, bool reopenTail = false) {
    namespace nt = gta6::native_task;
    if (!code || code > UINTPTR_MAX - UINT32_MAX) return false;
    nt::PageSearch search;
    const auto preferred = code + nt::kPreferredDistance;
    auto page = search.Allocate(preferred, code + UINT32_MAX);
    if (!page) {
        std::uintptr_t base = 0, nearStart = 0;
        std::size_t size = 0;
        const char* reason = SehTaskTail(program, code, &base, &size, &nearStart);
        if (!reason) {
            *a = TaskArena{code, base, size, 0, false, {}};
            SHVI_LOG("native task: wrappers in the program tail at %p", reinterpret_cast<void*>(base));
            return true;
        }
        if (reopenTail) return false;  // Preserve the refusal when an overwritten tail is no longer empty.
        if (nearStart) page = search.Allocate(nearStart, preferred);
        if (!page) {
            SHVI_LOG("native task: no wrapper page (tail: %s, near search: %s, reserved regions: %u, committed regions: %u, "
                     "allocation attempts: %u, VirtualQuery error: %lu, VirtualAlloc error: %lu)",
                     reason, nearStart ? "yes" : "skipped (layout or range)", search.reserved, search.committed, search.attempts,
                     search.queryError, search.allocError);
            return false;
        }
    }
    *a = TaskArena{code, page, search.info.dwPageSize, 0, true, {}};
    SHVI_LOG("native task: wrapper page %p, offset 0x%X", reinterpret_cast<void*>(page), static_cast<unsigned>(page - code));
    return true;
}
// Code offset of the wrapper, placed once per program and re-checked on every call.
bool NativeTaskStub(std::uintptr_t program, std::uintptr_t code, const std::vector<std::uint8_t>& bytes,
                    std::uint32_t* offset) {
    std::lock_guard lock(g_taskMu);
    TaskArena& a = g_taskArenas[program];
    if (a.code != code) {
        a = TaskArena{};
        if (!OpenTaskArena(program, code, &a)) return false;
    }
    const std::string key(bytes.begin(), bytes.end());
    if (auto it = a.stubs.find(key); it != a.stubs.end()) {
        if (SehBytesEqual(code + it->second, bytes.data(), bytes.size())) {
            *offset = it->second;
            return true;
        }
        // After a load screen the program can keep its address while the wrappers in its tail are gone.
        // A tail that is zero again takes new wrappers. Any other content is refused and logged.
        const bool tail = !a.page;
        const std::uintptr_t at = code + it->second;
        a = TaskArena{};
        if (!tail || !OpenTaskArena(program, code, &a, true)) {
            a = TaskArena{};
            SHVI_LOG("native task: a wrapper was overwritten (%016llX at %p); refusing",
                     static_cast<unsigned long long>(SehRead64(at)), reinterpret_cast<void*>(at));
            return false;
        }
        SHVI_LOG("native task: the program was loaded again; placing the wrappers again");
    }
    const std::size_t step = (bytes.size() + 15) & ~std::size_t{15};
    if (a.used + step > a.size) {
        SHVI_LOG("native task: wrapper arena full");
        return false;
    }
    const auto at = a.base + a.used;
    DWORD old = 0;
    if (a.page && !VirtualProtect(reinterpret_cast<void*>(a.base), a.size, PAGE_READWRITE, &old)) return false;
    std::memcpy(reinterpret_cast<void*>(at), bytes.data(), bytes.size());
    if (a.page) VirtualProtect(reinterpret_cast<void*>(a.base), a.size, PAGE_READONLY, &old);
    a.used += step;
    *offset = static_cast<std::uint32_t>(at - code);
    a.stubs.emplace(key, *offset);
    return true;
}

// Linked programs by name hash, for ABI 1.6 script_function_call. Programs stay loaded for the session
// in this build; a relinked name replaces its entry.
std::mutex g_programsMu;
std::unordered_map<std::uint32_t, std::uintptr_t> g_programs;

void ProgramLinkDetour(void* program) {
    g_link.original(program);
    CensusProgram(program);
    {
        ProgramInfo pi{};
        if (ReadProgram(reinterpret_cast<std::uintptr_t>(program), &pi) && pi.valid) {
            std::lock_guard lock(g_programsMu);
            g_programs[pi.name] = reinterpret_cast<std::uintptr_t>(program);
        }
    }
    if (g_link.logged.fetch_add(1) >= kMaxInventoryLines) return;
    ProgramInfo i{};
    if (!ReadProgram(reinterpret_cast<std::uintptr_t>(program), &i)) {
        SHVI_LOG("gta6: script linked %p (unreadable)", program);
        return;
    }
    SHVI_LOG("gta6: script linked %p name 0x%08X code %p types %u imports %u patches %u%s%s", program, i.name,
             reinterpret_cast<void*>(i.code), i.types, i.imports, i.patches, i.obfuscated ? " obfuscated" : "",
             i.valid ? "" : " LAYOUT-MISMATCH");
}

bool InstallLinkHook(std::uintptr_t fn) {
    if (!fn || g_link.target) return false;
    MH_STATUS st = MH_Initialize();
    if (st != MH_OK && st != MH_ERROR_ALREADY_INITIALIZED) return false;
    void* original = nullptr;
    auto target = reinterpret_cast<void*>(fn);
    if (MH_CreateHook(target, reinterpret_cast<void*>(&ProgramLinkDetour), &original) != MH_OK) return false;
    g_link.original = reinterpret_cast<void (*)(void*)>(original);
    g_link.target = target;
    return MH_EnableHook(target) == MH_OK;
}

// --- thread layout check: a read-only detour on script_call (TASKS T1.2) ---
// Logs the first threads the VM runs and whether they fit vi_script.h's
// thread layout (ThreadView::LooksValid). It reads, never writes, and only
// for the first kMaxThreadLines distinct threads.
using ScriptCallFn = std::int64_t (*)(void*, void*, std::uint32_t, const void*, void*, std::uint32_t);
struct CallHook {
    void* target = nullptr;
    ScriptCallFn original = nullptr;
    std::atomic<int> logged{0};
    std::atomic<std::uintptr_t> seen[32] = {};
    std::atomic<std::uint64_t> calls{0};  // T1.4: scripts resume through new script_calls, so this grows per frame
};
CallHook g_call;
constexpr int kMaxThreadLines = 32;

struct ThreadInfo {
    std::uintptr_t owner, statics, root, current;
    std::uint32_t depth;
    std::uint8_t state;
    std::size_t frames;
    bool valid;
};

// No C++ objects in here: __try can't coexist with unwinding in one frame.
bool ReadThread(std::uintptr_t t, ThreadInfo* out) {
    __try {
        gta6::script::ThreadView v(t);
        out->valid = v.LooksValid();
        out->owner = v.Owner();
        out->statics = v.Statics();
        out->root = v.RootProgram();
        out->state = v.State();
        out->depth = v.CallDepth();
        out->frames = out->valid ? v.FrameCount() : 0;
        out->current = out->valid ? v.CurrentProgram() : 0;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool FirstSighting(std::uintptr_t t) {
    for (auto& s : g_call.seen) {
        std::uintptr_t cur = s.load(std::memory_order_relaxed);
        if (cur == t) return false;
        if (cur == 0 && s.compare_exchange_strong(cur, t)) return true;
        if (cur == t) return false;
    }
    return false;  // table full: stop logging
}

void TickAfterScriptCall();
thread_local void* t_tickThread = nullptr;
thread_local void* t_vmThread = nullptr;  // the VM thread of the game's script_call running on this thread

// The name hash of the root program a VM thread runs (CurrentScript, the tracer's log).
bool SehRootProgramName(std::uintptr_t t, std::uint32_t* name) {
    __try {
        const std::uintptr_t root = gta6::script::ThreadView(t).RootProgram();
        if (!root) return false;
        *name = gta6::script::ProgramView(root).NameHash();
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// script_call's function reference: code offset, then the program (0x143DE1F10 reads [fn] and [fn+8]).
struct ScriptFnRef {
    std::uint32_t offset;
    std::uint32_t pad;
    std::uintptr_t program;
};
// No C++ objects in here: __try can't coexist with unwinding in one frame.
bool SehScriptCall(ScriptCallFn call, void* thread, ScriptFnRef* ref, std::uint32_t argc, const std::uint64_t* args,
                   std::uint64_t* ret, std::uint32_t retc) {
    __try {
        // The VM loop runs only while the thread's state byte (+0x10) is 1 (running). After the game's own
        // call it is 2 (returned), and a call made then does nothing and hands the arguments back (run 10).
        *(reinterpret_cast<std::uint8_t*>(thread) + 0x10) = 1;
        call(thread, ref, argc, args, ret, retc);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// --- script heaps (runs 13-17, Xbox ts 1794606036 only; addresses are RVAs of that build) ---
// The engine has three script heaps (pointers at 0x14ABC3C20 + 8*i). A thread's current one is TLS +5208
// (index, 4 = none) and +5232 (pointer). Every pooled script type has a region in a heap's table
// (+6104: count +72, 104-byte entries +80, key = pool id); allocating a type under a heap that has no
// region for it indexes past the table and faults (0x1406728F0). A worker thread at tick time has
// whichever heap its last job left, so a script function we call may allocate under the wrong one.
struct ScriptHeaps {
    std::uintptr_t imageBase = 0;
    int mode = -2;  // -2 off, -1 auto (the heap that holds most pool ids), 0..2 fixed
    static constexpr std::uintptr_t kHeapTable = 0xABC3C20, kPoolCount = 0x98C16EC, kPools = 0x98C16E8;
    static constexpr std::uintptr_t kEnter = 0x644B10, kLeave = 0x644920;  // (saved*, index) / (saved*)
};
ScriptHeaps g_heaps;
std::uintptr_t EngineTlsBlock();  // defined below
struct HeapProbe {
    std::uint32_t index = 4, pools = 0;
    std::uintptr_t current = 0, heap[3] = {};
    std::uint32_t count[3] = {}, keys[3] = {}, poolHits[3] = {};
};
bool SehProbeHeaps(std::uintptr_t base, std::uintptr_t tls, HeapProbe* o) {
    __try {
        o->index = *reinterpret_cast<const std::uint32_t*>(tls + 5208);
        o->current = *reinterpret_cast<const std::uintptr_t*>(tls + 5232);
        std::uint32_t pools = *reinterpret_cast<const std::uint32_t*>(base + ScriptHeaps::kPoolCount);
        if (pools > 4096) pools = 4096;
        o->pools = pools;
        for (int i = 0; i < 3; ++i) {
            std::uintptr_t h = *reinterpret_cast<const std::uintptr_t*>(base + ScriptHeaps::kHeapTable + 8 * i);
            o->heap[i] = h;
            if (!h) continue;
            std::uint32_t n = *reinterpret_cast<const std::uint32_t*>(h + 6104 + 72);
            std::uintptr_t e = *reinterpret_cast<const std::uintptr_t*>(h + 6104 + 80);
            o->count[i] = n;
            if (!e || n > 65536) continue;
            for (std::uint32_t j = 0; j < n; ++j) {
                std::uint32_t key = *reinterpret_cast<const std::uint32_t*>(e + 104ull * j);
                if (!key) continue;
                ++o->keys[i];
                for (std::uint32_t k = 0; k < pools; ++k)
                    if (*reinterpret_cast<const std::uint32_t*>(base + ScriptHeaps::kPools + 48ull * k + 8) == key) {
                        ++o->poolHits[i];
                        break;
                    }
            }
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
// Experiment (run 58): the engine keeps a creation task through a handle in the heap's handle table
// (+5512 free list, +5520 slots, +5532 stride, +5536 and +5552 bitmaps; slot = object | type << 56, type 1
// as written by 0x14192D3C0). Type 1 looks like a weak handle: the task is reclaimed after about 3 s. This
// finds the slot of `object` in `heap` and rewrites it as type 2, setting its bit in the second bitmap.
// mode 1: type byte only; mode 2: type byte and the +5552 bit. Returns the slot index, or -1.
int SehPinHandle(std::uintptr_t heap, std::uintptr_t object, int mode, std::uint64_t* raw, std::uint32_t* info) {
    __try {
        auto slots = *reinterpret_cast<const std::uintptr_t*>(heap + 5520);
        std::uint32_t stride = *reinterpret_cast<const std::uint32_t*>(heap + 5532);
        std::uint32_t cap = *reinterpret_cast<const std::uint32_t*>(heap + 5528);
        info[0] = stride; info[1] = cap; info[2] = *reinterpret_cast<const std::uint32_t*>(heap + 5568);
        if (!slots || !stride || stride > 64 || cap > 1u << 20) return -1;
        for (std::uint32_t i = 0; i < cap; ++i) {
            auto slot = reinterpret_cast<std::uint64_t*>(slots + static_cast<std::uintptr_t>(stride) * i);
            std::uint64_t v = *slot;
            // The script's reference is the object + 0x18 (pool header before it): the handle may hold either.
            std::uint64_t lo = v & 0x000000FFFFFFFFFFull;
            if (lo != (object & 0x000000FFFFFFFFFFull) && lo != ((object - 0x18) & 0x000000FFFFFFFFFFull)) continue;
            *raw = v;
            if ((v >> 56) == 1) {
                *slot = (v & 0x00FFFFFFFFFFFFFFull) | (2ull << 56);
                if (mode >= 2) {
                    auto strong = *reinterpret_cast<std::uintptr_t*>(heap + 5552);
                    if (strong) _InterlockedOr(reinterpret_cast<volatile long*>(strong + 4 * (i >> 5)), 1l << (i & 31));
                }
            }
            return static_cast<int>(i);
        }
        return -1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -2;
    }
}
// Copies up to `max` slots of a heap's handle table; returns how many (0 on any fault).
std::uint32_t SehSnapshotHandles(std::uintptr_t heap, std::uint64_t* out, std::uint32_t max) {
    __try {
        auto slots = *reinterpret_cast<const std::uintptr_t*>(heap + 5520);
        std::uint32_t stride = *reinterpret_cast<const std::uint32_t*>(heap + 5532);
        std::uint32_t cap = *reinterpret_cast<const std::uint32_t*>(heap + 5528);
        if (!slots || stride != 8) return 0;
        if (cap > max) cap = max;
        std::memcpy(out, reinterpret_cast<const void*>(slots), static_cast<std::size_t>(cap) * 8);
        return cap;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}
bool SehWriteSlot(std::uintptr_t heap, std::uint32_t index, std::uint64_t value) {
    __try {
        auto slots = *reinterpret_cast<const std::uintptr_t*>(heap + 5520);
        *reinterpret_cast<std::uint64_t*>(slots + 8ull * index) = value;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
// --- ABI 1.7 pins (2026-11-26, from the code; Xbox ts 1794606036 only) ---
// Each script heap has handle tables 64 bytes apart from +5512; a handle is 0x80000000 | heap << 28 |
// slot << 4 | table. Table 0 is weak: the async natives register their Task there (0x14192D3C0), so the
// runtime reclaims the task once no script refers to it (runs 18-22 and 58). Table 2 is what the engine
// uses to hold script objects from C++: 0x14381A110(holder, object) enters heap 2, allocates a table-2
// handle and registers it with the current script instance; 0x14205D410(holder) releases it (both seen
// on the three callback fields an engine object keeps, 0x141D0A430). A holder is 16 bytes:
// {handle, instance id, registration, second handle}.
struct ScriptPins {
    static constexpr std::uintptr_t kPin = 0x381A110, kUnpin = 0x205D410;
    static constexpr std::uint32_t kSlots = 256;
    struct alignas(16) Holder {
        std::uint32_t w[4];
    };
    Holder holders[kSlots] = {};
    bool used[kSlots] = {};
    std::mutex mu;
};
ScriptPins g_pins;
bool SehCurrentScriptInstance(std::uintptr_t tls, std::uintptr_t* out) {
    __try {
        *out = *reinterpret_cast<const std::uintptr_t*>(tls + 5240);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
bool SehPinObject(std::uintptr_t base, ScriptPins::Holder* h, std::uint64_t object) {
    __try {
        reinterpret_cast<char (*)(std::uint32_t*, std::uint64_t)>(base + ScriptPins::kPin)(h->w, object);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
bool SehUnpinObject(std::uintptr_t base, ScriptPins::Holder* h) {
    __try {
        reinterpret_cast<std::int64_t (*)(std::uint32_t*)>(base + ScriptPins::kUnpin)(h->w);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Ped creation gates (0x14115B2F0): a completed task with a null ped comes back when any fails. Diagnostic for
// the ped wrapper calls: the owning script instance (0x144F61E80, 0 = none or not allowed), the model info with
// and without the deny list (0x1400BF810; type at +153 & 7 must be 6), and the ped pool's two counters.
struct SpawnDiag {
    std::uint32_t owner = 0, typeChecked = 0xFF, typeAny = 0xFF, pool24 = 0, pool28 = 0;
    std::uintptr_t info = 0, infoAny = 0;
    // the owner check, step by step: TLS +5240 -> +8 -> id +840; registry lookup; state +836; vtable +88
    std::uint32_t id = 0, state = 0xFF;
    std::uintptr_t tlsObj = 0, inst = 0, mayCreate = 0;
    int mayCreateResult = -1;
};
bool SehSpawnDiag(std::uintptr_t base, std::uint64_t model, SpawnDiag* d) {
    __try {
        reinterpret_cast<char (*)(std::uint32_t*)>(base + 0x4F61E80)(&d->owner);
        reinterpret_cast<std::uint64_t (*)(std::uint32_t*)>(base + 0x4F61F00)(&d->id);
        d->tlsObj = *reinterpret_cast<const std::uintptr_t*>(EngineTlsBlock() + 5240);
        if (d->id) {
            d->inst = reinterpret_cast<std::uintptr_t (*)(std::uint32_t)>(base + 0x4F61F30)(d->id);
            if (d->inst) {
                d->state = *reinterpret_cast<const std::uint8_t*>(d->inst + 836);
                d->mayCreate = *reinterpret_cast<const std::uintptr_t*>(*reinterpret_cast<const std::uintptr_t*>(d->inst) + 88);
                if (d->mayCreate == base + 0x4870) d->mayCreateResult = 2;  // the default: allowed
                else d->mayCreateResult = reinterpret_cast<char (*)(std::uintptr_t)>(d->mayCreate)(d->inst) ? 1 : 0;
            }
        }
        std::uint32_t idx = 0;
        auto lookup = reinterpret_cast<std::uintptr_t (*)(std::uint64_t, std::uint32_t*, char)>(base + 0xBF810);
        d->info = lookup(model, &idx, 0);
        d->infoAny = lookup(model, &idx, 1);
        if (d->info) d->typeChecked = *reinterpret_cast<const std::uint8_t*>(d->info + 153) & 7;
        if (d->infoAny) d->typeAny = *reinterpret_cast<const std::uint8_t*>(d->infoAny + 153) & 7;
        auto pool = *reinterpret_cast<const std::uintptr_t*>(base + 0xAAD3CD0);
        if (pool) {
            d->pool24 = *reinterpret_cast<const std::uint32_t*>(pool + 24);
            d->pool28 = *reinterpret_cast<const std::uint32_t*>(pool + 28);
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// A creation Task (ABI 1.12 ped_create): status byte at +0x10 byte 2 (5 = finished), the entity reference at +0x28.
bool SehReadCreationTask(std::uintptr_t task, std::int32_t* status, std::uint64_t* ref) {
    __try {
        const auto* q = reinterpret_cast<const std::uint64_t*>(task);
        *status = static_cast<std::int32_t>((q[2] >> 16) & 0xFF);
        ref[0] = q[5];
        ref[1] = q[6];
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

std::uint64_t g_snapBefore[3][8192], g_snapAfter[3][8192];
int g_pinMode = 0;  // shvi\pin_task.txt: 1 or 2

bool SehReadHeapIndex(std::uintptr_t tls, std::uint32_t* out) {
    __try {
        *out = *reinterpret_cast<const std::uint32_t*>(tls + 5208);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
// The call, under heap `index` when it is 0..2 (the engine's own enter/leave pair), else as is.
bool SehScriptCallInHeap(ScriptCallFn call, void* thread, ScriptFnRef* ref, std::uint32_t argc,
                         const std::uint64_t* args, std::uint64_t* ret, std::uint32_t retc, std::uintptr_t base,
                         int index) {
    alignas(16) std::uint32_t saved[16] = {};
    bool entered = false;
    bool ok = true;
    __try {
        if (index >= 0 && index < 3 && base) {
            reinterpret_cast<std::uint32_t* (*)(std::uint32_t*, std::uint32_t)>(base + ScriptHeaps::kEnter)(
                saved, static_cast<std::uint32_t>(index));
            entered = true;
        }
        *(reinterpret_cast<std::uint8_t*>(thread) + 0x10) = 1;
        call(thread, ref, argc, args, ret, retc);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = false;
    }
    if (entered) {
        __try {
            reinterpret_cast<std::int64_t (*)(std::uint32_t*)>(base + ScriptHeaps::kLeave)(saved);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            ok = false;
        }
    }
    return ok;
}

std::int64_t ScriptCallDetour(void* thread, void* fn, std::uint32_t argc, const void* args, void* ret,
                              std::uint32_t retc) {
    auto t = reinterpret_cast<std::uintptr_t>(thread);
    g_call.calls.fetch_add(1, std::memory_order_relaxed);
    if (g_call.logged.load(std::memory_order_relaxed) < kMaxThreadLines && FirstSighting(t)) {
        g_call.logged.fetch_add(1);
        ThreadInfo i{};
        if (!ReadThread(t, &i)) {
            SHVI_LOG("gta6: script thread %p (unreadable)", thread);
        } else {
            SHVI_LOG("gta6: script thread %p state %u depth %u frames %zu owner %p statics %p root %p current %p%s",
                     thread, i.state, i.depth, i.frames, reinterpret_cast<void*>(i.owner),
                     reinterpret_cast<void*>(i.statics), reinterpret_cast<void*>(i.root),
                     reinterpret_cast<void*>(i.current), i.valid ? "" : " LAYOUT-MISMATCH");
        }
    }
    // Tick source: after the outermost script_call on a thread returns (scripts run through
    // script_call every frame; nested calls from inside a script are skipped).
    if (g_heaps.imageBase) {
        static std::atomic<std::uint32_t> seen{0};  // bit i: a game script_call arrived with heap index i
        std::uint32_t idx = 5;
        SehReadHeapIndex(EngineTlsBlock(), &idx);
        if (idx > 5) idx = 5;
        std::uint32_t bit = 1u << idx, old = seen.fetch_or(bit);
        if (!(old & bit)) SHVI_LOG("gta6: a game script_call arrived under script heap index %u (thread %p)", idx, thread);
    }
    thread_local int depth = 0;
    // Tick after the game's outermost call on this thread returns. Ticking just before it instead (inside
    // the engine's script scope) was tried in run 16: ordinary natives behave the same there and ped
    // creation still faults in the pooled allocator, so the proven placement stays.
    ++depth;
    void* const outerVm = t_vmThread;
    t_vmThread = thread;
    std::int64_t r = g_call.original(thread, fn, argc, args, ret, retc);
    t_vmThread = outerVm;
    // A plugin's VM call can invoke another script while this thread is servicing
    // the outer tick. Keep its borrowed thread available for subsequent calls.
    if (--depth == 0 && !t_tickThread) {
        t_tickThread = thread;  // idle between the game's own calls: ABI 1.6 may run script functions on it
        TickAfterScriptCall();
        t_tickThread = nullptr;
    }
    return r;
}

bool InstallCallHook(std::uintptr_t fn) {
    if (!fn || g_call.target) return false;
    MH_STATUS st = MH_Initialize();
    if (st != MH_OK && st != MH_ERROR_ALREADY_INITIALIZED) return false;
    void* original = nullptr;
    auto target = reinterpret_cast<void*>(fn);
    if (MH_CreateHook(target, reinterpret_cast<void*>(&ScriptCallDetour), &original) != MH_OK) return false;
    g_call.original = reinterpret_cast<ScriptCallFn>(original);
    g_call.target = target;
    return MH_EnableHook(target) == MH_OK;
}

// --- the ped update job wait (live finding 2026-12-06) ---
// A native that moves an entity (SET_ENTITY_COORDS and the calls under it) first waits for the entity's
// update jobs: 0x14542C600 reads the job's state byte and, when it is not 0, sleeps on an event with no
// time limit. On a plugin tick that wait sometimes never ends: the job is queued behind the script update
// the tick itself runs in, the thread stays in WaitForSingleObject and the game's watchdog stops the game
// 30 s later (no-clip within seconds, about one plain teleport in fifty). Captured stack, innermost first:
// 0x140056A0D, 0x14542C600, 0x14095F276, 0x141A14471, 0x14183C013 ... SET_ENTITY_COORDS.
// On a plugin tick the wait is therefore bounded: poll the state for a short time, and when the job is
// still pending leave the native with an exception the invoker catches (going on without the wait crashed).
std::uint64_t NowUs();  // below, with the tick state
using JobWaitFn = char (*)(std::int64_t, std::int64_t, std::uint8_t);
JobWaitFn g_jobWaitOriginal = nullptr;
std::atomic<std::uint32_t> g_jobWaitPolled{0}, g_jobWaitSkipped{0};
constexpr std::uint64_t kJobWaitLimitUs = 20000;

// 0 the job is idle or finished within the limit, 1 still pending, 2 unreadable.
int SehPollJob(std::int64_t job, std::uint8_t which) {
    __try {
        const auto* state = reinterpret_cast<const volatile std::uint8_t*>(job + (which ^ 1u) + 197);
        if (*state == 0) return 0;
        const std::uint64_t until = NowUs() + kJobWaitLimitUs;
        do {
            SwitchToThread();
            if (*state == 0) return 0;
        } while (NowUs() < until);
        return 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return 2; }
}

char JobWaitDetour(std::int64_t manager, std::int64_t job, std::uint8_t which) {
    if (!t_tickThread) return g_jobWaitOriginal(manager, job, which);  // the game's own callers
    const int pending = SehPollJob(job, which);
    if (pending != 1) return g_jobWaitOriginal(manager, job, which);
    const std::uint32_t n = g_jobWaitSkipped.fetch_add(1, std::memory_order_relaxed) + 1;
    if (n == 1 || n % 500 == 0)
        SHVI_LOG("gta6: an entity update job was still pending after %llu ms on a plugin tick; gave up the native instead of "
                 "waiting for ever (%u time(s))", static_cast<unsigned long long>(kJobWaitLimitUs / 1000), n);
    // Leave the native here: nothing below has changed the entity yet, the invoker catches this and reports
    // the call as failed, and the plugin tries again on a later frame.
    RaiseException(0xE0534856u, 0, 0, nullptr);
    return 0;
}

// The same question before the native runs, so the call can be left out with nothing started: the entity's
// update jobs for the current phase (0x14095F180 walks the same five slots) and their state bytes.
// 1 a job is pending, 0 none, -1 unreadable.
int SehEntityJobsPending(std::uintptr_t base, const void* entity) {
    __try {
        const auto e = reinterpret_cast<std::uintptr_t>(entity);
        const std::uint32_t id = *reinterpret_cast<const std::uint32_t*>(e + 156);
        const auto set = reinterpret_cast<std::uintptr_t (*)(std::uint32_t)>(base + 0x4D9FA40)(id);
        if (!set) return 0;
        const std::uint8_t phase = *reinterpret_cast<const volatile std::uint8_t*>(base + 0x9E40E88);
        for (int k = 25; k <= 29; ++k) {
            const std::uint8_t slot = *reinterpret_cast<const std::uint8_t*>(set + 6u * phase + k);
            if (slot == 30) continue;
            const auto job = *reinterpret_cast<const std::uintptr_t*>(set + 8u * slot + 160);
            if (job && *reinterpret_cast<const volatile std::uint8_t*>(job + 56 + 198) != 0) return 1;
        }
        return 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return -1; }
}

// SET_ENTITY_COORDS behind that question. While a job of the entity is pending the call is left out (the
// position stays as it was); callers that repeat the move every frame simply get it a few frames later.
using EntityResolveFn2 = void* (*)(const std::uint64_t* ref);
struct MoveGuard {
    std::uintptr_t base = 0;
    EntityResolveFn2 resolve = nullptr;
    NativeTarget real;
    std::atomic<std::uint32_t> left{0};
};
MoveGuard g_moveGuard;

bool SehMoveGuardBusy(rage::NativeCallContext* ctx) {
    __try {
        const auto* ref = reinterpret_cast<const std::uint64_t*>(ctx->args);
        if (!ref || ref[0] == 0) return false;
        const void* entity = g_moveGuard.resolve(ref);
        return entity && SehEntityJobsPending(g_moveGuard.base, entity) == 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// A move that was put off is kept and made at the start of a later tick, once the entity's jobs are done, so
// a single teleport is not lost. A newer move of the same entity replaces it; after 3 s it is dropped.
// Used on plugin ticks only, and those run one at a time.
struct PendingMove {
    bool used = false;
    std::uint32_t argc = 0;
    std::uint64_t args[12] = {};
    std::uint64_t deadlineUs = 0;
};
PendingMove g_pendingMoves[4];
std::uint32_t g_movesLater = 0, g_movesDropped = 0;
// Test switch (shvi/move_putoff_test.txt = N): the next N moves on plugin ticks are put off as if a job were
// pending, so the replay below can be checked in a running game.
std::atomic<int> g_forcePutOff{0};

bool SehCopyMove(const rage::NativeCallContext* ctx, PendingMove* out) {
    __try {
        if (ctx->argCount < 2 || ctx->argCount > std::size(out->args)) return false;
        std::memcpy(out->args, ctx->args, ctx->argCount * sizeof(std::uint64_t));
        out->argc = ctx->argCount;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
void ForgetPendingMove(std::uint64_t lo, std::uint64_t hi) {
    for (PendingMove& p : g_pendingMoves)
        if (p.used && p.args[0] == lo && p.args[1] == hi) p.used = false;
}
bool SehReadRef(const rage::NativeCallContext* ctx, std::uint64_t* lo, std::uint64_t* hi) {
    __try {
        const auto* a = reinterpret_cast<const std::uint64_t*>(ctx->args);
        if (!a || ctx->argCount < 2) return false;
        *lo = a[0];
        *hi = a[1];
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

bool MoveGuardLeaveOut(rage::NativeCallContext* ctx) {
    if (!t_tickThread) return false;
    std::uint64_t lo = 0, hi = 0;
    const bool haveRef = SehReadRef(ctx, &lo, &hi);
    bool forced = false;
    if (g_forcePutOff.load(std::memory_order_relaxed) > 0) forced = g_forcePutOff.fetch_sub(1, std::memory_order_relaxed) > 0;
    if (!forced && !SehMoveGuardBusy(ctx)) {
        if (haveRef) ForgetPendingMove(lo, hi);  // this newer move goes through now
        return false;
    }
    const std::uint32_t n = g_moveGuard.left.fetch_add(1, std::memory_order_relaxed) + 1;
    if (n == 1 || n % 200 == 0)
        SHVI_LOG("gta6: SET_ENTITY_COORDS put off while an update job of the entity is pending (%u time(s), %u made "
                 "later, %u dropped)", n, g_movesLater, g_movesDropped);
    if (haveRef) {
        PendingMove* slot = nullptr;
        for (PendingMove& p : g_pendingMoves)
            if (p.used && p.args[0] == lo && p.args[1] == hi) slot = &p;
        for (PendingMove& p : g_pendingMoves)
            if (!slot && !p.used) slot = &p;
        if (!slot) slot = &g_pendingMoves[0];
        PendingMove m;
        if (SehCopyMove(ctx, &m)) {
            m.used = true;
            m.deadlineUs = NowUs() + 3000000;
            *slot = m;
        }
    }
    return true;
}

std::uint32_t MarkNativeLock();
void RestoreNativeLock(std::uint32_t depth);
bool SehCallRealMove(rage::NativeCallContext* ctx) {
    __try {
        if (g_moveGuard.real.handler) g_moveGuard.real.handler(ctx);
        else g_moveGuard.real.thunk(g_moveGuard.real.fn, ctx);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// At the start of a plugin tick: make the moves that were put off, where the entity is free now.
void MakePendingMoves() {
    if (!g_moveGuard.real.Valid()) return;
    for (PendingMove& p : g_pendingMoves) {
        if (!p.used) continue;
        if (NowUs() > p.deadlineUs) {
            p.used = false;
            ++g_movesDropped;
            continue;
        }
        std::uint64_t ret[4] = {};
        rage::NativeCallContext ctx{};
        ctx.ret = ret;
        ctx.args = p.args;
        ctx.argCount = p.argc;
        if (SehMoveGuardBusy(&ctx)) continue;
        p.used = false;
        const std::uint32_t mark = MarkNativeLock();
        if (SehCallRealMove(&ctx)) {
            if (++g_movesLater <= 3 || g_movesLater % 50 == 0)
                SHVI_LOG("gta6: a SET_ENTITY_COORDS that was put off has been made (%u so far)", g_movesLater);
        }
        else RestoreNativeLock(mark);
    }
}
void MoveGuardHandler(rage::NativeCallContext* ctx) {
    if (!MoveGuardLeaveOut(ctx)) g_moveGuard.real.handler(ctx);
}
void MoveGuardThunk(void* fn, rage::NativeCallContext* ctx) {
    if (!MoveGuardLeaveOut(ctx)) g_moveGuard.real.thunk(fn, ctx);
}

bool InstallJobWaitHook(std::uintptr_t fn) {
    if (!fn || g_jobWaitOriginal) return false;
    MH_STATUS st = MH_Initialize();
    if (st != MH_OK && st != MH_ERROR_ALREADY_INITIALIZED) return false;
    void* original = nullptr;
    auto target = reinterpret_cast<void*>(fn);
    if (MH_CreateHook(target, reinterpret_cast<void*>(&JobWaitDetour), &original) != MH_OK) return false;
    g_jobWaitOriginal = reinterpret_cast<JobWaitFn>(original);
    return MH_EnableHook(target) == MH_OK;
}

// --- tick: after the outermost script_call (live finding 2026-11-24) ---
// script_mgr_update (0x1429DFAF0) turned out to be a skeleton *init* function (it switches on
// the init mode: 1 core, 8 session), so it never runs per frame. Scripts do run through
// script_call every frame, on the game's script thread.
struct ViHook {
    GameProfile::TickFn tick = nullptr;
    gta6::TickGate gate{15000};  // >= 15 ms apart: scripts call script_call many times a frame
    gta6::ThreadContextMode threadMode = gta6::ThreadContextMode::None;  // T2.7, shvi\thread_context.txt
    gta6::ThreadContextEngine threadEngine;
};
ViHook g_vi;
// The thread the last plugin tick ran on (g_vi.gate's pin), readable from the fence detour.
std::atomic<std::uint32_t> g_tickThreadId{0};

// The fence's signature is not confirmed (its prologue saves 8 registers, so it may take
// arguments). The detour passes the four integer argument registers and rax through, so the
// original sees what its caller passed and the caller gets its return value back.
using PhysicsFence = std::uintptr_t (*)(std::uintptr_t, std::uintptr_t, std::uintptr_t, std::uintptr_t);
PhysicsFence originalPhysicsFence{};
void* physicsFenceTarget{};
void* resolvedPhysicsFence{};

void PostPhysicsTick() {
    // Natives only on the pinned script tick thread: the fence also runs on physics/worker threads,
    // whose engine TLS holds no script thread. Same thread as the tick, so no lock is shared with it.
    if (GetCurrentThreadId() != g_tickThreadId.load(std::memory_order_acquire)) return;
    const auto hook = g_postPhysicsHook.load(std::memory_order_acquire);
    if (!hook) return;
    gta6::ScopedScriptThread ctx(g_vi.threadMode, g_vi.threadEngine);
    hook();
}

std::uintptr_t PhysicsFenceDetour(std::uintptr_t a, std::uintptr_t b, std::uintptr_t c, std::uintptr_t d) {
    const std::uintptr_t r = originalPhysicsFence(a, b, c, d);
    PostPhysicsTick();
    return r;
}

// gs:[58h] is the TLS array; slot 0 is the engine's TLS block (script_instance_get,
// script_call: mov rax, gs:58h; mov rax, [rax]).
// Under a host that emulates the title's TLS (VIctory), every `mov rax, gs:[58h]` in the image is rewritten
// to `call thunk` + a 4-byte nop, and gs:[58h] of the real thread is the HOST's TLS array: reading it gave
// index 0 / pointer 0 in run 17 and crashed the scope mode in run 15. When the rewritten form is seen at a
// known site, the thunk it calls is used instead (it returns the title's TLS array in rax).
using TlsArrayThunk = std::uintptr_t (*)();
TlsArrayThunk g_tlsArrayThunk = nullptr;
void ResolveTlsThunk(std::uintptr_t siteWithGsRead) {  // address of the 9-byte read
    if (!siteWithGsRead) return;
    auto b = reinterpret_cast<const std::uint8_t*>(siteWithGsRead);
    if (b[0] != 0xE8) return;  // 65 48 8B 04 25 58 00 00 00 on real hardware
    std::int32_t rel;
    std::memcpy(&rel, b + 1, 4);
    g_tlsArrayThunk = reinterpret_cast<TlsArrayThunk>(siteWithGsRead + 5 + rel);
}
std::uintptr_t EngineTlsBlock() {
    auto arr = reinterpret_cast<const std::uintptr_t*>(g_tlsArrayThunk ? g_tlsArrayThunk() : __readgsqword(0x58));
    return arr ? arr[0] : 0;
}

// T2.8: UI_DISABLE_MENU_CONTROLS, once DISABLE_CONTROL_ACTION is bound from the native table.
rage::ViNativeHandler g_disableControlAction = nullptr;
class Gta6Controls final : public draw::Platform {
public:
    void DisableMenuControls() override { gta6::DisableControls(g_disableControlAction); }
};
Gta6Controls g_controls;

// The lock the native handlers take (vi_native_lock.h), read from their code when the table is bound. After
// a handler faults the thread still holds it; RestoreNativeLock releases it back to the depth before the call.
gta6::native_lock::Lock g_nativeLock;
bool SehCopyCode(std::uintptr_t fn, std::uint8_t* out, std::size_t n) {
    __try {
        std::memcpy(out, reinterpret_cast<const void*>(fn), n);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
bool ParseHandlerLock(std::uintptr_t fn, gta6::native_lock::Site* out) {
    std::uint8_t code[160];
    if (!SehCopyCode(fn, code, sizeof code)) return false;
    auto s = gta6::native_lock::ParseHandler(code, sizeof code, fn);
    if (!s) return false;
    *out = std::move(*s);
    return true;
}
std::uint32_t MarkNativeLock() {
    return g_nativeLock.lock ? gta6::native_lock::Depth(reinterpret_cast<const void*>(g_nativeLock.lock), GetCurrentThreadId()) : 0;
}
int SehReleaseNativeLock(std::uint32_t depth) {
    int released = 0;
    __try {
        auto release = reinterpret_cast<void (*)(void*)>(g_nativeLock.release);
        void* lock = reinterpret_cast<void*>(g_nativeLock.lock);
        while (released < 64 && gta6::native_lock::Depth(lock, GetCurrentThreadId()) > depth) {
            release(lock);
            ++released;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
    return released;
}
void RestoreNativeLock(std::uint32_t depth) {
    if (!g_nativeLock.Valid()) return;
    const std::uint32_t owner = gta6::native_lock::Owner(reinterpret_cast<const void*>(g_nativeLock.lock));
    const int released = SehReleaseNativeLock(depth);
    SHVI_LOG("gta6: native lock after the fault: owner %u, this thread %lu, depth before the call %u, released %d", owner,
             GetCurrentThreadId(), depth, released);
}

std::uint64_t NowUs() {
    static LARGE_INTEGER freq = [] { LARGE_INTEGER f; QueryPerformanceFrequency(&f); return f; }();
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    return static_cast<std::uint64_t>(c.QuadPart) * 1000000ull / static_cast<std::uint64_t>(freq.QuadPart);
}

// The registration service belongs to the main story VM. Request one tick on its
// thread if the menu was opened on another worker. Keep regular menu ticks alive.
constexpr std::uint32_t kMainStory = 0x5B5EEFFEu;
std::atomic<bool> g_wantStoryTick{false};

// Ped creation needs a script instance that may own entities (0x144F61E80 gives its id, 0 when the instance the
// engine is running on this thread has none or may not). Which instance that is depends on the script_call the
// tick follows. When a creation finds none, it asks for one extra tick after a script_call that has one.
// (Following such calls with every tick was tried on 2026-12-06: they come in bursts with gaps of one to two
// seconds, so ticks became irregular. Regular ticks stay with the pinned-thread gate.)
std::atomic<bool> g_wantOwnerTick{false};
std::uintptr_t g_ownerCheckBase = 0;  // image base on the build whose owner check is known, else 0
bool SehOwnerMayCreate() {
    if (!g_ownerCheckBase) return true;
    __try {
        std::uint32_t owner = 0;
        reinterpret_cast<char (*)(std::uint32_t*)>(g_ownerCheckBase + 0x4F61E80)(&owner);
        return owner != 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

bool IsMainStoryTick() {
    __try {
        const auto t = reinterpret_cast<std::uintptr_t>(t_tickThread);
        const auto root = t ? gta6::script::ThreadView(t).RootProgram() : 0;
        return root && gta6::script::ProgramView(root).NameHash() == kMainStory;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

bool IsStoryObject(std::uintptr_t object, std::uint32_t program, std::uint32_t typeIndex) {
    if (!object) return false;
    const auto type = *reinterpret_cast<const std::uintptr_t*>(object);
    if (!type) return false;
    const auto owner = *reinterpret_cast<const std::uintptr_t*>(type + 0x50);
    if (!owner || gta6::script::ProgramView(owner).NameHash() != program ||
        gta6::script::ProgramView(owner).TypeCount() <= typeIndex) return false;
    const auto types = *reinterpret_cast<const std::uintptr_t*>(owner + 0x30);
    return type == types + typeIndex * 136ull;
}

std::uint32_t JasonVehicleItemSerial(std::uintptr_t item) {
    __try {
        // The vehicle inventory detail returned by the engine has type 0x7bee
        // in 08D17348 (48391B87 local type 0x972). Payload follows its type pointer.
        if (!IsStoryObject(item, 0x48391B87u, 0x972)) return 0;
        const auto* data = reinterpret_cast<const std::uint32_t*>(item + sizeof(std::uintptr_t));
        return data[2] == 0x072B3FF4u && (data[7] & (1u << 11)) ? data[3] : 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
}

std::uint64_t JasonVehicleService() {
    if (!IsMainStoryTick()) {
        g_wantStoryTick.store(true, std::memory_order_relaxed);
        return 1;  // Wait for the owning thread. Nothing retained across callbacks.
    }
    __try {
        const auto cell = gta6::script::StaticAddress(reinterpret_cast<std::uintptr_t>(t_tickThread),
                                                       0x08D17348u, 0x4868);
        const auto services = cell ? *reinterpret_cast<const std::uintptr_t*>(cell) : 0;
        if (!IsStoryObject(services, 0xC3607FD5u, 0x41A)) return 0;
        const auto manager = *reinterpret_cast<const std::uintptr_t*>(services + 0x58);
        if (!IsStoryObject(manager, 0x0E8E47D1u, 0x4D1)) return 0;
        return *reinterpret_cast<const std::uint32_t*>(manager + 0x124) == 0x072B3FF4u ? manager : 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
}

// ABI 1.9 script contexts. Build 1794606036 only. A script instance (the instance list) has module +0x270, name
// hash +0x2B8, state +0x344, id +0x348 and its VM thread at +0x388; the VM thread points back at it from +0x08.
// TLS +0x1478 holds the VM thread of the calling script. The game finds the calling script from the VM thread's
// owner id and searches that script's module (+0x270) for script types. Instances all run the worker program
// B407AF85. Named scripts such as story000 are entries of the thread array (GTA6ScriptFinder), with the same layout
// but no VM thread. For both, the current VM thread's owner is pointed at the script and a frame running its
// module is pushed on that VM thread until the context ends. An instance's own VM thread is never touched: it may
// be running on another thread.
namespace script_context {
inline constexpr std::uintptr_t kThreadArrayRva = 0x9DF7858;
inline constexpr std::uintptr_t kThreadCountRva = 0x9DF7860;
inline constexpr std::size_t kModule = 0x270;
inline constexpr std::size_t kNameHash = 0x2B8;
inline constexpr std::size_t kState = 0x344;
inline constexpr std::size_t kId = 0x348;
inline constexpr std::size_t kVmThread = 0x388;
inline constexpr std::size_t kVmOwner = 0x08;
inline constexpr std::size_t kModuleNameHash = 0x10;
inline constexpr std::uint32_t kMaxThreads = 4096;
inline constexpr std::size_t kMaxDepth = 8;

struct Saved {
    std::uintptr_t slot, previous;
};
// One open context: the current VM thread's owner and frame pointer (+0x48) before it.
// Only the calling thread's own VM thread is changed: another script's VM thread may be running elsewhere.
struct Entry {
    Saved owner;
    Saved frame;
};
thread_local Entry t_stack[kMaxDepth];
thread_local std::size_t t_depth = 0;

bool Plausible(std::uintptr_t p) { return p > 0x10000 && p < 0x7FFFFFFFFFFFull && (p & 7) == 0; }

// True when script `g` is called `program`, by its own name or by its module's.
bool NamedAs(std::uintptr_t g, std::uint32_t program) {
    if (*reinterpret_cast<const std::uint32_t*>(g + kNameHash) == program) return true;
    const auto module = *reinterpret_cast<const std::uintptr_t*>(g + kModule);
    return Plausible(module) && *reinterpret_cast<const std::uint32_t*>(module + kModuleNameHash) == program;
}

// Script instance `g` when it is live and called `program`, else 0.
std::uintptr_t LiveInstanceOf(std::uintptr_t g, std::uint32_t program) {
    if (!Plausible(g) || !NamedAs(g, program)) return 0;
    const std::uint32_t id = *reinterpret_cast<const std::uint32_t*>(g + kId);
    const auto vm = *reinterpret_cast<const std::uintptr_t*>(g + kVmThread);
    if (!id || !Plausible(vm) || *reinterpret_cast<const std::uintptr_t*>(vm + kVmOwner) != g) return 0;
    return g;
}

// A live script instance called `program`, or 0. Reads only, under SEH.
std::uintptr_t SehFindInstance(std::uintptr_t instances, std::uint32_t program) {
    std::uintptr_t found = 0;
    __try {
        if (!instances) return 0;
        gta6::script::ForEachInstance(instances, [&](std::uintptr_t inst, std::uintptr_t) {
            if (!found) found = LiveInstanceOf(inst, program);
        });
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        found = 0;
    }
    return found;
}

// A running thread array entry named `program`, or 0. Reads only, under SEH.
std::uintptr_t SehFindArrayEntry(std::uintptr_t image, std::uint32_t program) {
    __try {
        const auto arr = *reinterpret_cast<const std::uintptr_t*>(image + kThreadArrayRva);
        const auto count = *reinterpret_cast<const std::uint16_t*>(image + kThreadCountRva);
        if (!Plausible(arr) || count > kMaxThreads) return 0;
        for (std::uint32_t i = 0; i < count; ++i) {
            const auto g = reinterpret_cast<const std::uintptr_t*>(arr)[i];
            if (!Plausible(g)) continue;
            if (!Plausible(*reinterpret_cast<const std::uintptr_t*>(g + kModule)) || !NamedAs(g, program)) continue;
            const std::uint8_t state = *reinterpret_cast<const std::uint8_t*>(g + kState);
            const std::uint32_t id = *reinterpret_cast<const std::uint32_t*>(g + kId);
            if (id && state >= 1 && state <= 3) return g;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return 0;
}

// Pushes a frame running the module of script `g` on VM thread `vm` (gta6::script::PushProgramFrame).
// `g` was matched by its own name or its module's (NamedAs), so an instance runs its own module, such as
// the worker program B407AF85. Fills `out` and returns true, or returns false and changes nothing.
bool SehPushFrame(std::uintptr_t vm, std::uintptr_t g, Saved* out) {
    __try {
        const auto prog = *reinterpret_cast<const std::uintptr_t*>(g + kModule);
        if (!Plausible(prog)) return false;
        const std::uintptr_t prev = gta6::script::PushProgramFrame(vm, prog);
        if (!prev) return false;
        *out = {vm + gta6::script::thread::kFrame, prev};
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Puts back one entry: the frame first, then the owner.
void Restore(const Entry& e) {
    *reinterpret_cast<std::uintptr_t*>(e.frame.slot) = e.frame.previous;
    *reinterpret_cast<std::uintptr_t*>(e.owner.slot) = e.owner.previous;
}

// Sets the open contexts aside while it lives, so the calling script is the plugin's own again,
// then puts them back as they were. The pushed frames stay in place in between.
class Suspended {
public:
    Suspended() : depth_(t_depth) {
        for (std::size_t i = depth_; i-- > 0;) {
            now_[i] = {Read(t_stack[i].owner.slot), Read(t_stack[i].frame.slot)};
            Restore(t_stack[i]);
        }
    }
    ~Suspended() {
        for (std::size_t i = 0; i < depth_; ++i) {
            *reinterpret_cast<std::uintptr_t*>(t_stack[i].frame.slot) = now_[i].frame;
            *reinterpret_cast<std::uintptr_t*>(t_stack[i].owner.slot) = now_[i].owner;
        }
    }
    Suspended(const Suspended&) = delete;
    Suspended& operator=(const Suspended&) = delete;

private:
    static std::uintptr_t Read(std::uintptr_t slot) { return *reinterpret_cast<const std::uintptr_t*>(slot); }
    struct Values {
        std::uintptr_t owner, frame;
    };
    std::size_t depth_;
    Values now_[kMaxDepth]{};
};

// The VM thread in TLS when it has a readable owner, or 0.
std::uintptr_t SehCurrentVmThread(std::uintptr_t slot) {
    __try {
        const auto vm = *reinterpret_cast<const std::uintptr_t*>(slot);
        if (!Plausible(vm) || !Plausible(*reinterpret_cast<const std::uintptr_t*>(vm + kVmOwner))) return 0;
        return vm;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

// Logs the instance list, for a lookup that found nothing.
void SehLogInstances(std::uintptr_t instances) {
    __try {
        if (!instances) {
            SHVI_LOG("gta6:   no instance list");
            return;
        }
        std::size_t n = gta6::script::ForEachInstance(instances, [&](std::uintptr_t g, std::uintptr_t) {
            const auto m = *reinterpret_cast<const std::uintptr_t*>(g + kModule);
            const auto vm = *reinterpret_cast<const std::uintptr_t*>(g + kVmThread);
            SHVI_LOG("gta6:   instance %p name %08X module %08X state %u id %u vm %p back %p", reinterpret_cast<void*>(g),
                     *reinterpret_cast<const std::uint32_t*>(g + kNameHash),
                     Plausible(m) ? *reinterpret_cast<const std::uint32_t*>(m + kModuleNameHash) : 0,
                     *reinterpret_cast<const std::uint8_t*>(g + kState), *reinterpret_cast<const std::uint32_t*>(g + kId),
                     reinterpret_cast<void*>(vm),
                     reinterpret_cast<void*>(Plausible(vm) ? *reinterpret_cast<const std::uintptr_t*>(vm + kVmOwner) : 0));
        });
        SHVI_LOG("gta6:   %zu instances", n);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        SHVI_LOG("gta6: script context: instance list read faulted");
    }
}

// Logs the thread array and the calling thread's owner, for a lookup that found nothing.
void SehLogThreads(std::uintptr_t image, std::uintptr_t tls, std::size_t tlsOffset, std::uint32_t program) {
    __try {
        const auto arr = *reinterpret_cast<const std::uintptr_t*>(image + kThreadArrayRva);
        const auto count = *reinterpret_cast<const std::uint16_t*>(image + kThreadCountRva);
        const auto cur = tls ? *reinterpret_cast<const std::uintptr_t*>(tls + tlsOffset) : 0;
        const auto owner = Plausible(cur) ? *reinterpret_cast<const std::uintptr_t*>(cur + kVmOwner) : 0;
        SHVI_LOG("gta6: script context 0x%08X not found: thread array %p, %u threads; current VM thread %p, owner %p",
                 program, reinterpret_cast<void*>(arr), count, reinterpret_cast<void*>(cur), reinterpret_cast<void*>(owner));
        if (Plausible(owner)) {
            const auto m = *reinterpret_cast<const std::uintptr_t*>(owner + kModule);
            SHVI_LOG("gta6:   owner: name %08X module %p (%08X) state %u id %u vm %p",
                     *reinterpret_cast<const std::uint32_t*>(owner + kNameHash), reinterpret_cast<void*>(m),
                     Plausible(m) ? *reinterpret_cast<const std::uint32_t*>(m + kModuleNameHash) : 0,
                     *reinterpret_cast<const std::uint8_t*>(owner + kState), *reinterpret_cast<const std::uint32_t*>(owner + kId),
                     reinterpret_cast<void*>(*reinterpret_cast<const std::uintptr_t*>(owner + kVmThread)));
        }
        if (!Plausible(arr) || count > kMaxThreads) return;
        for (std::uint32_t i = 0; i < count; ++i) {
            const auto g = reinterpret_cast<const std::uintptr_t*>(arr)[i];
            if (!Plausible(g)) continue;
            const auto m = *reinterpret_cast<const std::uintptr_t*>(g + kModule);
            const auto vm = *reinterpret_cast<const std::uintptr_t*>(g + kVmThread);
            SHVI_LOG("gta6:   [%u] %p name %08X module %08X state %u id %u vm %p back %p%s", i, reinterpret_cast<void*>(g),
                     *reinterpret_cast<const std::uint32_t*>(g + kNameHash),
                     Plausible(m) ? *reinterpret_cast<const std::uint32_t*>(m + kModuleNameHash) : 0,
                     *reinterpret_cast<const std::uint8_t*>(g + kState), *reinterpret_cast<const std::uint32_t*>(g + kId),
                     reinterpret_cast<void*>(vm),
                     reinterpret_cast<void*>(Plausible(vm) ? *reinterpret_cast<const std::uintptr_t*>(vm + kVmOwner) : 0),
                     g == owner ? " <- current" : "");
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        SHVI_LOG("gta6: script context: thread list read faulted");
    }
}

// Puts back every context the tick left open, newest first.
std::size_t Unwind() {
    const std::size_t open = t_depth;
    while (t_depth) Restore(t_stack[--t_depth]);
    return open;
}
}  // namespace script_context

// Runs after each outermost script_call. The gate pins the first thread and spaces ticks
// (scripts call many times a frame), so plugins tick about once a frame on the script thread.
void TickAfterScriptCall() {
    if (!g_vi.tick) return;
    static std::atomic<std::uint64_t> ticks{0};
    // One tick at a time: script calls arrive on several worker threads.
    static std::atomic_flag busy = ATOMIC_FLAG_INIT;
    if (busy.test_and_set(std::memory_order_acquire)) return;
    struct Release { ~Release() { busy.clear(std::memory_order_release); } } release;
    const bool storyTick = g_wantStoryTick.load(std::memory_order_relaxed) && IsMainStoryTick() &&
                           g_wantStoryTick.exchange(false, std::memory_order_relaxed);
    // A ped creation that found no owning script on its tick asked for one tick after a call that has one.
    const bool ownerTick = g_wantOwnerTick.load(std::memory_order_relaxed) && SehOwnerMayCreate() &&
                           g_wantOwnerTick.exchange(false, std::memory_order_relaxed);
    if (!g_vi.gate.Allow(GetCurrentThreadId(), NowUs()) && !storyTick && !ownerTick) return;
    g_tickThreadId.store(GetCurrentThreadId(), std::memory_order_release);
    std::uint64_t n = ticks.fetch_add(1, std::memory_order_relaxed);
    if (n == 0) SHVI_LOG("gta6: first tick (after script_call, thread %lu)", GetCurrentThreadId());
    // T1.4 runtime check: script_call rate per tick (async continuations resume through it).
    static std::uint64_t lastCalls = 0;
    if (n % 600 == 599) {
        std::uint64_t c = g_call.calls.load(std::memory_order_relaxed);
        SHVI_LOG("gta6: script_call %.1f per tick over the last 600 ticks; tick thread %lu, moved %llu time(s)",
                 double(c - lastCalls) / 600.0, g_vi.gate.Thread(), static_cast<unsigned long long>(g_vi.gate.Repins()));
        lastCalls = c;
    }
    gta6::ScopedScriptThread ctx(g_vi.threadMode, g_vi.threadEngine);
    MakePendingMoves();
    g_vi.tick();
    if (std::size_t open = script_context::Unwind()) {
        static std::atomic<int> logged{0};
        if (logged.fetch_add(1) < 8) SHVI_LOG("gta6: %zu script context(s) left open over a wait, put back", open);
    }
}

// No C++ objects in here: __try can't coexist with unwinding in one frame.
bool ReadModeFields(std::uintptr_t global, std::uint32_t* cur, std::uint32_t* req) {
    __try {
        auto obj = *reinterpret_cast<const std::uintptr_t*>(global);
        if (!obj) return false;
        *cur = *reinterpret_cast<const std::uint32_t*>(obj + gta6::kModeCurrentOffset);
        *req = *reinterpret_cast<const std::uint32_t*>(obj + gta6::kModeRequestedOffset);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Entity API helpers (ABI 1.2). No C++ objects in these frames (__try).
using EntityResolveFn = void* (*)(const std::uint64_t* ref);
using EntityMakeRefFn = void (*)(void* obj, std::uint64_t* out, int mode);
std::size_t SehLiveItems(std::uintptr_t poolGlobal, std::uintptr_t* out, std::size_t max, bool* ok) {
    __try {
        auto p = *reinterpret_cast<const std::uintptr_t*>(poolGlobal);
        *ok = true;
        return p ? gta6::ecs::LiveItems(p, out, max) : 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        *ok = false;
        return 0;
    }
}
// mode 2 is what every script command passes: it gives the entity's script reference and makes one when the
// entity has none. Mode 0 only looks: an entity nobody referenced yet gives a null reference.
bool SehMakeRef(EntityMakeRefFn fn, std::uintptr_t obj, std::uint64_t* out, int mode = 2) {
    __try {
        out[0] = out[1] = 0;
        fn(reinterpret_cast<void*>(obj), out, mode);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        out[0] = out[1] = 0;
        return false;
    }
}
// A new script reference takes an entry of a fixed pool (0x1498F84A0 on build 1794606036: base, entry size,
// capacity at +12, entries in use at +16) that the entity keeps until it dies. The engine traps when the pool
// is empty, in our call and then in its own (seen 2026-12-06: 961 trapped calls of ours, then the game's own
// one ended the process). So enumeration makes new references only while the pool keeps a reserve.
struct RefPoolState { std::uint32_t capacity = 0, used = 0; bool ok = false; };
RefPoolState SehRefPool(std::uintptr_t global) {
    RefPoolState r;
    __try {
        auto pool = *reinterpret_cast<const std::uintptr_t*>(global);
        if (!pool) return r;
        r.capacity = *reinterpret_cast<const std::uint32_t*>(pool + 12);
        r.used = *reinterpret_cast<const std::uint32_t*>(pool + 16);
        r.ok = r.capacity != 0 && r.used <= r.capacity;
    } __except (EXCEPTION_EXECUTE_HANDLER) { r.ok = false; }
    return r;
}
// T1.13: copies the version string once it is non-empty. False while empty or unreadable.
bool SehReadVersion(std::uintptr_t at, char* out, std::size_t n) {
    __try {
        const char* p = reinterpret_cast<const char*>(at);
        std::size_t i = 0;
        for (; i + 1 < n && p[i]; ++i) out[i] = (p[i] >= 0x20 && p[i] < 0x7F) ? p[i] : '?';
        out[i] = 0;
        return i > 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
// T1.9 (static): the player's CPed object global is set once a player ped exists
// and cleared by 0x1427FA0E0 on teardown. 1 = set, 0 = null, -1 = unreadable.
int SehReadPlayerPed(std::uintptr_t global) {
    __try {
        return *reinterpret_cast<const std::uintptr_t*>(global) != 0 ? 1 : 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}
void* SehResolve(EntityResolveFn fn, const std::uint64_t* ref) {
    __try {
        return fn(ref);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return nullptr;
    }
}

// T2.4: the first live script instance running program `prog`, then the VM's
// static formula on its thread. Read-only; no C++ objects with destructors here.
std::uintptr_t SehStaticPtr(std::uintptr_t instances, std::uint32_t prog, std::uint32_t module, std::uint32_t field) {
    __try {
        namespace sc = gta6::script;
        std::uintptr_t found = 0;
        sc::ForEachInstance(instances, [&](std::uintptr_t inst, std::uintptr_t thr) {
            if (found || !thr) return;
            std::uintptr_t p = *reinterpret_cast<const std::uintptr_t*>(inst + sc::instance::kProgram);
            if (!p || sc::ProgramView(p).NameHash() != prog) return;
            found = sc::StaticAddress(thr, module ? module : prog, field);
        });
        return found;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

std::string ReadSmallFile(const std::wstring& path) {
    std::string s;
    if (std::FILE* f = _wfopen(path.c_str(), L"rb")) {
        char buf[256];
        std::size_t n = std::fread(buf, 1, sizeof buf, f);
        s.assign(buf, n);
        std::fclose(f);
    }
    return s;
}

class Gta6Xbox final : public GameProfile {
public:
    const char* Name() const override { return "GTA VI (Xbox Series build, analysis profile)"; }
    bool Matches(const HostInfo& host) const override {
        return IEquals(host.exeName, L"game_scarlett_master.exe");
    }
    std::uint32_t Build() const override { return build_; }
    std::vector<std::wstring_view> AntiCheatModules() const override { return {}; }
    std::vector<std::wstring_view> OnlineCommandLineFlags() const override { return {}; }
    std::vector<scan::Target> ScanTargets() const override { return XboxTargets(); }

    ResolveResult Resolve(const HostInfo& host, const pe::Module& exe, std::string* log) override {
        auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(exe.image.begin);
        auto nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(exe.image.begin + dos->e_lfanew);
        build_ = nt->FileHeader.TimeDateStamp;
        constexpr std::size_t fenceRva = 0x2bb54f0;
        constexpr unsigned char fencePrologue[] = {
            0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54,
            0x56, 0x57, 0x55, 0x53, 0x48, 0x83, 0xec, 0x28,
        };
        resolvedPhysicsFence = nullptr;
        if (build_ == 1794606036u && nt->OptionalHeader.SizeOfImage >= fenceRva + sizeof(fencePrologue)) {
            auto* candidate = reinterpret_cast<void*>(exe.image.begin + fenceRva);
            if (std::memcmp(candidate, fencePrologue, sizeof(fencePrologue)) == 0) resolvedPhysicsFence = candidate;
        }

        auto targets = XboxTargets();
        scan::Report r = scan::ResolveAll(scan::Scanner(exe), targets);
        if (log) *log = r.log;
        if (!r.Ok()) return ResolveResult::Retry;

        std::uintptr_t hashFn = r.Get(target::kStringHash);  // already probe-validated
        engine_.BindAddress<std::uint32_t(const char*, std::uint32_t)>(EngineHash("STRING_HASH"), hashFn);
        engine_.BindAddress<float(std::uint32_t)>(EngineHash("PARAM_GET_FLOAT"), r.Get(target::kParamFloat));
        engine_.BindAddress<std::int32_t(std::uint32_t)>(EngineHash("PARAM_GET_INT"), r.Get(target::kParamInt));
        scriptStore_ = r.Get(target::kScriptStore);
        scriptMgrUpdate_ = r.Get(target::kScriptMgrUpdate);
        // The guard signal needs both the global and proof of the field layout.
        if (r.Get(target::kModeLayout)) modeGlobal_ = r.Get(target::kGameModeObj);
        ResolveScriptRuntime(r, host, exe);
        entityResolve_ = reinterpret_cast<EntityResolveFn>(r.Get(target::kEntityResolve));
        entityMakeRef_ = reinterpret_cast<EntityMakeRefFn>(r.Get(target::kEntityMakeRef));
        poolPeds_ = r.Get(target::kPoolPeds);
        poolVehicles_ = r.Get(target::kPoolVehicles);
        poolObjects_ = r.Get(target::kPoolObjects);
        playerPed_ = r.Get(target::kPlayerPedObj);
        versionString_ = r.Get(target::kVersionString);
        instances_ = r.Get(target::kInstances);
        LoadNativeTable(host, exe);
        InstallHudText(r);
        ConfigureThreadContext(host, r);
        SHVI_LOG("gta6: game-ready signal: player ped global %p%s", reinterpret_cast<void*>(playerPed_),
                 playerPed_ ? "" : " NOT FOUND (plugins stay off)");
        SHVI_LOG("gta6: entity api: resolve %p, make_ref %p, pool globals peds %p vehicles %p objects %p "
                 "(no pickup pool in this build: pickups are objects)",
                 reinterpret_cast<void*>(entityResolve_), reinterpret_cast<void*>(entityMakeRef_),
                 reinterpret_cast<void*>(poolPeds_), reinterpret_cast<void*>(poolVehicles_),
                 reinterpret_cast<void*>(poolObjects_));
        SHVI_LOG("gta6: %s resolved, %zu engine functions bound, ScriptStore at %p (host %ls)",
                 Name(), engine_.Size(), reinterpret_cast<void*>(scriptStore_), host.exeName.c_str());
        return ResolveResult::Ok;
    }

    NativeTarget FindTarget(std::uint64_t hash) override {
        NativeTarget t = engine_.Find(hash);
        if (t.Valid() && g_jobWaitOriginal && entityResolve_ && hash == EngineHash("SET_ENTITY_COORDS")) {
            g_moveGuard.base = g_ownerCheckBase;
            g_moveGuard.resolve = entityResolve_;
            g_moveGuard.real = t;
            return t.handler ? NativeTarget(&MoveGuardHandler) : NativeTarget(&MoveGuardThunk, t.fn);
        }
        return t;
    }
    const NativeTable* LoadedNatives() const override { return haveNatives_ ? &natives_ : nullptr; }
    bool CurrentScript(std::uintptr_t* thread, std::uint32_t* program) override {
        const auto t = reinterpret_cast<std::uintptr_t>(t_vmThread);
        if (!t || !SehRootProgramName(t, program)) return false;
        *thread = t;
        return true;
    }
    Invoker::FaultRecovery NativeFaultRecovery() const override {
        return g_nativeLock.Valid() ? Invoker::FaultRecovery{&MarkNativeLock, &RestoreNativeLock} : Invoker::FaultRecovery{};
    }

    // Tick source: detour the script manager's per-frame update (registered with
    // the game skeleton under 0x0B3A5867). Statically derived; per-frame and
    // single-thread behaviour are enforced by TickGate rather than assumed.
    bool InstallTick(TickFn tick) override {
        // The script_call detour is installed at Resolve time (ResolveScriptRuntime).
        if (!g_call.target || !modeGlobal_) {
            SHVI_LOG("gta6: tick needs the script_call detour and the game-mode signal; plugins stay off");
            return false;
        }
        g_vi.tick = tick;
        // Optional and experimental: a failure here skips only the post-physics callback.
        if (GetEnvironmentVariableW(L"BENCHMARK_POST_PHYSICS_TICK", nullptr, 0) != 0 && !physicsFenceTarget) {
            auto* target = resolvedPhysicsFence;
            if (!target) {
                SHVI_LOG("gta6: requested post-physics callback is unavailable on this build; skipped");
            } else if (MH_CreateHook(target, reinterpret_cast<void*>(&PhysicsFenceDetour),
                                     reinterpret_cast<void**>(&originalPhysicsFence)) != MH_OK) {
                SHVI_LOG("gta6: post-physics hook could not be created at %p; skipped", target);
            } else if (MH_EnableHook(target) != MH_OK) {
                MH_RemoveHook(target);
                SHVI_LOG("gta6: post-physics hook could not be enabled at %p; skipped", target);
            } else {
                physicsFenceTarget = target;
                SHVI_LOG("gta6: experimental movement callback after physics fence %p", target);
            }
        }
        SHVI_LOG("gta6: tick after script_call %p (script_mgr_update %p is an init function, not hooked)",
                 g_call.target, reinterpret_cast<void*>(scriptMgrUpdate_));
        return true;
    }
    void RemoveTick() override {
        if (physicsFenceTarget) {
            g_tickThreadId.store(0, std::memory_order_release);  // no new callbacks from the fence
            MH_DisableHook(physicsFenceTarget);
            MH_RemoveHook(physicsFenceTarget);  // so a later InstallTick can create it again
            physicsFenceTarget = nullptr;
        }
        if (g_link.target) MH_DisableHook(g_link.target);
        if (g_call.target) MH_DisableHook(g_call.target);
        g_vi.tick = nullptr;
    }
    // Peds, vehicles and objects: the three pools named by the pool config (T1.8).
    // The build has no pickup pool (no pool config is named for pickups; the
    // pickup natives return objects), so SHVI_ENTITY_PICKUP stays unsupported.
    int WorldGetAll(std::uint32_t kind, std::uint64_t* refs, int max) override {
        std::uintptr_t pool = kind == 0 ? poolPeds_ : kind == 1 ? poolVehicles_ : kind == 2 ? poolObjects_ : 0;
        if (!pool || !entityMakeRef_) return -4;  // unsupported
        std::vector<std::uintptr_t> objs(static_cast<std::size_t>(max));
        bool ok = false;
        std::size_t live = SehLiveItems(pool, objs.data(), objs.size(), &ok);
        if (!ok) return -2;  // not ready
        std::size_t n = live < objs.size() ? live : objs.size();
        // Entities that already have a script reference cost nothing. New references only within the pool's
        // reserve (above); where the pool is not known, as before.
        const std::uintptr_t refPool = build_ == 1794606036u && g_heaps.imageBase ? g_heaps.imageBase + 0x98F84A0 : 0;
        std::size_t made = 0, left = 0;
        for (std::size_t i = 0; i < n; ++i) {
            std::uint64_t* out = refs + 2 * i;
            if (!refPool) { SehMakeRef(entityMakeRef_, objs[i], out); continue; }
            SehMakeRef(entityMakeRef_, objs[i], out, 0);
            if (out[0]) continue;
            const RefPoolState st = SehRefPool(refPool);
            // Objects are many (thousands): they stop at half the pool, so peds and vehicles still get theirs.
            const std::uint32_t share = kind == 2 ? st.capacity / 2 : st.capacity / 4;
            const std::uint32_t reserve = share > 256 ? share : 256;
            if (st.ok && st.capacity - st.used > reserve) { SehMakeRef(entityMakeRef_, objs[i], out); ++made; }
            else ++left;
        }
        if (refPool) {
            static std::atomic<int> said{0};
            static std::atomic<bool> saidFull{false};
            const RefPoolState st = SehRefPool(refPool);
            if (made && said.fetch_add(1) < 6)
                SHVI_LOG("gta6: world_get_all kind %u: %zu live, %zu new script references; reference pool %u of %u in use",
                         kind, live, made, st.used, st.capacity);
            if (left && !saidFull.exchange(true))
                SHVI_LOG("gta6: world_get_all kind %u: %zu entities left without a reference (null in the list): the "
                         "reference pool is at %u of %u and the rest is the game's", kind, left, st.used, st.capacity);
        }
        return static_cast<int>(live > 0x7FFFFFFF ? 0x7FFFFFFF : live);
    }
    Readiness GameReady() override {
        // Once per session: log the title version next to the PE timestamp
        // that game_build() reports and the native table is keyed by (T1.13).
        if (versionString_ && !versionLogged_) {
            char v[65];
            if (SehReadVersion(versionString_, v, sizeof v)) {
                versionLogged_ = true;
                SHVI_LOG("gta6: title version \"%s\", build key (PE timestamp) %u", v, build_);
            }
        }
        if (!playerPed_) return Readiness::Unknown;
        int v = SehReadPlayerPed(playerPed_);
        return v < 0 ? Readiness::Unknown : v ? Readiness::Ready : Readiness::NotReady;
    }
    void* EntityPtr(const std::uint64_t* ref) override {
        if (!entityResolve_ || !ref || ref[0] == 0) return nullptr;  // the engine skips null refs too
        return SehResolve(entityResolve_, ref);
    }

    GameMode QueryMode(Invoker&) override {
        if (!modeGlobal_) return GameMode::Unknown;  // fail closed
        std::uint32_t cur = 0, req = 0;
        bool have = ReadModeFields(modeGlobal_, &cur, &req);
        return gta6::ClassifyMode(have, cur, req);
    }

    // ABI 1.9: build 1794606036 only. The wrapper lives outside the program and calls the VI handler by RVA.
    int CallNativeTask(std::uint64_t native, std::uint64_t taskType, const std::uint64_t* args, std::uint32_t argc,
                       std::uint64_t* task) override {
        namespace nt = gta6::native_task;
        if (build_ != 1794606036u || !g_heaps.imageBase) return SHVI_E_UNSUPPORTED;
        NativeTarget t = engine_.Find(native);
        const auto fn = reinterpret_cast<std::uintptr_t>(t.fn);
        if (t.thunk != &detail::ViNativeThunk || fn <= g_heaps.imageBase || fn - g_heaps.imageBase > UINT32_MAX) {
            SHVI_LOG("native task: 0x%016llX is not a script native of this build", static_cast<unsigned long long>(native));
            return SHVI_E_UNSUPPORTED;
        }
        const auto rva = static_cast<std::uint32_t>(fn - g_heaps.imageBase);
        std::uintptr_t prog = 0;
        TaskProgram tp{};
        if (int rc = OpenNativeProgram(&prog, &tp); rc != SHVI_OK) return rc;
        const std::int64_t type = SehFindTaskType(tp, taskType);
        if (type < 0) {
            SHVI_LOG("native task: no closed Task type 0x%016llX in program native", static_cast<unsigned long long>(taskType));
            return SHVI_E_UNSUPPORTED;
        }
        auto bytes = nt::Build(argc, static_cast<std::uint32_t>(type), rva, tp.obfuscated);
        std::uint32_t offset = 0;
        if (!bytes || !NativeTaskStub(prog, tp.code, *bytes, &offset)) return SHVI_E_UNSUPPORTED;
        static std::atomic<int> logged{0};
        if (logged.fetch_add(1) < 16)
            SHVI_LOG("native task: 0x%016llX rva 0x%X, %u cells, task type 0x%X, wrapper offset 0x%X",
                     static_cast<unsigned long long>(native), rva, argc, static_cast<unsigned>(type), offset);
        return CallScriptFunction(nt::kProgram, offset, args, argc, task, 1);
    }

    // ABI 1.9: the game's own Task.IsCompleted, run from a wrapper in program native.
    int TaskIsCompleted(std::uint64_t task, std::int32_t* done) override {
        namespace nt = gta6::native_task;
        if (build_ != 1794606036u) return SHVI_E_UNSUPPORTED;
        std::uintptr_t prog = 0;
        TaskProgram tp{};
        if (int rc = OpenNativeProgram(&prog, &tp); rc != SHVI_OK) return rc;
        std::uint32_t offset = 0;
        if (!NativeTaskStub(prog, tp.code, nt::BuildIsCompleted(tp.obfuscated), &offset)) return SHVI_E_UNSUPPORTED;
        std::uint64_t ret = 0;
        const int rc = CallScriptFunction(nt::kProgram, offset, &task, 1, &ret, 1);
        if (rc == SHVI_OK) *done = (ret & 0xFF) != 0;
        return rc;
    }

    // Program native, checked against the game's own wrapper that every wrapper here copies.
    int OpenNativeProgram(std::uintptr_t* prog, TaskProgram* tp) {
        namespace nt = gta6::native_task;
        {
            std::lock_guard lock(g_programsMu);
            if (auto it = g_programs.find(nt::kProgram); it != g_programs.end()) *prog = it->second;
        }
        if (!*prog || !SehReadTaskProgram(*prog, tp)) return SHVI_E_NOT_READY;
        auto donor = nt::Build(2, nt::kDonorType, nt::kDonorNative, tp->obfuscated);
        if (!donor || !SehBytesEqual(tp->code + nt::kDonorOffset, donor->data(), donor->size())) {
            SHVI_LOG("native task: program native differs from the expected wrapper; refusing");
            return SHVI_E_UNSUPPORTED;
        }
        return SHVI_OK;
    }

    // ABI 1.6: a script function, run on the thread whose outermost script_call just returned.
    int CallScriptFunction(std::uint32_t program, std::uint32_t offset, const std::uint64_t* args, std::uint32_t argc,
                           std::uint64_t* ret, std::uint32_t retc) override {
        if (!g_call.original || !t_tickThread) return SHVI_E_NOT_READY;
        std::uintptr_t prog = 0;
        {
            std::lock_guard lock(g_programsMu);
            if (auto it = g_programs.find(program); it != g_programs.end()) prog = it->second;
        }
        if (!prog) return SHVI_E_NOT_READY;
        ProgramInfo pi{};
        if (!ReadProgram(prog, &pi) || !pi.valid || pi.name != program) return SHVI_E_NOT_READY;
        if (offset == gta6::vehicle_experiment::kSentinel) {
            if (build_ != 1794606036u ||
                program != gta6::vehicle_experiment::kProgram || argc != 13 || retc != 1 ||
                !VehicleStubOffset(prog, &offset)) {
                SHVI_LOG("vehicle wrapper: refused (build %u, program %08X, argc %u, retc %u, or no place for the wrapper); no native was called",
                         build_, program, argc, retc);
                return SHVI_E_UNSUPPORTED;
            }
        }
        // The ped wrapper on a thread whose script instance may not own entities: the engine would hand back a
        // finished task with no ped. Do not call; ask for a tick where it can work, and let the caller repeat.
        if (g_heaps.imageBase && build_ == 1794606036u && program == 0x48391B87u && offset == 0x18247u) {
            if (!SehOwnerMayCreate()) {
                static std::atomic<int> said{0};
                if (said.fetch_add(1) < 4)
                    SHVI_LOG("gta6: ped creation put off: the script instance on this thread may not own entities; "
                             "an extra tick follows the next script_call that has one");
                g_wantOwnerTick.store(true, std::memory_order_relaxed);
                return SHVI_E_NOT_READY;
            }
        }
        ScriptFnRef ref{offset, 0, prog};
        static std::atomic<int> logged{0};
        if (logged.fetch_add(1) < 16)
            SHVI_LOG("gta6: script_function_call program 0x%08X (%p) offset 0x%X argc %u retc %u on thread %p", program,
                     reinterpret_cast<void*>(prog), offset, argc, retc, t_tickThread);
        int heap = -2;
        if (g_heaps.imageBase) {
            HeapProbe hp{};
            bool probed = SehProbeHeaps(g_heaps.imageBase, EngineTlsBlock(), &hp);
            if (probed && g_heaps.mode == -1) {
                int best = 0;
                for (int i = 1; i < 3; ++i)
                    if (hp.poolHits[i] > hp.poolHits[best]) best = i;
                if (hp.poolHits[best] && static_cast<std::uint32_t>(best) != hp.index) heap = best;
            } else if (g_heaps.mode >= 0) {
                heap = g_heaps.mode;
            }
            static std::atomic<int> heapLogged{0};
            if (heapLogged.fetch_add(1) < 16) {
                if (!probed) SHVI_LOG("gta6: script heaps unreadable");
                else
                    SHVI_LOG("gta6: script heap of this thread: index %u (%p); %u pools; heaps [0] %p %u/%u slots, %u pool ids "
                             "[1] %p %u/%u, %u [2] %p %u/%u, %u; call runs under %s%d",
                             hp.index, reinterpret_cast<void*>(hp.current), hp.pools, reinterpret_cast<void*>(hp.heap[0]),
                             hp.keys[0], hp.count[0], hp.poolHits[0], reinterpret_cast<void*>(hp.heap[1]), hp.keys[1],
                             hp.count[1], hp.poolHits[1], reinterpret_cast<void*>(hp.heap[2]), hp.keys[2], hp.count[2],
                             hp.poolHits[2], heap >= 0 ? "heap " : "the current heap ", heap >= 0 ? heap : -1);
            }
        }
        static std::atomic<int> gatesLogged{0};
        if (g_heaps.imageBase && program == 0x48391B87u && offset == 0x18247u && argc >= 3 &&
            gatesLogged.fetch_add(1) < 8) {  // the ped wrapper: why a creation would be refused
            SpawnDiag d{};
            bool okd = SehSpawnDiag(g_heaps.imageBase, args[0], &d);
            float x = 0, y = 0, z = 0;
            std::uint32_t xb = static_cast<std::uint32_t>(args[1]), yb = static_cast<std::uint32_t>(args[1] >> 32),
                          zb = static_cast<std::uint32_t>(args[2]);
            std::memcpy(&x, &xb, 4); std::memcpy(&y, &yb, 4); std::memcpy(&z, &zb, 4);
            SHVI_LOG("gta6: ped creation gates%s: owner instance %u, model info %p type %u (without deny list %p type %u), "
                     "ped pool %u / %u, at %.1f %.1f %.1f", okd ? "" : " (FAULT)", d.owner, reinterpret_cast<void*>(d.info),
                     d.typeChecked, reinterpret_cast<void*>(d.infoAny), d.typeAny, d.pool24, d.pool28, x, y, z);
            SHVI_LOG("gta6: ped creation owner check: TLS object %p, instance id %u -> %p, state %u, may-create rva 0x%llX -> %d",
                     reinterpret_cast<void*>(d.tlsObj), d.id, reinterpret_cast<void*>(d.inst), d.state,
                     static_cast<unsigned long long>(d.mayCreate ? d.mayCreate - g_heaps.imageBase : 0), d.mayCreateResult);
        }
        std::uint32_t snapN[3] = {};
        HeapProbe hpPin{};
        if (g_pinMode && g_heaps.imageBase && SehProbeHeaps(g_heaps.imageBase, EngineTlsBlock(), &hpPin))
            for (int hi = 0; hi < 3; ++hi)
                if (hpPin.heap[hi]) snapN[hi] = SehSnapshotHandles(hpPin.heap[hi], g_snapBefore[hi], 8192);
        bool ok = heap >= 0 ? SehScriptCallInHeap(g_call.original, t_tickThread, &ref, argc, args, ret, retc,
                                                  g_heaps.imageBase, heap)
                            : SehScriptCall(g_call.original, t_tickThread, &ref, argc, args, ret, retc);
        if (ok && g_pinMode && heap >= 0 && retc == 1 && ret && ret[0] > 0x10000) {
            int changedSlots = 0;
            for (int hi = 0; hi < 3; ++hi) {
                if (!snapN[hi]) continue;
                std::uint32_t n = SehSnapshotHandles(hpPin.heap[hi], g_snapAfter[hi], snapN[hi]);
                for (std::uint32_t k = 0; k < n && changedSlots < 24; ++k) {
                    std::uint64_t b = g_snapBefore[hi][k], a2 = g_snapAfter[hi][k];
                    if (a2 == b) continue;
                    ++changedSlots;
                    bool pinned = false;
                    // A slot that was a small free-list link and now holds a big value is a new handle.
                    if (g_pinMode >= 2 && (a2 >> 56) == 1 && (b >> 32) == 0)
                        pinned = SehWriteSlot(hpPin.heap[hi], k, (a2 & 0x00FFFFFFFFFFFFFFull) | (2ull << 56));
                    SHVI_LOG("gta6: handle slot changed by the call: heap %d slot %u: %llX -> %llX%s (result %p)", hi, k,
                             static_cast<unsigned long long>(b), static_cast<unsigned long long>(a2), pinned ? " [type 1 -> 2]" : "",
                             reinterpret_cast<void*>(ret[0]));
                }
            }
            if (!changedSlots) SHVI_LOG("gta6: no handle slot changed during the call (result %p)", reinterpret_cast<void*>(ret[0]));
        }
        if (!ok) {
            SHVI_LOG("gta6: script_function_call 0x%08X+0x%X faulted", program, offset);
            return SHVI_E_INVALID_ARG;
        }
        return SHVI_OK;
    }

    // ABI 1.7: a table-2 (strong) handle through the engine's own helper, owned by the current script instance.
    int PinScriptObject(std::uint64_t object, std::uint64_t* pin) override {
        if (!g_heaps.imageBase) return SHVI_E_UNSUPPORTED;
        if (!t_tickThread) return SHVI_E_NOT_READY;
        // The pin belongs to the plugin's own script, not to a script whose context is open: that one may end first.
        script_context::Suspended asOwnScript;
        std::uintptr_t instance = 0;
        if (!SehCurrentScriptInstance(EngineTlsBlock(), &instance) || !instance) return SHVI_E_NOT_READY;
        std::lock_guard lock(g_pins.mu);
        std::uint32_t i = 0;
        while (i < ScriptPins::kSlots && g_pins.used[i]) ++i;
        if (i == ScriptPins::kSlots) return SHVI_E_INVALID_ARG;
        ScriptPins::Holder& h = g_pins.holders[i];
        h = {};
        bool ok = SehPinObject(g_heaps.imageBase, &h, object);
        static std::atomic<int> logged{0};
        if (logged.fetch_add(1) < 32)
            SHVI_LOG("gta6: pin %p -> %s handle %08X instance %u reg %08X (slot %u)", reinterpret_cast<void*>(object),
                     ok ? "ok" : "FAULT", h.w[0], h.w[1], h.w[2], i);
        if (!ok || !h.w[0] || (h.w[0] & 0xF) != 2) {
            if (ok && h.w[0]) SehUnpinObject(g_heaps.imageBase, &h);
            return SHVI_E_INVALID_ARG;
        }
        g_pins.used[i] = true;
        *pin = i + 1;
        return SHVI_OK;
    }
    int UnpinScriptObject(std::uint64_t pin) override {
        if (!g_heaps.imageBase) return SHVI_E_UNSUPPORTED;
        if (!t_tickThread) return SHVI_E_NOT_READY;
        if (pin == 0 || pin > ScriptPins::kSlots) return SHVI_E_INVALID_ARG;
        std::lock_guard lock(g_pins.mu);
        std::uint32_t i = static_cast<std::uint32_t>(pin - 1);
        if (!g_pins.used[i]) return SHVI_E_INVALID_ARG;
        bool ok = SehUnpinObject(g_heaps.imageBase, &g_pins.holders[i]);
        g_pins.used[i] = false;
        g_pins.holders[i] = {};
        if (!ok) SHVI_LOG("gta6: unpin slot %u faulted", i);
        return ok ? SHVI_OK : SHVI_E_INVALID_ARG;
    }

    // ABI 1.8 HUD text (vi_hud.h).
    int ShowSubtitle(const char* text, std::int32_t durationMs) override {
        namespace hud = gta6::hud;
        if (!hud::g_hooks.installed || !hudObjectiveSet_ || !hudObjectivePrint_) return SHVI_E_UNSUPPORTED;
        if (!t_tickThread) return SHVI_E_NOT_READY;
        if (std::strlen(text) > hud::kMaxText) return SHVI_E_INVALID_ARG;
        hud::t_swapped = 0;
        hud::t_subtitleText = text;
        std::uint64_t setArgs[1] = {0};
        CallViNative(hudObjectiveSet_, setArgs, 1);
        hud::t_subtitleText = nullptr;
        if (hud::t_swapped != 1) return SHVI_E_UNSUPPORTED;
        std::uint64_t printArgs[1] = {static_cast<std::uint64_t>(static_cast<std::int64_t>(durationMs))};
        CallViNative(hudObjectivePrint_, printArgs, 1);
        return SHVI_OK;
    }
    int ClearSubtitle() override {
        if (!hudObjectiveClear_) return SHVI_E_UNSUPPORTED;
        if (!t_tickThread) return SHVI_E_NOT_READY;
        CallViNative(hudObjectiveClear_, nullptr, 0);
        return SHVI_OK;
    }
    int ShowHelp(const char* text, std::int32_t durationMs, std::uint64_t* id) override {
        namespace hud = gta6::hud;
        if (!hud::g_hooks.installed || !hud::g_hooks.messageCtor || build_ != hud::kBuild) return SHVI_E_UNSUPPORTED;
        if (!t_tickThread) return SHVI_E_NOT_READY;
        if (std::strlen(text) > hud::kMaxText) return SHVI_E_INVALID_ARG;
        // Stands in for the help-request object; the script only stores the message reference in it.
        alignas(16) static std::uint8_t owner[0x200]{};
        const std::uint64_t args[4] = {reinterpret_cast<std::uint64_t>(owner), hud::kHelpCarrierLabel,
                                       static_cast<std::uint64_t>(static_cast<std::int64_t>(durationMs)), 0};
        std::uint64_t ret[1] = {};
        hud::t_swapped = 0;
        hud::t_helpText = text;
        int rc = CallScriptFunction(hud::kSharedLibrary, hud::kPostHelpMessage, args, 4, ret, 1);
        hud::t_helpText = nullptr;
        if (rc != SHVI_OK) return rc;
        if (hud::t_swapped != 1) {
            SHVI_LOG("gta6: hud_help_show posted request %llu but the text was not replaced; clearing it",
                     static_cast<unsigned long long>(ret[0]));
            // The posted box shows the carrier label's own text and the plugin never gets its id: take it down.
            if (ret[0] && hudMessageClear_) {
                std::uint64_t clearArgs[2] = {static_cast<std::uint64_t>(hud::kHelpMessageType), ret[0]};
                CallViNative(hudMessageClear_, clearArgs, 2);
            }
            return SHVI_E_UNSUPPORTED;
        }
        *id = ret[0];
        return SHVI_OK;
    }
    // ABI 1.12: the arguments are the ones the sample trainer's SpawnPed verified in game (2026-11-26), where a
    // shipped script calls the native directly (lib_C3607FD5 func_06F906): 13 cells, the third flag and the one
    // after the int set, the rest zero.
    bool SupportsPedCreate() const override { return build_ == 1794606036u && g_heaps.imageBase != 0; }
    int PedCreateStart(std::uint64_t model, float x, float y, float z, float heading, std::uint64_t* task) override {
        if (!SupportsPedCreate()) return SHVI_E_UNSUPPORTED;
        std::uint32_t xb, yb, zb, hb;
        std::memcpy(&xb, &x, 4); std::memcpy(&yb, &y, 4); std::memcpy(&zb, &z, 4); std::memcpy(&hb, &heading, 4);
        std::uint64_t a[13] = {};
        a[0] = model;
        a[1] = xb | (static_cast<std::uint64_t>(yb) << 32);
        a[2] = zb;
        a[3] = hb;
        a[6] = 1;
        a[10] = 1;
        *task = 0;
        return CallScriptFunction(0x48391B87u, 0x18247u, a, 13, task, 1);
    }
    int ReadCreationTask(std::uint64_t task, std::int32_t* status, std::uint64_t* ref) override {
        if (!task) return SHVI_E_INVALID_ARG;
        return SehReadCreationTask(static_cast<std::uintptr_t>(task), status, ref) ? SHVI_OK : SHVI_E_INVALID_ARG;
    }
    int OwnerTick() override {
        if (!g_ownerCheckBase || !t_tickThread) return SHVI_OK;  // a build whose owner check we do not know: as before
        if (SehOwnerMayCreate()) return SHVI_OK;
        g_wantOwnerTick.store(true, std::memory_order_relaxed);
        return SHVI_E_NOT_READY;
    }
    int EnterScriptContext(std::uint32_t program) override {
        namespace sc = script_context;
        if (build_ != 1794606036u || !g_heaps.imageBase) return SHVI_E_UNSUPPORTED;
        if (sc::t_depth >= sc::kMaxDepth) return SHVI_E_INVALID_ARG;
        const std::uintptr_t tls = EngineTlsBlock();
        if (!tls) return SHVI_E_NOT_READY;
        const std::uintptr_t slot = tls + g_vi.threadEngine.tlsThreadOffset;
        std::uintptr_t script = sc::SehFindInstance(instances_, program);
        if (!script) script = sc::SehFindArrayEntry(g_heaps.imageBase, program);
        const std::uintptr_t cur = script ? sc::SehCurrentVmThread(slot) : 0;
        static std::atomic<int> logged{0};
        if (logged.fetch_add(1) < 16)
            SHVI_LOG("gta6: script context 0x%08X: script %p, current VM thread %p", program,
                     reinterpret_cast<void*>(script), reinterpret_cast<void*>(cur));
        if (!script) {
            static std::atomic<int> dumped{0};
            if (dumped.fetch_add(1) < 2) {
                sc::SehLogThreads(g_heaps.imageBase, tls, g_vi.threadEngine.tlsThreadOffset, program);
                sc::SehLogInstances(instances_);
            }
            return SHVI_E_NOT_READY;
        }
        sc::Saved frame{};
        if (!cur || !sc::SehPushFrame(cur, script, &frame)) {
            SHVI_LOG("gta6: script context 0x%08X: no room for a frame on VM thread %p", program, reinterpret_cast<void*>(cur));
            return SHVI_E_NOT_READY;
        }
        const std::uintptr_t ownerSlot = cur + sc::kVmOwner;
        sc::t_stack[sc::t_depth++] = {{ownerSlot, *reinterpret_cast<const std::uintptr_t*>(ownerSlot)}, frame};
        *reinterpret_cast<std::uintptr_t*>(ownerSlot) = script;
        return SHVI_OK;
    }
    std::size_t EndScriptContexts() override { return script_context::Unwind(); }
    int LeaveScriptContext() override {
        namespace sc = script_context;
        if (!sc::t_depth) return SHVI_E_INVALID_ARG;
        sc::Restore(sc::t_stack[--sc::t_depth]);
        return SHVI_OK;
    }

    int ClearHelp(std::uint64_t id) override {
        if (!hudMessageClear_) return SHVI_E_UNSUPPORTED;
        if (!t_tickThread) return SHVI_E_NOT_READY;
        std::uint64_t args[2] = {static_cast<std::uint64_t>(gta6::hud::kHelpMessageType), id};
        CallViNative(hudMessageClear_, args, 2);
        return SHVI_OK;
    }

    // ABI 1.3 static_ptr (T2.4).
    void* StaticPtr(std::uint32_t program, std::uint32_t module, std::uint32_t field) override {
        if (!instances_ || !program) return nullptr;
        return reinterpret_cast<void*>(SehStaticPtr(instances_, program, module, field));
    }

private:
    static void CallViNative(rage::ViNativeHandler fn, std::uint64_t* args, std::uint32_t argc) {
        std::uint64_t ret[4] = {};
        rage::ViNativeContext ctx{args, ret, argc, 0};
        fn(&ctx);
    }

    // The first of `names` the native table binds to a VI handler.
    rage::ViNativeHandler FindViNative(std::initializer_list<const char*> names) {
        for (const char* n : names) {
            NativeTarget t = engine_.Find(EngineHash(n));
            if (t.thunk == &detail::ViNativeThunk && t.fn) return reinterpret_cast<rage::ViNativeHandler>(t.fn);
        }
        return nullptr;
    }

    void InstallHudText(const scan::Report& r) {
        namespace hud = gta6::hud;
        hudObjectiveSet_ = FindViNative({"UILOG_SET_CACHED_OBJECTIVE", "_0xBB8C275AF34A2E1E"});
        hudObjectivePrint_ = FindViNative({"_UILOG_PRINT_CACHED_OBJECTIVE", "_0x2138E9FF1666FAAD"});
        hudObjectiveClear_ = FindViNative({"_UILOG_CLEAR_CACHED_OBJECTIVE", "_CLEAR_CACHED_OBJECTIVE",
                                           "_0xD884BE07200F2BE8"});
        hudMessageClear_ = FindViNative({"_CLEAR_MESSAGE_REQUEST", "_0x028F05B3DB4CB0FA"});
        void* setText = reinterpret_cast<void*>(r.Get(target::kObjectiveSetText));
        void* ctor = reinterpret_cast<void*>(r.Get(target::kHudMessageCtor));
        hud::g_hooks.stringAssign = reinterpret_cast<hud::StringAssignFn>(r.Get(target::kStringAssign));
        bool ok = false;
        MH_STATUS st = MH_Initialize();
        if (setText && (st == MH_OK || st == MH_ERROR_ALREADY_INITIALIZED) &&
            MH_CreateHook(setText, reinterpret_cast<void*>(&hud::ObjectiveSetTextDetour),
                          reinterpret_cast<void**>(&hud::g_hooks.objectiveSetText)) == MH_OK &&
            MH_EnableHook(setText) == MH_OK) {
            ok = true;
            if (ctor && hud::g_hooks.stringAssign &&
                (MH_CreateHook(ctor, reinterpret_cast<void*>(&hud::MessageCtorDetour),
                               reinterpret_cast<void**>(&hud::g_hooks.messageCtor)) != MH_OK ||
                 MH_EnableHook(ctor) != MH_OK))
                hud::g_hooks.messageCtor = nullptr;
        }
        hud::g_hooks.installed = ok;
        SHVI_LOG("gta6: hud text: subtitle %s, help box %s",
                 ok && hudObjectiveSet_ && hudObjectivePrint_ ? "on" : "off",
                 ok && hud::g_hooks.messageCtor && hudMessageClear_ && build_ == hud::kBuild ? "on" : "off");
    }

    // T2.3: <game>\shvi\natives\<PE timestamp>.json, e.g. the repo's
    // crossmap/gta6_xbox_1.0.2.1.json installed as natives\1794606036.json.
    void LoadNativeTable(const HostInfo& host, const pe::Module& exe) {
        // T7.1: the draw names go to the shared draw list (engine/draw.h) whether or not a native table loads.
        engine_.Bind<void(float, float, float, float, std::uint32_t)>(EngineHash("UI_DRAW_RECT"), &draw::Rect);
        engine_.Bind<void(const char*, float, float, float, std::int32_t, std::uint32_t, std::int32_t)>(
            EngineHash("UI_DRAW_TEXT"), &draw::Text);
        auto logUi = [] {
            SHVI_LOG("gta6: UI_DISABLE_MENU_CONTROLS %s; UI_DRAW_RECT/UI_DRAW_TEXT bound to the shared draw list",
                     g_disableControlAction ? "bound to DISABLE_CONTROL_ACTION" : "unbound");
        };
        std::wstring path = host.shviDir + L"\\natives\\" + std::to_wstring(build_) + L".json";
        NativeTable t;
        std::string err;
        if (!LoadNativeTableFile(path, &t, &err)) {
            SHVI_LOG("gta6: no native table for build %u (%s)", build_, err.c_str());
            logUi();
            return;
        }
        auto readId = [](std::uintptr_t fn) -> std::optional<std::uint64_t> {
            std::uint64_t id = 0;
            if (!SehHandlerId(fn, &id)) return std::nullopt;
            return id;
        };
        NativeBindReport rep = BindNativeTable(t, build_, exe.image.begin, exe.image.size, readId, engine_);
        if (build_ == 1794606036u && g_call.original) {
            engine_.Bind<std::uint64_t()>(EngineHash("VI_GET_JASON_VEHICLE_SERVICE"), &JasonVehicleService);
            engine_.Bind<std::uint32_t(std::uintptr_t)>(EngineHash("VI_GET_JASON_VEHICLE_ITEM_SERIAL"), &JasonVehicleItemSerial);
        }
        SHVI_LOG("gta6: %s", rep.log.c_str());
        if (!rep.refused) {
            natives_ = std::move(t);
            haveNatives_ = true;
        }
        {   // the native lock, from the code of a few small handlers (vi_native_lock.h)
            std::vector<gta6::native_lock::Site> sites;
            for (const char* n : {"GET_CLOCK_HOURS", "GET_CLOCK_MINUTES", "GET_GAME_TIMER", "GET_FRAME_COUNT", "PLAYER_PED_ID",
                                  "GET_PLAYER_INDEX", "IS_SCREEN_FADED_IN", "GET_FRAME_TIME", "PAUSE_CLOCK", "GET_MAX_WANTED_LEVEL"}) {
                NativeTarget nt = engine_.Find(EngineHash(n));
                gta6::native_lock::Site s;
                if (nt.thunk == &detail::ViNativeThunk && nt.fn && ParseHandlerLock(reinterpret_cast<std::uintptr_t>(nt.fn), &s))
                    sites.push_back(std::move(s));
            }
            g_nativeLock = gta6::native_lock::Agree(sites);
            const std::uintptr_t lo = exe.image.begin, hi = exe.image.begin + exe.image.size;
            auto inside = [&](std::uintptr_t a) { return a >= lo && a < hi; };
            if (g_nativeLock.Valid() && !(inside(g_nativeLock.lock) && inside(g_nativeLock.acquire) && inside(g_nativeLock.release)))
                g_nativeLock = {};
            if (g_nativeLock.Valid())
                SHVI_LOG("gta6: native lock %p (acquire %p, release %p), from %zu handlers: released after a native faults",
                         reinterpret_cast<void*>(g_nativeLock.lock), reinterpret_cast<void*>(g_nativeLock.acquire),
                         reinterpret_cast<void*>(g_nativeLock.release), sites.size());
            else
                SHVI_LOG("gta6: native lock not identified (%zu handlers parsed): a native that faults can hang the game", sites.size());
        }
        NativeTarget dca = engine_.Find(EngineHash("DISABLE_CONTROL_ACTION"));
        if (dca.thunk == &detail::ViNativeThunk && dca.fn) {
            g_disableControlAction = reinterpret_cast<rage::ViNativeHandler>(dca.fn);
            draw::SetPlatform(&g_controls);
            engine_.Bind<void()>(EngineHash("UI_DISABLE_MENU_CONTROLS"), &draw::DisableMenuControls);
        }
        logUi();
    }

    // T2.7: one switch, read once. Unknown or missing file = none.
    void ConfigureThreadContext(const HostInfo& host, const scan::Report& r) {
        auto mode = gta6::ParseThreadContextMode(ReadSmallFile(host.shviDir + L"\\thread_context.txt"));
        g_vi.threadEngine.enter = reinterpret_cast<gta6::ThreadContextEngine::ScopeEnterFn>(r.Get(target::kScopeEnter));
        g_vi.threadEngine.leave = reinterpret_cast<gta6::ThreadContextEngine::ScopeLeaveFn>(r.Get(target::kScopeLeave));
        if (g_vi.threadEngine.leave) ResolveTlsThunk(r.Get(target::kScopeLeave) + 10);  // push x5, sub rsp: 10 bytes
        SHVI_LOG("gta6: title TLS array: %s", g_tlsArrayThunk ? "through the host's thunk" : "gs:[58h]");
        g_vi.threadEngine.tlsBlock = &EngineTlsBlock;
        if (std::uintptr_t off = r.Get(target::kTlsScriptThread)) g_vi.threadEngine.tlsThreadOffset = off;
        else if (mode == gta6::ThreadContextMode::TlsSwap) mode = gta6::ThreadContextMode::None;
        if (mode == gta6::ThreadContextMode::EngineScope && (!g_vi.threadEngine.enter || !g_vi.threadEngine.leave))
            mode = gta6::ThreadContextMode::None;
        g_vi.threadMode = mode;
        SHVI_LOG("gta6: plugin thread context: %s",
                 mode == gta6::ThreadContextMode::EngineScope ? "engine scope"
                 : mode == gta6::ThreadContextMode::TlsSwap   ? "TLS swap"
                                                              : "none (default; T3.5 decides)");
    }

    // Reads the operand keys back from the image and compares them with the
    // ones vi_script.h was written against; installs the script inventory.
    void ResolveScriptRuntime(const scan::Report& r, const HostInfo& host, const pe::Module& exe) {
        namespace sc = gta6::script;
        std::uintptr_t keyA = r.Get(target::kOperandKeyA), mul = r.Get(target::kOperandMul);
        if (keyA && mul) {
            sc::OperandKeys k{};
            std::memcpy(k.a.data(), reinterpret_cast<const void*>(keyA), 8);
            std::memcpy(k.b.data(), reinterpret_cast<const void*>(keyA + 16), 8);  // adjacent in this build
            k.mul = *reinterpret_cast<const std::uint8_t*>(mul);
            keysMatch_ = k.a == sc::kXboxKeys.a && k.b == sc::kXboxKeys.b && k.mul == sc::kXboxKeys.mul;
        }
        std::uintptr_t link = r.Get(target::kProgramLink);
        // T2.2: the census rides on the link detour; it needs the native base global.
        std::wstring flag = host.shviDir + L"\\native_census.on";
        if (r.Get(target::kNativeBase) && keysMatch_ && GetFileAttributesW(flag.c_str()) != INVALID_FILE_ATTRIBUTES) {
            g_census.nativeBaseGlobal = r.Get(target::kNativeBase);
            g_census.imageBase = exe.image.begin;
            g_census.imageSize = exe.image.size;
            g_census.out = _wfopen((host.shviDir + L"\\native_census.tsv").c_str(), L"w");
            if (g_census.out)
                std::fprintf(g_census.out, "program\tsite\thandler_rva\targc\tretc\thandler_id\n");
        }
        SHVI_LOG("gta6: native census %s", g_census.out ? "on (shvi\\native_census.tsv)" : "off");
        // Script heaps: this build only (fixed RVAs). shvi\\script_heap.txt = auto | 0 | 1 | 2 switches the heap
        // around script_function_call; without the file the heaps are only logged.
        if (build_ == 1794606036u) {
            g_heaps.imageBase = exe.image.begin;
            g_ownerCheckBase = exe.image.begin;
            SHVI_LOG("gta6: entity update job wait bounded on plugin ticks: %s",
                     InstallJobWaitHook(exe.image.begin + 0x542C600) ? "yes" : "NO (hook failed)");
            // Default heap 2: the pooled types the async creators allocate have regions in heaps 1 and 2, and
            // heap 1 crashed the game in run 17; ped and object creation completed under heap 2 (2026-11-26).
            if (int n = std::atoi(ReadSmallFile(host.shviDir + L"\\move_putoff_test.txt").c_str()); n > 0) {
                g_forcePutOff.store(n, std::memory_order_relaxed);
                SHVI_LOG("gta6: test switch: the next %d moves on plugin ticks are put off first", n);
            }
            std::string m = ReadSmallFile(host.shviDir + L"\\script_heap.txt");
            g_heaps.mode = 2;
            if (m.rfind("auto", 0) == 0) g_heaps.mode = -1;
            else if (m.rfind("off", 0) == 0) g_heaps.mode = -2;
            else if (!m.empty() && m[0] >= '0' && m[0] <= '2') g_heaps.mode = m[0] - '0';
            std::string pm = ReadSmallFile(host.shviDir + L"\\pin_task.txt");
            if (!pm.empty() && (pm[0] == '1' || pm[0] == '2')) g_pinMode = pm[0] - '0';
            SHVI_LOG("gta6: script heap for script_function_call: %s", g_heaps.mode == -2 ? "unchanged (log only)"
                                                                       : g_heaps.mode == -1 ? "auto" : "fixed index");
        }
        bool inventory = InstallLinkHook(link);
        bool threadCheck = InstallCallHook(r.Get(target::kScriptCall));
        SHVI_LOG("gta6: thread layout check on script_call %s", threadCheck ? "on" : "off");
        SHVI_LOG("gta6: script runtime: link %p (inventory %s), builtin types %p, native base global %p, "
                 "operand keys %s",
                 reinterpret_cast<void*>(link), inventory ? "on" : "off",
                 reinterpret_cast<void*>(r.Get(target::kBuiltinTypes)),
                 reinterpret_cast<void*>(r.Get(target::kNativeBase)),
                 keyA ? (keysMatch_ ? "match vi_script.h" : "DIFFER from vi_script.h (new build?)") : "not found");
    }

    std::uint32_t build_ = 0;
    bool keysMatch_ = false;
    std::uintptr_t scriptStore_ = 0;
    std::uintptr_t scriptMgrUpdate_ = 0;
    std::uintptr_t modeGlobal_ = 0;
    EntityResolveFn entityResolve_ = nullptr;
    EntityMakeRefFn entityMakeRef_ = nullptr;
    std::uintptr_t poolPeds_ = 0;
    std::uintptr_t poolVehicles_ = 0;
    std::uintptr_t poolObjects_ = 0;
    std::uintptr_t playerPed_ = 0;
    std::uintptr_t versionString_ = 0;
    std::uintptr_t instances_ = 0;
    bool versionLogged_ = false;
    EngineTable engine_;
    rage::ViNativeHandler hudObjectiveSet_ = nullptr;
    rage::ViNativeHandler hudObjectivePrint_ = nullptr;
    rage::ViNativeHandler hudObjectiveClear_ = nullptr;
    rage::ViNativeHandler hudMessageClear_ = nullptr;
    NativeTable natives_;  // as loaded, when the build matched (the console and tracer)
    bool haveNatives_ = false;
};

class Gta6PcPlaceholder final : public GameProfile {
public:
    const char* Name() const override { return "GTA VI PC (placeholder)"; }
    bool Matches(const HostInfo&) const override { return false; }  // exe name unknown until release
    std::uint32_t Build() const override { return 0; }
    std::vector<std::wstring_view> AntiCheatModules() const override { return {}; }  // fill from Q0
    std::vector<std::wstring_view> OnlineCommandLineFlags() const override { return {}; }
    // Start from the Xbox set: same engine, same compiler family.
    std::vector<scan::Target> ScanTargets() const override { return XboxTargets(); }
    ResolveResult Resolve(const HostInfo&, const pe::Module&, std::string* log) override {
        if (log) *log = "GTA VI PC profile is a placeholder";
        return ResolveResult::Unsupported;
    }
    NativeTarget FindTarget(std::uint64_t) override { return {}; }
    bool InstallTick(TickFn) override { return false; }
    void RemoveTick() override {}
    GameMode QueryMode(Invoker&) override { return GameMode::Unknown; }  // fail closed
};

}  // namespace

std::vector<std::unique_ptr<GameProfile>> CreateGta6Profiles() {
    std::vector<std::unique_ptr<GameProfile>> v;
    v.push_back(std::make_unique<Gta6Xbox>());
    v.push_back(std::make_unique<Gta6PcPlaceholder>());
    return v;
}

}  // namespace shvi
