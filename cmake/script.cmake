# Script runtimes: Lua, JavaScript and .NET mods on top of the plugin ABI (docs/SCRIPTING.md).
# Each language is a plugin (shvi_lua, shvi_js, shvi_dotnet) that finds its scripts in <shvi>/scripts and runs them
# on fibers. They share src/script (native signatures, the entity handle table, GTA V-shaped helpers).
# Included from the win64 tree (CMakeLists.txt) and from the sim tree (cmake/portable.cmake).
include(FetchContent)

option(SHVI_BUILD_SCRIPT_RUNTIMES "Build the Lua and JavaScript runtimes (fetches Lua and QuickJS-ng)" ON)
option(SHVI_BUILD_DOTNET "Build the .NET runtime (Windows; needs the .NET SDK)" ON)
if(NOT SHVI_BUILD_SCRIPT_RUNTIMES)
  return()
endif()

# ---------------------------------------------------------------- shared script core
add_library(shvi_script STATIC src/script/sig.cpp src/script/env.cpp src/script/compat.cpp src/script/code_api.cpp src/script/manager.cpp src/script/guard.cpp)
_shvi_target_defaults(shvi_script)
target_include_directories(shvi_script PUBLIC src sdk/include)
set_target_properties(shvi_script PROPERTIES POSITION_INDEPENDENT_CODE ON)

# ---------------------------------------------------------------- Lua 5.5 (compiled as C++: errors unwind, destructors run)
FetchContent_Declare(lua
  GIT_REPOSITORY https://github.com/lua/lua.git
  GIT_TAG        7579fc9d7ed90240487251dfb69168f8e64e9294  # v5.5.1
  SOURCE_SUBDIR  _no_cmake_)
FetchContent_MakeAvailable(lua)
file(GLOB SHVI_LUA_SOURCES ${lua_SOURCE_DIR}/*.c)
list(FILTER SHVI_LUA_SOURCES EXCLUDE REGEX "/(lua|luac|onelua|ltests)\\.c$")
add_library(lua_core STATIC ${SHVI_LUA_SOURCES})
set_source_files_properties(${SHVI_LUA_SOURCES} PROPERTIES LANGUAGE CXX)
target_include_directories(lua_core PUBLIC ${lua_SOURCE_DIR})
set_target_properties(lua_core PROPERTIES POSITION_INDEPENDENT_CODE ON CXX_STANDARD 17)
if(MSVC)
  target_compile_options(lua_core PRIVATE /W0 /utf-8)
  set_target_properties(lua_core PROPERTIES MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
  target_compile_definitions(lua_core PRIVATE _CRT_SECURE_NO_WARNINGS)
else()
  target_compile_options(lua_core PRIVATE -w -fPIC)
  if(NOT WIN32)
    target_link_libraries(lua_core PUBLIC m)
  endif()
endif()

shvi_add_mod(shvi_lua SOURCES runtimes/lua/lua_plugin.cpp LIBS shvi_script lua_core NO_INSTALL SIM_ARGS --frames 2)

# ---------------------------------------------------------------- QuickJS-ng (JavaScript)
FetchContent_Declare(quickjs
  GIT_REPOSITORY https://github.com/quickjs-ng/quickjs.git
  GIT_TAG        d7215b0ad3fc2c562e8317fd9bca058fd4863804  # v0.18.0
  SOURCE_SUBDIR  _no_cmake_)
FetchContent_MakeAvailable(quickjs)
add_library(quickjs_core STATIC ${quickjs_SOURCE_DIR}/dtoa.c ${quickjs_SOURCE_DIR}/libregexp.c ${quickjs_SOURCE_DIR}/libunicode.c ${quickjs_SOURCE_DIR}/quickjs.c)
target_include_directories(quickjs_core PUBLIC ${quickjs_SOURCE_DIR})
target_compile_definitions(quickjs_core PRIVATE _GNU_SOURCE)
set_target_properties(quickjs_core PROPERTIES POSITION_INDEPENDENT_CODE ON C_STANDARD 11)
if(MSVC)
  target_compile_options(quickjs_core PRIVATE /W0 /utf-8)
  target_compile_definitions(quickjs_core PRIVATE WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0601 _CRT_SECURE_NO_WARNINGS)
  set_target_properties(quickjs_core PROPERTIES MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
else()
  target_compile_options(quickjs_core PRIVATE -w -fPIC)
  if(NOT WIN32)
    target_link_libraries(quickjs_core PUBLIC m Threads::Threads)
  endif()
endif()

shvi_add_mod(shvi_js SOURCES runtimes/js/js_plugin.cpp LIBS shvi_script quickjs_core NO_INSTALL SIM_ARGS --frames 2)

# ---------------------------------------------------------------- tests: the rage.tools examples against the simulator's world
foreach(lang lua js)
  add_test(NAME script_${lang}_rage_example COMMAND shvi_sim $<TARGET_FILE:shvi_${lang}> --frames 160 --bind-all
           --expect "check passed: ${lang}")
  set_tests_properties(script_${lang}_rage_example PROPERTIES ENVIRONMENT "SHVI_SCRIPTS=${CMAKE_CURRENT_SOURCE_DIR}/tests/scripts/${lang}")
endforeach()

# ---------------------------------------------------------------- .NET (hostfxr + ScriptHookVI.Net, net10.0)
# The plugin hosts the runtime; the managed half is built with `dotnet build` into <build>/shvi/dotnet (the layout the plugin reads:
# <shvi>/plugins/shvi_dotnet.asi finds <shvi>/dotnet/ScriptHookVI.Net.dll). Needs the .NET 10 SDK to build, the runtime to run.
find_program(SHVI_DOTNET_EXE dotnet)
if(SHVI_BUILD_DOTNET AND SHVI_DOTNET_EXE AND WIN32)
  set(SHVI_NET_DIR ${CMAKE_SOURCE_DIR}/runtimes/dotnet)
  set(SHVI_NET_OUT ${CMAKE_BINARY_DIR}/shvi/dotnet)
  file(GLOB SHVI_NET_SOURCES ${SHVI_NET_DIR}/ScriptHookVI.Net/*.cs ${SHVI_NET_DIR}/ScriptHookVI.Net/*.csproj)
  add_custom_command(
    OUTPUT ${SHVI_NET_OUT}/ScriptHookVI.Net.dll
    COMMAND ${SHVI_DOTNET_EXE} build ${SHVI_NET_DIR}/ScriptHookVI.Net/ScriptHookVI.Net.csproj -c Release -o ${SHVI_NET_OUT} -nologo -v q
    DEPENDS ${SHVI_NET_SOURCES}
    COMMENT "Building ScriptHookVI.Net (net10.0)"
    VERBATIM)
  add_custom_target(shvi_dotnet_managed ALL DEPENDS ${SHVI_NET_OUT}/ScriptHookVI.Net.dll)

  shvi_add_mod(shvi_dotnet SOURCES runtimes/dotnet/host/dotnet_plugin.cpp LIBS shvi_script advapi32 NO_INSTALL SIM_ARGS --frames 2)
  add_dependencies(shvi_dotnet shvi_dotnet_managed)

  # Keep the load probe outside the example's scripts folder.
  set(SHVI_NET_TEST_DIR ${CMAKE_SOURCE_DIR}/tests/scripts/dotnet)
  set(SHVI_NET_TEST_OUT ${CMAKE_BINARY_DIR}/test-scripts/dotnet)
  set(SHVI_PROBE_OUT ${CMAKE_BINARY_DIR}/test-scripts/load-probe)
  add_custom_command(
    OUTPUT ${SHVI_NET_TEST_OUT}/RageExample.dll ${SHVI_PROBE_OUT}/LoadProbe.dll
    COMMAND ${SHVI_DOTNET_EXE} build ${SHVI_NET_TEST_DIR}/RageExample/RageExample.csproj -c Release -o ${SHVI_NET_TEST_OUT} -nologo -v q
    COMMAND ${SHVI_DOTNET_EXE} build ${SHVI_NET_TEST_DIR}/LoadProbe/LoadProbe.csproj -c Release -o ${SHVI_PROBE_OUT} -nologo -v q
    DEPENDS ${SHVI_NET_OUT}/ScriptHookVI.Net.dll
            ${SHVI_NET_TEST_DIR}/RageExample/RageExample.csproj ${SHVI_NET_TEST_DIR}/RageExample/RageExample.cs
            ${SHVI_NET_TEST_DIR}/LoadProbe/LoadProbe.csproj ${SHVI_NET_TEST_DIR}/LoadProbe/LoadProbe.cs
    COMMENT "Building the .NET test scripts"
    VERBATIM)
  add_custom_target(shvi_dotnet_test_script ALL DEPENDS ${SHVI_NET_TEST_OUT}/RageExample.dll ${SHVI_PROBE_OUT}/LoadProbe.dll)
  # The test projects reference ScriptHookVI.Net. Serialize their builds to avoid sharing its obj folder (MSB3713).
  add_dependencies(shvi_dotnet_test_script shvi_dotnet_managed)
  add_test(NAME script_dotnet_rage_example COMMAND shvi_sim $<TARGET_FILE:shvi_dotnet> --frames 300 --bind-all --expect "check passed: dotnet")
  set_tests_properties(script_dotnet_rage_example PROPERTIES ENVIRONMENT "SHVI_SCRIPTS=${SHVI_NET_TEST_OUT};SHVI_DOTNET=${SHVI_NET_OUT}")

  add_executable(shvi_dotnet_load_test tests/dotnet_load_test.cpp)
  _shvi_target_defaults(shvi_dotnet_load_test)
  target_link_libraries(shvi_dotnet_load_test PRIVATE shvi_engine)
  add_dependencies(shvi_dotnet_load_test shvi_dotnet shvi_dotnet_test_script)
  foreach(mode reload disabled)
    add_test(NAME script_dotnet_load_${mode} COMMAND shvi_dotnet_load_test $<TARGET_FILE:shvi_dotnet> ${SHVI_PROBE_OUT}/LoadProbe.dll ${mode})
    set_tests_properties(script_dotnet_load_${mode} PROPERTIES ENVIRONMENT "SHVI_DOTNET=${SHVI_NET_OUT}")
  endforeach()
elseif(SHVI_BUILD_DOTNET)
  message(STATUS "ScriptHook VI: .NET runtime not built (needs Windows and the .NET SDK: dotnet not found or not Windows)")
endif()

# ---------------------------------------------------------------- unit tests of the script core
add_executable(shvi_script_tests tests/script_tests.cpp)
_shvi_target_defaults(shvi_script_tests)
target_link_libraries(shvi_script_tests PRIVATE shvi_script)
add_test(NAME script_core COMMAND shvi_script_tests)

# ---------------------------------------------------------------- install (Windows layouts of the root CMakeLists)
if(WIN32 AND TARGET shvi_lua)
  foreach(layout game runner mods)
    install(TARGETS shvi_lua shvi_js RUNTIME DESTINATION ${layout}/shvi/plugins OPTIONAL)
    install(DIRECTORY ${CMAKE_SOURCE_DIR}/samples/scripts/ DESTINATION ${layout}/shvi/scripts-samples)
    if(TARGET shvi_dotnet)
      install(TARGETS shvi_dotnet RUNTIME DESTINATION ${layout}/shvi/plugins)
      install(DIRECTORY ${SHVI_NET_OUT}/ DESTINATION ${layout}/shvi/dotnet FILES_MATCHING PATTERN "ScriptHookVI.Net.*" PATTERN "*.pdb" EXCLUDE)
    endif()
  endforeach()
endif()
