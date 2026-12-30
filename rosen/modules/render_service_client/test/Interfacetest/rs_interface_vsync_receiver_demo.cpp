/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/**
 * @file rs_interface_vsync_receiver_demo.cpp
 * @brief Demo for VSyncReceiver creation and multi-screen VSync adaptation.
 * @description This demo only verifies that the client-side VSyncReceiver interfaces
 *              are reachable and do not crash. It does not verify actual hardware
 *              VSync signal routing, which is handled inside Render Service / HGM.
 *
 * Supported commands:
 *   screen list
 *   receiver create <name> [<screenId> | param [<screenId>]]
 *   receiver clear [<name>]
 *   receiver list
 *   receiver request <name> <n>
 *   receiver migrate <name> <screenId> [<count>]
 *
 * Run in batch mode: ./demo -c "cmd1; cmd2; ..."
 */

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <functional>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "rs_trace.h"
#include "vsync_receiver.h"

#include "common/rs_common_def.h"
#include "screen_manager/screen_types.h"
#include "transaction/rs_interfaces.h"
#include "transaction/rs_render_service_client.h"

using namespace OHOS;
using namespace OHOS::Rosen;
using namespace std;

namespace {
constexpr double NS_TO_MS = 1000000.0;
constexpr int32_t PRINT_PRECISION = 2;
constexpr size_t MIN_SAMPLE_FOR_DIFF = 2;

constexpr int32_t DEFAULT_REPL_SAMPLE_TIMEOUT_MS = 10000;
constexpr int32_t DEFAULT_REPL_POLL_INTERVAL_MS = 10;
constexpr char COMMAND_DELIMITER = ';';
constexpr const char* PROMPT = "vsync> ";

constexpr size_t CMD_SUB_IDX = 1;
constexpr size_t CMD_FIRST_ARG_IDX = 2;
constexpr size_t CMD_SECOND_ARG_IDX = 3;
constexpr size_t CMD_THIRD_ARG_IDX = 4;

constexpr size_t CMD_MIN_SIZE = 1;
constexpr size_t CMD_ONE_ARG_SIZE = 3;
constexpr size_t CMD_TWO_ARG_SIZE = 4;
constexpr size_t CMD_THREE_ARG_SIZE = 5;

constexpr int32_t BATCH_FLAG_IDX = 1;
constexpr int32_t BATCH_FIRST_CMD_IDX = 2;
constexpr int32_t MIN_BATCH_ARGC = 3;

constexpr int32_t LIST_TYPE_WIDTH = 12;

std::string ScreenIdToString(ScreenId screenId)
{
    return screenId == INVALID_SCREEN_ID ? "INVALID_SCREEN_ID" : std::to_string(screenId);
}

ScreenId GetSingleTargetScreenId(RSInterfaces& rsInterfaces)
{
    ScreenId id = rsInterfaces.GetDefaultScreenId();
    cout << "GetSingleTargetScreenId: " << ScreenIdToString(id) << endl;
    return id;
}

std::string Trim(const std::string& s)
{
    size_t start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) {
        return "";
    }
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}

} // namespace

namespace {
enum class ConnType { FIXED_SCREEN, MAIN_SCREEN };

struct ReceiverInstance {
    std::string name;
    ScreenId screenId = INVALID_SCREEN_ID;
    ConnType connType = ConnType::FIXED_SCREEN;
    std::shared_ptr<VSyncReceiver> receiver;
    std::atomic<int32_t> count { 0 };
    std::vector<int64_t> timestamps;
    std::mutex samplesMutex;
    std::function<void(int64_t, void*)> callback;
};

struct SampleConfig {
    int32_t timeoutMs = DEFAULT_REPL_SAMPLE_TIMEOUT_MS;
    int32_t pollIntervalMs = DEFAULT_REPL_POLL_INTERVAL_MS;
};

struct ShellContext {
    RSInterfaces& rsInterfaces;
    std::map<std::string, std::shared_ptr<ReceiverInstance>> receivers;
    SampleConfig config;
};

std::string ConnTypeToString(ConnType type)
{
    switch (type) {
        case ConnType::FIXED_SCREEN:
            return "FIXED_SCREEN";
        case ConnType::MAIN_SCREEN:
            return "MAIN_SCREEN";
        default:
            return "UNKNOWN";
    }
}

std::string ScreenInfoString(ConnType type, ScreenId screenId)
{
    if (type == ConnType::MAIN_SCREEN) {
        return "main screen " + ScreenIdToString(screenId);
    }
    return "screen " + ScreenIdToString(screenId);
}

std::vector<std::string> SplitCommands(const std::string& s, char delim)
{
    std::vector<std::string> result;
    size_t start = 0;
    while (start <= s.size()) {
        size_t pos = s.find(delim, start);
        if (pos == std::string::npos) {
            pos = s.size();
        }
        result.push_back(Trim(s.substr(start, pos - start)));
        start = pos + 1;
    }
    return result;
}

std::vector<std::string> Tokenize(const std::string& s)
{
    std::vector<std::string> tokens;
    std::istringstream iss(s);
    std::string token;
    while (iss >> token) {
        tokens.push_back(token);
    }
    return tokens;
}

bool ParseScreenIdArg(const std::string& token, ScreenId& out)
{
    if (token.empty()) {
        return false;
    }
    errno = 0;
    char* end = nullptr;
    unsigned long long val = std::strtoull(token.c_str(), &end, 10);
    if (end == token.c_str() || *end != '\0' || errno == ERANGE) {
        return false;
    }
    out = static_cast<ScreenId>(val);
    return true;
}

bool ParseInt32Arg(const std::string& token, int32_t& out)
{
    if (token.empty()) {
        return false;
    }
    errno = 0;
    char* end = nullptr;
    long val = std::strtol(token.c_str(), &end, 10);
    if (end == token.c_str() || *end != '\0' || errno == ERANGE) {
        return false;
    }
    if (val < std::numeric_limits<int32_t>::min() || val > std::numeric_limits<int32_t>::max()) {
        return false;
    }
    out = static_cast<int32_t>(val);
    return true;
}

std::shared_ptr<ReceiverInstance> FindReceiver(const ShellContext& ctx, const std::string& name)
{
    auto it = ctx.receivers.find(name);
    if (it == ctx.receivers.end()) {
        return nullptr;
    }
    return it->second;
}

bool IsValidScreenId(RSInterfaces& rsInterfaces, ScreenId screenId)
{
    auto ids = rsInterfaces.GetAllScreenIds();
    return std::find(ids.begin(), ids.end(), screenId) != ids.end();
}
} // namespace

namespace {
using CommandHandler = std::function<int(ShellContext&, const std::vector<std::string>&)>;

struct CommandEntry {
    std::string usage;
    std::string description;
    CommandHandler handler;
};

using CommandRegistry = std::map<std::string, std::map<std::string, CommandEntry>>;
static CommandRegistry g_commands;

int CmdHelp(ShellContext&, const std::vector<std::string>& args)
{
    if (args.size() == CMD_MIN_SIZE) {
        cout << "Available commands:" << endl;
        for (const auto& [verb, subs] : g_commands) {
            for (const auto& [sub, entry] : subs) {
                cout << "  " << (sub.empty() ? verb : verb + " " + sub) << " : " << entry.description << endl;
            }
        }
        return 0;
    }
    const std::string& verb = args[CMD_SUB_IDX];
    auto it = g_commands.find(verb);
    if (it == g_commands.end()) {
        cout << "Unknown command: " << verb << endl;
        return 1;
    }
    cout << "Usage for '" << verb << "':" << endl;
    for (const auto& [sub, entry] : it->second) {
        cout << "  " << entry.usage << " : " << entry.description << endl;
    }
    return 0;
}

int CmdQuit(ShellContext&, const std::vector<std::string>&)
{
    return -1;
}

int CmdScreenList(ShellContext& ctx, const std::vector<std::string>&)
{
    auto ids = ctx.rsInterfaces.GetAllScreenIds();
    cout << "Screen count=" << ids.size() << endl;
    for (auto id : ids) {
        cout << "  " << id << endl;
    }
    return 0;
}

int RegisterReceiver(ShellContext& ctx, const std::string& name, const std::shared_ptr<VSyncReceiver>& receiver,
    ConnType connType, ScreenId screenId)
{
    if (ctx.receivers.count(name) != 0) {
        cout << "Error: receiver '" << name << "' already exists" << endl;
        return 1;
    }
    if (receiver == nullptr) {
        cout << "Error: CreateVSyncReceiver('" << name << "') returned nullptr" << endl;
        return 1;
    }
    VsyncError initRet = receiver->Init();
    if (initRet != VSYNC_ERROR_OK) {
        cout << "Error: Init failed, ret=" << static_cast<int32_t>(initRet) << endl;
        return 1;
    }
    auto instance = std::make_shared<ReceiverInstance>();
    instance->name = name;
    instance->screenId = screenId;
    instance->connType = connType;
    instance->receiver = receiver;
    ctx.receivers[name] = instance;
    cout << "[" << name << "] created " << ConnTypeToString(connType);
    if (connType == ConnType::MAIN_SCREEN) {
        cout << " on main screen " << screenId;
    } else {
        cout << " on screen " << screenId;
    }
    cout << endl;
    return 0;
}

int DoCreateFixed(ShellContext& ctx, const std::string& name, ScreenId screenId)
{
    if (!IsValidScreenId(ctx.rsInterfaces, screenId)) {
        cout << "Error: screenId " << screenId << " not found in screen list" << endl;
        return 1;
    }
    auto receiver = ctx.rsInterfaces.CreateVSyncReceiver(name, nullptr, screenId);
    return RegisterReceiver(ctx, name, receiver, ConnType::FIXED_SCREEN, screenId);
}

int DoCreateParam(ShellContext& ctx, const std::string& name, ScreenId screenId)
{
    if (!IsValidScreenId(ctx.rsInterfaces, screenId)) {
        cout << "Error: screenId " << screenId << " not found in screen list" << endl;
        return 1;
    }
    VSyncConnParam param;
    param.screenId = screenId;
    auto receiver = ctx.rsInterfaces.CreateVSyncReceiver(name, nullptr, param);
    ConnType connType = (screenId == INVALID_SCREEN_ID) ? ConnType::MAIN_SCREEN : ConnType::FIXED_SCREEN;
    return RegisterReceiver(ctx, name, receiver, connType, screenId);
}

int DoCreateMainScreen(ShellContext& ctx, const std::string& name)
{
    ScreenId screenId = GetSingleTargetScreenId(ctx.rsInterfaces);
    auto receiver = ctx.rsInterfaces.CreateVSyncReceiver(name);
    return RegisterReceiver(ctx, name, receiver, ConnType::MAIN_SCREEN, screenId);
}

int CmdReceiverCreate(ShellContext& ctx, const std::vector<std::string>& args)
{
    if (args.size() < CMD_ONE_ARG_SIZE) {
        cout << "Usage: receiver create <name> [<screenId> | param [<screenId>]]" << endl;
        return 1;
    }
    const std::string& name = args[CMD_FIRST_ARG_IDX];
    if (args.size() == CMD_ONE_ARG_SIZE) {
        return DoCreateMainScreen(ctx, name);
    }
    const std::string& arg = args[CMD_SECOND_ARG_IDX];
    if (arg == "floating") {
        cout << "Error: 'floating' is not supported as an explicit argument" << endl;
        return 1;
    }
    if (arg == "param") {
        if (args.size() > CMD_THREE_ARG_SIZE) {
            cout << "Usage: receiver create <name> param [<screenId>]" << endl;
            return 1;
        }
        if (args.size() == CMD_TWO_ARG_SIZE) {
            ScreenId displayScreenId = GetSingleTargetScreenId(ctx.rsInterfaces);
            VSyncConnParam param;
            param.screenId = INVALID_SCREEN_ID;
            auto receiver = ctx.rsInterfaces.CreateVSyncReceiver(name, nullptr, param);
            return RegisterReceiver(ctx, name, receiver, ConnType::MAIN_SCREEN, displayScreenId);
        }
        ScreenId screenId = INVALID_SCREEN_ID;
        if (!ParseScreenIdArg(args[CMD_THIRD_ARG_IDX], screenId)) {
            cout << "Invalid screenId: " << args[CMD_THIRD_ARG_IDX] << endl;
            return 1;
        }
        return DoCreateParam(ctx, name, screenId);
    }
    if (args.size() != CMD_TWO_ARG_SIZE) {
        cout << "Usage: receiver create <name> <screenId>" << endl;
        return 1;
    }
    ScreenId screenId = INVALID_SCREEN_ID;
    if (!ParseScreenIdArg(arg, screenId)) {
        cout << "Invalid screenId: " << arg << endl;
        return 1;
    }
    return DoCreateFixed(ctx, name, screenId);
}

int CmdReceiverClear(ShellContext& ctx, const std::vector<std::string>& args)
{
    if (args.size() < CMD_ONE_ARG_SIZE) {
        ctx.receivers.clear();
        cout << "All receivers cleared" << endl;
        return 0;
    }
    if (args.size() != CMD_ONE_ARG_SIZE) {
        cout << "Usage: receiver clear [<name>]" << endl;
        return 1;
    }
    const std::string& name = args[CMD_FIRST_ARG_IDX];
    auto inst = FindReceiver(ctx, name);
    if (inst == nullptr) {
        cout << "Error: receiver '" << name << "' not found" << endl;
        return 1;
    }
    cout << "[" << inst->name << "] removed (" << ConnTypeToString(inst->connType) << ", "
         << ScreenInfoString(inst->connType, inst->screenId) << ")" << endl;
    ctx.receivers.erase(name);
    return 0;
}

int CmdReceiverList(ShellContext& ctx, const std::vector<std::string>&)
{
    cout << "NAME  TYPE        SCREEN" << endl;
    for (const auto& [name, inst] : ctx.receivers) {
        uint64_t screenId = INVALID_SCREEN_ID;
        inst->receiver->GetScreenId(screenId);
        cout << name << "  " << std::left << std::setw(LIST_TYPE_WIDTH) << ConnTypeToString(inst->connType) << " "
             << ScreenIdToString(screenId);
        cout << std::right << endl;
    }
    return 0;
}

void InstallSampleCallback(const std::shared_ptr<ReceiverInstance>& inst, int32_t targetCount)
{
    inst->callback = [targetCount, inst](int64_t ts, void* data) {
        (void)data;
        {
            std::lock_guard<std::mutex> lock(inst->samplesMutex);
            inst->count++;
            inst->timestamps.push_back(ts);
        }
        if (inst->count < targetCount) {
            VSyncReceiver::FrameCallback cb;
            cb.callback_ = inst->callback;
            inst->receiver->RequestNextVSync(cb);
        }
    };
}

bool WaitForSamples(ReceiverInstance& inst, int32_t targetCount, int32_t timeoutMs, int32_t pollIntervalMs)
{
    for (int32_t waited = 0; waited < timeoutMs; waited += pollIntervalMs) {
        {
            std::lock_guard<std::mutex> lock(inst.samplesMutex);
            if (inst.count >= targetCount) {
                return true;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(pollIntervalMs));
    }
    return false;
}

void PrintSampleStats(
    const std::string& name, const std::string& screenInfo, const std::vector<int64_t>& timestamps, int32_t requested)
{
    cout << "[" << name << "] " << screenInfo << " requested=" << requested << " samples=" << timestamps.size();
    if (timestamps.size() >= MIN_SAMPLE_FOR_DIFF) {
        int64_t minDiff = std::numeric_limits<int64_t>::max();
        int64_t maxDiff = 0;
        int64_t sumDiff = 0;
        for (size_t i = 1; i < timestamps.size(); ++i) {
            int64_t diff = timestamps[i] - timestamps[i - 1];
            minDiff = std::min(minDiff, diff);
            maxDiff = std::max(maxDiff, diff);
            sumDiff += diff;
        }
        int64_t avgDiff = sumDiff / static_cast<int64_t>(timestamps.size() - 1);
        cout << std::fixed << std::setprecision(PRINT_PRECISION) << " avg=" << (avgDiff / NS_TO_MS) << "ms"
             << " min=" << (minDiff / NS_TO_MS) << "ms"
             << " max=" << (maxDiff / NS_TO_MS) << "ms";
    }
    cout << endl;
}

int CmdReceiverRequest(ShellContext& ctx, const std::vector<std::string>& args)
{
    if (args.size() != CMD_TWO_ARG_SIZE) {
        cout << "Usage: receiver request <name> <n>" << endl;
        return 1;
    }
    auto inst = FindReceiver(ctx, args[CMD_FIRST_ARG_IDX]);
    if (inst == nullptr) {
        cout << "Error: receiver '" << args[CMD_FIRST_ARG_IDX] << "' not found" << endl;
        return 1;
    }
    int32_t targetCount = 0;
    if (!ParseInt32Arg(args[CMD_SECOND_ARG_IDX], targetCount) || targetCount <= 0) {
        cout << "Invalid sample count: " << args[CMD_SECOND_ARG_IDX] << endl;
        return 1;
    }
    {
        std::lock_guard<std::mutex> lock(inst->samplesMutex);
        inst->count = 0;
        inst->timestamps.clear();
    }
    InstallSampleCallback(inst, targetCount);
    VSyncReceiver::FrameCallback firstCb;
    firstCb.callback_ = inst->callback;
    VsyncError ret = inst->receiver->RequestNextVSync(firstCb);
    if (ret != VSYNC_ERROR_OK) {
        cout << "RequestNextVSync ret=" << static_cast<int32_t>(ret) << endl;
        return 1;
    }
    bool completed = WaitForSamples(*inst, targetCount, ctx.config.timeoutMs, ctx.config.pollIntervalMs);
    std::vector<int64_t> localTimestamps;
    {
        std::lock_guard<std::mutex> lock(inst->samplesMutex);
        localTimestamps = inst->timestamps;
    }
    uint64_t screenId = INVALID_SCREEN_ID;
    inst->receiver->GetScreenId(screenId);
    PrintSampleStats(inst->name, ScreenInfoString(inst->connType, screenId), localTimestamps, targetCount);
    if (!completed) {
        cout << "[" << inst->name << "] sample timed out, got " << localTimestamps.size()
             << " of " << targetCount << " samples" << endl;
        return 1;
    }
    return 0;
}

int DoMigrateBenchLoop(const std::shared_ptr<ReceiverInstance>& inst, ScreenId srcId, ScreenId targetId, int32_t count);

int CmdReceiverMigrate(ShellContext& ctx, const std::vector<std::string>& args)
{
    if (args.size() != CMD_TWO_ARG_SIZE && args.size() != CMD_THREE_ARG_SIZE) {
        cout << "Usage: receiver migrate <name> <screenId> [<count>]" << endl;
        return 1;
    }
    auto inst = FindReceiver(ctx, args[CMD_FIRST_ARG_IDX]);
    if (inst == nullptr) {
        cout << "Error: receiver '" << args[CMD_FIRST_ARG_IDX] << "' not found" << endl;
        return 1;
    }
    ScreenId targetId = INVALID_SCREEN_ID;
    if (!ParseScreenIdArg(args[CMD_SECOND_ARG_IDX], targetId)) {
        cout << "Invalid screenId: " << args[CMD_SECOND_ARG_IDX] << endl;
        return 1;
    }
    int32_t count = 1;
    if (args.size() == CMD_THREE_ARG_SIZE &&
        (!ParseInt32Arg(args[CMD_THIRD_ARG_IDX], count) || count <= 0)) {
        cout << "Invalid count: " << args[CMD_THIRD_ARG_IDX] << endl;
        return 1;
    }
    if (count > 1) {
        uint64_t currentScreenIdU64 = INVALID_SCREEN_ID;
        inst->receiver->GetScreenId(currentScreenIdU64);
        ScreenId srcId = static_cast<ScreenId>(currentScreenIdU64);
        if (srcId == targetId) {
            cout << "Error: source and target screen are the same" << endl;
            return 1;
        }
        return DoMigrateBenchLoop(inst, srcId, targetId, count);
    }
    VsyncError ret = inst->receiver->MigrateToScreen(targetId);
    if (ret == VSYNC_ERROR_NOT_SUPPORT) {
        cout << "[" << inst->name << "] MigrateToScreen is not supported" << endl;
        return 1;
    }
    uint64_t actualId = INVALID_SCREEN_ID;
    inst->receiver->GetScreenId(actualId);
    bool pass = (ret == VSYNC_ERROR_OK && actualId == targetId);
    if (pass) {
        inst->screenId = static_cast<ScreenId>(actualId);
        if (inst->screenId != INVALID_SCREEN_ID) {
            inst->connType = ConnType::FIXED_SCREEN;
        }
    }
    cout << "[" << inst->name << "] MigrateToScreen(" << targetId << ") -> GetScreenId="
         << ScreenIdToString(actualId) << ", "
         << (pass ? "PASS" : "FAIL") << endl;
    return pass ? 0 : 1;
}

int DoMigrateBenchLoop(const std::shared_ptr<ReceiverInstance>& inst, ScreenId srcId, ScreenId targetId, int32_t count)
{
    int64_t totalNs = 0;
    int32_t successCount = 0;
    for (int32_t i = 0; i < count; ++i) {
        ScreenId dstId = (i % 2 == 0) ? targetId : srcId;
        auto start = chrono::steady_clock::now();
        VsyncError ret = inst->receiver->MigrateToScreen(dstId);
        auto end = chrono::steady_clock::now();
        if (ret == VSYNC_ERROR_NOT_SUPPORT) {
            cout << "[" << inst->name << "] MigrateToScreen is not supported" << endl;
            return 1;
        }
        if (ret != VSYNC_ERROR_OK) {
            cout << "MigrateToScreen failed at iteration " << (i + 1)
                 << " ret=" << static_cast<int32_t>(ret) << endl;
            break;
        }
        totalNs += chrono::duration_cast<chrono::nanoseconds>(end - start).count();
        successCount++;
    }
    if (successCount == 0) {
        cout << "No successful migration" << endl;
        return 1;
    }
    double avgNs = static_cast<double>(totalNs) / successCount;
    double avgUs = avgNs / 1000.0;
    double avgMs = avgUs / 1000.0;
    uint64_t finalScreenId = INVALID_SCREEN_ID;
    inst->receiver->GetScreenId(finalScreenId);
    inst->screenId = static_cast<ScreenId>(finalScreenId);
    if (inst->screenId != INVALID_SCREEN_ID) {
        inst->connType = ConnType::FIXED_SCREEN;
    }
    cout << "[" << inst->name << "] Migrate benchmark finished: count=" << successCount
         << " avg=" << fixed << setprecision(PRINT_PRECISION) << avgMs << "ms ("
         << avgUs << "us)" << endl;
    return 0;
}

void RegisterCommands()
{
    g_commands.clear();
    g_commands["help"][""] = { "help [command]", "Show available commands or help for a specific command", CmdHelp };
    g_commands["quit"][""] = { "quit", "Exit interactive mode", CmdQuit };
    g_commands["exit"][""] = { "exit", "Exit interactive mode (alias for quit)", CmdQuit };
    g_commands["screen"]["list"] = { "screen list", "List all screen IDs", CmdScreenList };
    g_commands["receiver"]["create"] = { "receiver create <name> [<screenId> | param [<screenId>]]",
        "Create a VSyncReceiver instance", CmdReceiverCreate };
    g_commands["receiver"]["clear"] = { "receiver clear [<name>]",
        "Remove all VSyncReceiver instances, or remove the specified one", CmdReceiverClear };
    g_commands["receiver"]["list"] = { "receiver list", "List all active receivers", CmdReceiverList };
    g_commands["receiver"]["request"] = { "receiver request <name> <n>",
        "Sample N VSync callbacks and print stats", CmdReceiverRequest };
    g_commands["receiver"]["migrate"] = { "receiver migrate <name> <screenId> [<count>]",
        "Migrate receiver to target screen, or benchmark migrate N times", CmdReceiverMigrate };
}

int DispatchCommand(ShellContext& ctx, const std::vector<std::string>& tokens)
{
    if (tokens.empty()) {
        return 0;
    }
    const std::string& verb = tokens[0];
    auto itVerb = g_commands.find(verb);
    if (itVerb == g_commands.end()) {
        cout << "Unknown command: " << verb << endl;
        return 1;
    }
    const std::string& sub = (tokens.size() > 1) ? tokens[1] : "";
    auto itSub = itVerb->second.find(sub);
    if (itSub == itVerb->second.end()) {
        itSub = itVerb->second.find("");
        if (itSub == itVerb->second.end()) {
            cout << "Unknown subcommand '" << sub << "' for " << verb << endl;
            return 1;
        }
    }
    return itSub->second.handler(ctx, tokens);
}

int ExecuteCommand(ShellContext& ctx, const std::string& line)
{
    std::string trimmed = Trim(line);
    if (trimmed.empty()) {
        return 0;
    }
    auto tokens = Tokenize(trimmed);
    if (!tokens.empty() && (tokens[0] == "quit" || tokens[0] == "exit")) {
        return -1;
    }
    return DispatchCommand(ctx, tokens);
}

void RunRepl(ShellContext& ctx)
{
    std::string line;
    bool running = true;
    while (running) {
        cout << PROMPT << flush;
        if (!std::getline(std::cin, line)) {
            cout << "\nEOF, exit." << endl;
            running = false;
            continue;
        }
        int rc = ExecuteCommand(ctx, line);
        if (rc == -1) {
            running = false;
        }
    }
}

int RunBatch(ShellContext& ctx, const std::string& commandString)
{
    auto commands = SplitCommands(commandString, COMMAND_DELIMITER);
    int exitCode = 0;
    for (const auto& cmd : commands) {
        if (cmd.empty()) {
            continue;
        }
        int rc = ExecuteCommand(ctx, cmd);
        if (rc == -1) {
            break;
        }
        if (rc != 0) {
            exitCode = rc;
        }
    }
    return exitCode;
}
} // namespace

int main(int argc, char** argv)
{
    RS_TRACE_FUNC();
    RegisterCommands();
    ShellContext ctx { RSInterfaces::GetInstance() };
    if (argc >= MIN_BATCH_ARGC && std::string(argv[BATCH_FLAG_IDX]) == "-c") {
        std::string commandString;
        for (int i = BATCH_FIRST_CMD_IDX; i < argc; ++i) {
            if (i > BATCH_FIRST_CMD_IDX) {
                commandString += " ";
            }
            commandString += argv[i];
        }
        return RunBatch(ctx, commandString);
    }
    RunRepl(ctx);
    return 0;
}
