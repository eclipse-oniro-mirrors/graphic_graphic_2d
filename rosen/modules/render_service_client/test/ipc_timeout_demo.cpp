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

// On-device verification demo for RS client sync IPC timeout protection.
// Issues pure-data sync calls covered by the timeout executor via RSInterfaces,
// prints per-call elapsed time and result. Combined with run_demo.ps1 injecting
// RS freeze/death scenarios, verifies that business threads return an error
// within the timeout threshold instead of freezing.
//
// Usage:
//   rs_ipc_timeout_demo single                      // Scenario 1/2: chain call (typical screen init)
//   rs_ipc_timeout_demo single_delay <delayMs>      // Scenario 1: warmup, sleep, then timed call
//   rs_ipc_timeout_demo loop <count> <intervalMs>   // Scenario 5: normal-load latency sampling
//   rs_ipc_timeout_demo flood <threads> <callsPerThread>          // Scenario 3: concurrent stress
//   rs_ipc_timeout_demo flood_delay <threads> <callsPerThread> <delayMs>  // Scenario 3 with delay
//
// Pass criteria: per-call elapsed ≈ persist.sys.graphic.ipcSyncTimeoutMs (default 5000ms)
// when timeout protection fires, and hilog shows "RSSIpcSyncExecutor: sync IPC timeout".

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <unistd.h>
#include <vector>

#include "screen_manager/rs_screen_capability.h"
#include "transaction/rs_interfaces.h"

using namespace OHOS::Rosen;

namespace {
constexpr int ARGS_MIN_COUNT = 2;

int64_t NowMs()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

// Typical screen-init chain: GetDefaultScreenId -> GetScreenPowerStatus -> GetScreenCapability ->
// GetScreenSupportedModes. All are TF_SYNC pure-data interfaces covered by timeout protection.
int RunChainOnce(const char* tag)
{
    RSInterfaces& rs = RSInterfaces::GetInstance();

    int64_t t0 = NowMs();
    ScreenId id = rs.GetDefaultScreenId();
    int64_t t1 = NowMs();
    printf("[%s] GetDefaultScreenId        -> id=%llu elapsed=%lldms\n",
        tag, static_cast<unsigned long long>(id), static_cast<long long>(t1 - t0));

    if (id == INVALID_SCREEN_ID) {
        printf("[%s] invalid screen id, skip rest of chain\n", tag);
        return 1;
    }

    ScreenPowerStatus status = rs.GetScreenPowerStatus(id);
    int64_t t2 = NowMs();
    printf("[%s] GetScreenPowerStatus      -> status=%d elapsed=%lldms\n",
        tag, static_cast<int>(status), static_cast<long long>(t2 - t1));

    RSScreenCapability cap = rs.GetScreenCapability(id);
    int64_t t3 = NowMs();
    printf("[%s] GetScreenCapability       -> name=%.32s elapsed=%lldms\n",
        tag, cap.GetName().c_str(), static_cast<long long>(t3 - t2));

    std::vector<RSScreenModeInfo> modes = rs.GetScreenSupportedModes(id);
    int64_t t4 = NowMs();
    printf("[%s] GetScreenSupportedModes   -> count=%zu elapsed=%lldms\n",
        tag, modes.size(), static_cast<long long>(t4 - t3));

    printf("[%s] chain total elapsed=%lldms\n", tag, static_cast<long long>(t4 - t0));
    return 0;
}

int RunLoop(int count, int intervalMs)
{
    int64_t maxElapsed = 0;
    int64_t totalElapsed = 0;
    for (int i = 0; i < count; i++) {
        int64_t t0 = NowMs();
        ScreenId id = RSInterfaces::GetInstance().GetDefaultScreenId();
        int64_t elapsed = NowMs() - t0;
        totalElapsed += elapsed;
        if (elapsed > maxElapsed) {
            maxElapsed = elapsed;
        }
        printf("[loop %d/%d] id=%llu elapsed=%lldms\n", i + 1, count,
            static_cast<unsigned long long>(id), static_cast<long long>(elapsed));
        if (intervalMs > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(intervalMs));
        }
    }
    if (count > 0) {
        printf("[loop] avg=%lldms max=%lldms\n",
            static_cast<long long>(totalElapsed / count), static_cast<long long>(maxElapsed));
    }
    return 0;
}

// Scenario 3: concurrent sync calls. When RS is long-dead, calls exceeding the in-flight
// timeout cap (default 16) should fail-fast immediately. Thread count and memory should not
// grow with the number of calls (observed via /proc/<pid>/task and hidumper by the script).
int RunFlood(int threads, int callsPerThread, int delayMs)
{
    // Warmup: establish RS connection so connection setup does not skew stress timings.
    ScreenId warmupId = RSInterfaces::GetInstance().GetDefaultScreenId();
    printf("[warmup] GetDefaultScreenId -> id=%llu, connection established\n",
        static_cast<unsigned long long>(warmupId));
    fflush(stdout);

    if (delayMs > 0) {
        printf("[warmup] sleeping %dms before flood...\n", delayMs);
        fflush(stdout);
        std::this_thread::sleep_for(std::chrono::milliseconds(delayMs));
        printf("[flood] starting concurrent calls\n");
        fflush(stdout);
    }

    std::vector<std::thread> pool;
    for (int i = 0; i < threads; i++) {
        pool.emplace_back([i, callsPerThread]() {
            char tag[32];
            snprintf(tag, sizeof(tag), "flood-t%d", i);
            for (int j = 0; j < callsPerThread; j++) {
                int64_t t0 = NowMs();
                ScreenId id = RSInterfaces::GetInstance().GetDefaultScreenId();
                printf("[%s call %d] id=%llu elapsed=%lldms\n", tag, j + 1,
                    static_cast<unsigned long long>(id),
                    static_cast<long long>(NowMs() - t0));
            }
        });
    }
    for (auto& t : pool) {
        t.join();
    }
    fflush(stdout);
    // Force-exit to skip FFRT cleanup, which would wait for blocked worker threads
    // stuck in SendRequest while RS is frozen, delaying process exit by ~60s.
    _exit(0);
    return 0;
}

// Scenario 1 (with delay): warmup to establish connection, sleep delayMs, then timed call.
// The script starts the demo, waits for warmup, injects kill -STOP during the delay,
// and the measured call runs after the delay with RS already frozen.
int RunSingleWithDelay(int delayMs)
{
    // Warmup: establish RS connection (not timed).
    ScreenId warmupId = RSInterfaces::GetInstance().GetDefaultScreenId();
    printf("[warmup] GetDefaultScreenId -> id=%llu, connection established\n",
        static_cast<unsigned long long>(warmupId));
    fflush(stdout);

    // Wait for the script to inject freeze.
    printf("[warmup] sleeping %dms before measured call...\n", delayMs);
    fflush(stdout);
    std::this_thread::sleep_for(std::chrono::milliseconds(delayMs));

    // Timed call.
    printf("[measured] starting chain call\n");
    fflush(stdout);
    return RunChainOnce("measured");
}

} // namespace

int main(int argc, char* argv[])
{
    if (argc < ARGS_MIN_COUNT) {
        printf("usage: %s single | single_delay <delayMs> | loop <count> <intervalMs> | "
               "flood <threads> <callsPerThread> | flood_delay <threads> <callsPerThread> <delayMs>\n", argv[0]);
        return 1;
    }
    const char* mode = argv[1];
    if (strcmp(mode, "single") == 0) {
        return RunChainOnce("single");
    }
    if (strcmp(mode, "single_delay") == 0 && argc >= 3) {
        return RunSingleWithDelay(atoi(argv[2]));
    }
    if (strcmp(mode, "loop") == 0 && argc >= 4) {
        return RunLoop(atoi(argv[2]), atoi(argv[3]));
    }
    if (strcmp(mode, "flood") == 0 && argc >= 4) {
        return RunFlood(atoi(argv[2]), atoi(argv[3]), 0);
    }
    if (strcmp(mode, "flood_delay") == 0 && argc >= 5) {
        return RunFlood(atoi(argv[2]), atoi(argv[3]), atoi(argv[4]));
    }
    printf("unknown mode or missing args: %s\n", mode);
    return 1;
}
