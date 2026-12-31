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

// Binder throttle performance comparison demo.
//
// Purpose: measure end-to-end IPC latency and throughput of render_service
// stub calls that go through the BinderThreadSlotGuard throttle path. The
// demo itself is throttle-agnostic — it does NOT reference RSBinderThreadThrottle
// — so the SAME binary can run on baseline (no throttle) and patch (throttle
// active) builds. The throttle overhead shows up as extra IPC latency.
//
// Two SYNC IPC paths exercised (both hasPermission=true, no system token needed):
//   1. To-service: RSInterfaces::GetTotalAppMemSize    -> ClientToServiceConnection (TF_SYNC)
//   2. To-render:   RSRenderInterface::SetHidePrivacyContent -> ClientToRenderConnection (TF_SYNC)
// Both are synchronous so the client blocks until the server returns — the
// throttle's AcquireSlot/ReleaseSlot overhead is fully reflected in the
// measured latency. (SetHardwareEnabled is TF_ASYNC and was NOT used because
// the client returns before the server processes the request.)
//
// Usage:
//   rs_binder_throttle_perf_demo <thread_count> <duration_ms> <mode>
//     mode=1 : system caller (throttle bypassed)
//     mode=2 : non-system caller (throttle active on patch; no-op on baseline)
//
// Run on baseline build, record numbers. Run on patch build, record numbers.
// Compare P50/P90/P99 and throughput.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <iomanip>
#include <iostream>
#include <numeric>
#include <sstream>
#include <thread>
#include <vector>

#include <surface.h>

#include "foundation/window/window_manager/interfaces/innerkits/wm/window.h"

#include "image_source.h"
#include "pixel_map.h"
#include "transaction/rs_interfaces.h"
#include "transaction/rs_transaction.h"
#include "ui/rs_root_node.h"
#include "ui/rs_display_node.h"
#include "ui/rs_surface_node.h"
#include "ui/rs_surface_extractor.h"
#include "ui/rs_ui_context.h"
#include "ui/rs_ui_director.h"

#include "accesstoken_kit.h"
#include "token_setproc.h"

using namespace OHOS;
using namespace OHOS::Rosen;
using namespace std;

// ── Logging helper ───────────────────────────────────────────────────────────
template<class... Args>
void Println(Args&&... args)
{
    (cout << ... << std::forward<Args>(args)) << "\n";
}

#define MY_LOGE(...) Println("[ERR]", "(", __FUNCTION__, ":", __LINE__, ")", ":", ##__VA_ARGS__)

// ── MockHapToken: impersonate a non-system HAP so throttle is active ─────────
// Copied from rs_ipc_binder_protection.cpp. When mode != 1, we switch the
// calling token from TOKEN_SHELL (system) to a real HAP token so
// IsSystemCalling() returns false in render_service, activating the throttle.
class MockHapToken {
public:
    explicit MockHapToken(const std::string& bundleName)
    {
        selfToken_ = GetSelfTokenID();
        targetToken_ = QueryTokenIdByBundle(bundleName);
        if (targetToken_ == 0) {
            std::cout << "MockHapToken: no installed app found for " << bundleName << std::endl;
            return;
        }
        SetSelfTokenID(targetToken_);
        auto tokenType = Security::AccessToken::AccessTokenKit::GetTokenType(
            static_cast<Security::AccessToken::AccessTokenID>(targetToken_));
        std::cout << "MockHapToken: token " << selfToken_ << " -> " << targetToken_
                  << " type " << static_cast<int>(tokenType)
                  << " (0=HAP expected) bundle " << bundleName << std::endl;
    }

    ~MockHapToken()
    {
        if (targetToken_ != 0) {
            SetSelfTokenID(selfToken_);
            std::cout << "MockHapToken: restored token " << selfToken_ << std::endl;
        }
    }

    bool IsValid() const
    {
        return targetToken_ != 0;
    }

private:
    static uint64_t QueryTokenIdByBundle(const std::string& bundleName)
    {
        std::string dumpInfo;
        Security::AccessToken::AtmToolsParamInfo info;
        info.bundleName = bundleName;
        Security::AccessToken::AccessTokenKit::DumpTokenInfo(info, dumpInfo);
        const std::string key = "\"tokenID\": ";
        auto pos = dumpInfo.find(key);
        if (pos == std::string::npos) {
            return 0;
        }
        std::istringstream iss(dumpInfo.substr(pos + key.size()));
        uint64_t tokenID = 0;
        iss >> tokenID;
        return tokenID;
    }

    uint64_t selfToken_ = 0;
    uint64_t targetToken_ = 0;
};

// ── Latency statistics ───────────────────────────────────────────────────────
constexpr double PERCENTILE_50 = 50.0;
constexpr double PERCENTILE_90 = 90.0;
constexpr double PERCENTILE_99 = 99.0;

struct LatencyStats {
    double avgUs = 0.0;
    double p50Us = 0.0;
    double p90Us = 0.0;
    double p99Us = 0.0;
    double minUs = 0.0;
    double maxUs = 0.0;
};

double CalcPercentile(std::vector<double>& sorted, double pct)
{
    if (sorted.empty()) {
        return 0.0;
    }
    double idx = (pct / 100.0) * static_cast<double>(sorted.size() - 1);
    auto lo = static_cast<size_t>(std::floor(idx));
    auto hi = static_cast<size_t>(std::ceil(idx));
    if (lo == hi) {
        return sorted[lo];
    }
    double frac = idx - static_cast<double>(lo);
    return sorted[lo] * (1.0 - frac) + sorted[hi] * frac;
}

LatencyStats ComputeStats(std::vector<double>& latencies)
{
    LatencyStats s;
    if (latencies.empty()) {
        return s;
    }
    std::sort(latencies.begin(), latencies.end());
    double sum = std::accumulate(latencies.begin(), latencies.end(), 0.0);
    s.avgUs = sum / static_cast<double>(latencies.size());
    s.minUs = latencies.front();
    s.maxUs = latencies.back();
    s.p50Us = CalcPercentile(latencies, PERCENTILE_50);
    s.p90Us = CalcPercentile(latencies, PERCENTILE_90);
    s.p99Us = CalcPercentile(latencies, PERCENTILE_99);
    return s;
}

void PrintStats(const std::string& label, const LatencyStats& s)
{
    std::cout << "    " << label
              << " avg=" << std::fixed << std::setprecision(3) << s.avgUs << "us"
              << " p50=" << s.p50Us << "us"
              << " p90=" << s.p90Us << "us"
              << " p99=" << s.p99Us << "us"
              << " max=" << s.maxUs << "us"
              << std::endl;
}

// ── Surface node setup ───────────────────────────────────────────────────────
constexpr float MAX_ZORDER = 1e5f;
constexpr size_t VIEWPORT_WIDTH = 500;
constexpr size_t VIEWPORT_HEIGHT = 200;
constexpr uint32_t BACKGROUND_COLOR = 0xFFFF0000;

std::shared_ptr<RSUIDirector> InitRsUiDirector()
{
    auto& rsInterfaces = RSInterfaces::GetInstance();
    auto screenId = rsInterfaces.GetDefaultScreenId();
    if (screenId == INVALID_SCREEN_ID) {
        MY_LOGE("GetDefaultScreenId failed");
        screenId = 0;
    }
    auto connectToRender = rsInterfaces.GetConnectToRenderToken(screenId);
    auto rsUiDirector = RSUIDirector::Create(connectToRender);
    if (rsUiDirector == nullptr) {
        MY_LOGE("rsUiDirector is nullptr");
    }
    return rsUiDirector;
}

NodeId CreateSurfaceNode(std::shared_ptr<RSUIDirector> rsUiDirector, ScreenId screenId)
{
    RSSurfaceNodeConfig config {
        .SurfaceNodeName = "BinderThrottlePerfDemo",
        .isSync = true,
    };
    RSSurfaceNodeType type = RSSurfaceNodeType::SELF_DRAWING_WINDOW_NODE;
    auto rsUIContext = rsUiDirector->GetRSUIContext();
    auto surfaceNode = RSSurfaceNode::Create(config, type, true, false, rsUIContext);
    if (surfaceNode == nullptr) {
        MY_LOGE("surfaceNode is nullptr");
        return 0;
    }
    surfaceNode->SetPositionZ(MAX_ZORDER);
    surfaceNode->SetBounds({0, 0, VIEWPORT_WIDTH, VIEWPORT_HEIGHT});
    surfaceNode->SetBackgroundColor(BACKGROUND_COLOR);
    surfaceNode->SetFrameGravity(Gravity::RESIZE_ASPECT);
    rsUiDirector->SendMessages();

    surfaceNode->AttachToDisplay(screenId);
    rsUiDirector->SendMessages();
    std::cout << "surfaceNode created: id=" << surfaceNode->GetId() << std::endl;
    return surfaceNode->GetId();
}

// ── Benchmark config ─────────────────────────────────────────────────────────
constexpr int32_t DEFAULT_THREAD_COUNT = 1;
constexpr int32_t DEFAULT_DURATION_MS = 5000;
constexpr int64_t WARMUP_DURATION_MS = 200;
constexpr int32_t DEFAULT_MODE = 1; // 1=system, 2=non-system

struct BenchConfig {
    int32_t threadCount = DEFAULT_THREAD_COUNT;
    int32_t durationMs = DEFAULT_DURATION_MS;
    int32_t mode = DEFAULT_MODE;
};

BenchConfig ParseArgs(int argc, char* argv[])
{
    BenchConfig cfg;
    if (argc >= 2) {
        cfg.threadCount = std::atoi(argv[1]);
    }
    if (argc >= 3) {
        cfg.durationMs = std::atoi(argv[2]);
    }
    if (argc >= 4) {
        cfg.mode = std::atoi(argv[3]);
    }
    if (cfg.threadCount <= 0) {
        cfg.threadCount = DEFAULT_THREAD_COUNT;
    }
    if (cfg.durationMs <= 0) {
        cfg.durationMs = DEFAULT_DURATION_MS;
    }
    if (cfg.mode != 1 && cfg.mode != 2) {
        cfg.mode = DEFAULT_MODE;
    }
    return cfg;
}

// ── Per-thread results ───────────────────────────────────────────────────────
struct ThreadResult {
    std::vector<double> toServiceLatenciesUs;
    std::vector<double> toRenderLatenciesUs;
    uint64_t toServiceCount = 0;
    uint64_t toRenderCount = 0;
};

struct BenchResult {
    int32_t threadCount = 0;
    uint64_t totalToService = 0;
    uint64_t totalToRender = 0;
    double throughputKops = 0.0;
    LatencyStats toServiceStats;
    LatencyStats toRenderStats;
};

// ── Worker: hammer both IPC paths and record per-call latency ────────────────
void BenchWorker(int32_t threadId,
    NodeId nodeId,
    const std::shared_ptr<RSRenderInterface>& rsRenderInterface,
    std::chrono::steady_clock::time_point deadline,
    ThreadResult& result)
{
    auto& rsInterfaces = RSInterfaces::GetInstance();
    auto warmupEnd = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(WARMUP_DURATION_MS);

    while (std::chrono::steady_clock::now() < deadline) {
        bool inWarmup = std::chrono::steady_clock::now() < warmupEnd;

        // ── To-service IPC: GetTotalAppMemSize ──
        float cpuMemSize = 0.f;
        float gpuMemSize = 0.f;
        auto t0 = std::chrono::steady_clock::now();
        rsInterfaces.GetTotalAppMemSize(cpuMemSize, gpuMemSize);
        auto t1 = std::chrono::steady_clock::now();
        if (!inWarmup) {
            result.toServiceLatenciesUs.push_back(
                std::chrono::duration<double, std::micro>(t1 - t0).count());
            result.toServiceCount++;
        }

        // ── To-render IPC: SetHidePrivacyContent (TF_SYNC) ──
        auto t2 = std::chrono::steady_clock::now();
        rsRenderInterface->SetHidePrivacyContent(nodeId, true);
        auto t3 = std::chrono::steady_clock::now();
        if (!inWarmup) {
            result.toRenderLatenciesUs.push_back(
                std::chrono::duration<double, std::micro>(t3 - t2).count());
            result.toRenderCount++;
        }
    }
    std::cout << "thread " << threadId << " done: toService=" << result.toServiceCount
              << " toRender=" << result.toRenderCount << std::endl;
}

BenchResult RunBenchmark(const BenchConfig& cfg,
    NodeId nodeId,
    const std::shared_ptr<RSRenderInterface>& rsRenderInterface)
{
    std::vector<ThreadResult> results(cfg.threadCount);
    auto deadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(cfg.durationMs);

    std::vector<std::thread> workers;
    workers.reserve(cfg.threadCount);
    for (int32_t t = 0; t < cfg.threadCount; t++) {
        workers.emplace_back(BenchWorker, t, nodeId,
            std::cref(rsRenderInterface), deadline, std::ref(results[t]));
    }
    for (auto& w : workers) {
        w.join();
    }

    BenchResult br;
    br.threadCount = cfg.threadCount;
    std::vector<double> allToService;
    std::vector<double> allToRender;
    for (const auto& r : results) {
        br.totalToService += r.toServiceCount;
        br.totalToRender += r.toRenderCount;
        allToService.insert(allToService.end(),
            r.toServiceLatenciesUs.begin(), r.toServiceLatenciesUs.end());
        allToRender.insert(allToRender.end(),
            r.toRenderLatenciesUs.begin(), r.toRenderLatenciesUs.end());
    }
    double sec = static_cast<double>(cfg.durationMs - WARMUP_DURATION_MS) / 1000.0;
    if (sec > 0) {
        br.throughputKops = static_cast<double>(br.totalToService + br.totalToRender) / sec / 1000.0;
    }
    br.toServiceStats = ComputeStats(allToService);
    br.toRenderStats = ComputeStats(allToRender);
    return br;
}

void PrintResult(const BenchConfig& cfg, const BenchResult& r)
{
    std::cout << "\n========================================================" << std::endl;
    std::cout << "Binder Throttle Perf Demo" << std::endl;
    std::cout << "  threads: " << cfg.threadCount << std::endl;
    std::cout << "  duration: " << cfg.durationMs << "ms (warmup " << WARMUP_DURATION_MS << "ms)" << std::endl;
    std::cout << "  mode: " << cfg.mode << " (" << (cfg.mode == 1 ? "system/bypass" : "non-system/throttle") << ")" << std::endl;
    std::cout << "========================================================" << std::endl;
    std::cout << "Total IPC calls: toService=" << r.totalToService
              << " toRender=" << r.totalToRender << std::endl;
    std::cout << "Throughput: " << std::fixed << std::setprecision(2) << r.throughputKops << " kop/s" << std::endl;
    std::cout << "\n-- To-Service (GetTotalAppMemSize, TF_SYNC) --" << std::endl;
    PrintStats("latency:", r.toServiceStats);
    std::cout << "\n-- To-Render (SetHidePrivacyContent, TF_SYNC) --" << std::endl;
    PrintStats("latency:", r.toRenderStats);
    std::cout << "\nSummary (for baseline vs patch comparison):" << std::endl;
    std::cout << "  toService_p50_us=" << r.toServiceStats.p50Us << std::endl;
    std::cout << "  toService_p90_us=" << r.toServiceStats.p90Us << std::endl;
    std::cout << "  toService_p99_us=" << r.toServiceStats.p99Us << std::endl;
    std::cout << "  toRender_p50_us=" << r.toRenderStats.p50Us << std::endl;
    std::cout << "  toRender_p90_us=" << r.toRenderStats.p90Us << std::endl;
    std::cout << "  toRender_p99_us=" << r.toRenderStats.p99Us << std::endl;
    std::cout << "  throughput_kops=" << r.throughputKops << std::endl;
    std::cout << "========================================================" << std::endl;
}

// ── Main ─────────────────────────────────────────────────────────────────────
int main(int argc, char* argv[])
{
    auto cfg = ParseArgs(argc, argv);
    std::cout << "Config: threads=" << cfg.threadCount
              << " duration=" << cfg.durationMs << "ms"
              << " mode=" << cfg.mode << std::endl;

    auto rsUiDirector = InitRsUiDirector();
    if (rsUiDirector == nullptr) {
        return EXIT_FAILURE;
    }

    auto screenId = RSInterfaces::GetInstance().GetDefaultScreenId();
    if (screenId == INVALID_SCREEN_ID) {
        screenId = 0;
    }
    NodeId nodeId = CreateSurfaceNode(rsUiDirector, screenId);
    if (nodeId == 0) {
        return EXIT_FAILURE;
    }

    // mode=2: switch to non-system HAP token so throttle is active on patch.
    // On baseline (no RSBinderThreadThrottle), this has no effect — same binary.
    std::unique_ptr<MockHapToken> mockHapToken;
    if (cfg.mode == 2) {
        mockHapToken = std::make_unique<MockHapToken>("com.example.demo");
        if (!mockHapToken->IsValid()) {
            std::cout << "WARNING: MockHapToken failed, falling back to system caller." << std::endl;
        }
    }

    auto rsRenderInterface = rsUiDirector->GetRSUIContext()->GetRSRenderInterface();
    if (rsRenderInterface == nullptr) {
        MY_LOGE("rsRenderInterface is nullptr");
        return EXIT_FAILURE;
    }

    std::cout << "Benchmark starting..." << std::endl;
    auto result = RunBenchmark(cfg, nodeId, rsRenderInterface);
    PrintResult(cfg, result);

    return EXIT_SUCCESS;
}
