/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#include <iostream>
#include <surface.h>

#include "foundation/window/window_manager/interfaces/innerkits/wm/window.h"

#include "image_source.h"
#include "pixel_map.h"
#include "platform/common/rs_log.h"
#include "transaction/rs_interfaces.h"
#include "transaction/rs_transaction.h"
#include "ui/rs_root_node.h"
#include "ui/rs_display_node.h"
#include "ui/rs_surface_node.h"
#include "ui/rs_surface_extractor.h"
#include "ui/rs_ui_context.h"
#include "ui/rs_ui_director.h"
#include "platform/ohos/transaction/zidl/rs_iconnect_to_render_process.h"
#include "platform/ohos/transaction/rs_irender_connection_token.h"
#include <iremote_stub.h>
#include <unistd.h>
#include <atomic>
#include <chrono>
#include <memory>
#include <random>
#include <sstream>
#include <thread>
#include <vector>
#include "accesstoken_kit.h"
#include "token_setproc.h"
using namespace OHOS;
using namespace OHOS::Rosen;
using namespace std;

#define MY_LOGE(...) Println("[ERR]", "(", __FUNCTION__, ":", __LINE__, ")", ":", ##__VA_ARGS__)
template<class... Args>

void Println(Args&&... args)
{
    (cout << ... << std::forward<Args>(args)) << "\n";
}

[[maybe_unused]]
shared_ptr<Media::PixelMap> DecodePicture(const string& pathName,
    const Media::AllocatorType& allocatorType = Media::AllocatorType::SHARE_MEM_ALLOC)
{
    MY_LOGE("decode start: ------------ ", pathName);
    MY_LOGE("decode 1: CreateImageSource");
    uint32_t errCode = 0;
    unique_ptr<Media::ImageSource> imageSource =
        Media::ImageSource::CreateImageSource(pathName, Media::SourceOptions(), errCode);
    if (imageSource == nullptr || errCode != 0) {
        MY_LOGE("imageSource : ", (imageSource != nullptr), ", err:", errCode);
        return nullptr;
    }

    MY_LOGE("decode 2: CreatePixelMap");
    Media::DecodeOptions decodeOpt;
    decodeOpt.allocatorType = allocatorType;
    shared_ptr<Media::PixelMap> pixelmap = imageSource->CreatePixelMap(decodeOpt, errCode);
    if (pixelmap == nullptr || errCode != 0) {
        MY_LOGE("pixelmap == nullptr, err:", errCode);
        return nullptr;
    }
    MY_LOGE("w x h: ", pixelmap->GetWidth(), "x", pixelmap->GetHeight());
    MY_LOGE("AllocatorType: ", (int)pixelmap->GetAllocatorType());
    MY_LOGE("fd: ", (!pixelmap->GetFd() ? "null" : to_string(*(int*)pixelmap->GetFd())));
    MY_LOGE("decode success: ------------");
    return pixelmap;
}

constexpr float MAX_ZORDER = 1e5f;
constexpr size_t VIEWPORT_WIDTH = 500;
constexpr size_t VIEWPORT_HEIGHT = 200;
constexpr uint32_t BACKGROUND_COLOR = 0xFFFF0000;
// if you never set the pixelmap of the surface watermark,
// the color of the surface watermark will be filled with this color.
constexpr uint32_t SURFACE_WATERMARK_COLOR = 0x6F0000FF;

// constexpr const char* SURFACE_WATERMARK_NAME = "SurfaceWatermarkTest";
// Debug-only helper: impersonate an installed normal (non-system) HAP app, so a demo started
// from hdc shell is no longer treated as a system caller by render_service permission checks
// (TOKEN_SHELL is system by design). Usage: rs_surface_watermark_demo <bundleName>.
// The shell token is restored on destruction.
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

std::pair<vector<NodeId>, vector<RSSurfaceNode::SharedPtr>> CreateRSSurfaceNodeList(int32_t num, ScreenId screenId,
    std::shared_ptr<RSUIDirector> rsUiDirector,
    int width = VIEWPORT_WIDTH, int height = VIEWPORT_HEIGHT, int32_t interval = 0)
{
    std::pair<vector<NodeId>, vector<RSSurfaceNode::SharedPtr>> nodeList;
    for (int i = 0; i < num; i++) {
        RSSurfaceNodeConfig config {
            .SurfaceNodeName = "SurfaceWatermarkTest" + std::to_string(num),
            .isSync = true,
        };
        RSSurfaceNodeType type = RSSurfaceNodeType::SELF_DRAWING_WINDOW_NODE;
        auto rsUIContext = rsUiDirector->GetRSUIContext();
        auto surfaceNode = RSSurfaceNode::Create(config, type, true, false, rsUIContext);
        if (surfaceNode == nullptr) {
            MY_LOGE("surfaceNode is nullptr");
            return {};
        }
        surfaceNode->SetPositionZ(MAX_ZORDER - num);
        surfaceNode->SetBounds({0, 0, width + interval * num, height + interval * num});
        surfaceNode->SetBackgroundColor(BACKGROUND_COLOR);
        surfaceNode->SetFrameGravity(Gravity::RESIZE_ASPECT);
        rsUiDirector->SendMessages();

        surfaceNode->AttachToDisplay(screenId);
        rsUiDirector->SendMessages();
        nodeList.first.push_back(surfaceNode->GetId());
        nodeList.second.push_back(surfaceNode);
        std::cout << "surfaceNodeInit:" +  std::to_string(num) << std::endl;
    }
    return nodeList;
}

constexpr int32_t DEFAULT_NODE_NUM = 1;
constexpr int32_t DEFAULT_THREAD_COUNT = 1;
constexpr int32_t DEFAULT_DURATION_MS = 10000;
constexpr int32_t DEFAULT_LOOP_COUNT = 1;
constexpr int32_t DEFAULT_PAUSE_MS = 5000;

// Test mode: which IPC path(s) to exercise.
enum class TestMode : int32_t {
    MIXED = 0,      // all three paths together (current behaviour)
    TO_RENDER = 1,  // GetBitmap only
    TO_SERVICE = 2, // GetTotalAppMemSize only
    HUB = 3,        // CreateRenderConnection only
};

struct StressConfig {
    int32_t threadCount = DEFAULT_THREAD_COUNT;
    int32_t durationMs = DEFAULT_DURATION_MS;
    int32_t loopCount = DEFAULT_LOOP_COUNT;
    int32_t pauseMs = DEFAULT_PAUSE_MS;
    TestMode testMode = TestMode::MIXED;
};

struct StressResult {
    uint64_t totalToRender = 0;
    uint64_t totalToService = 0;
    uint64_t totalHub = 0;
};

// Tracks how many IPCs are currently in-flight (between send and return) per path.
// Monitor thread samples these atomics and prints a live line to the shell.
struct InFlightTracker {
    std::atomic<int32_t> render{0};
    std::atomic<int32_t> service{0};
    std::atomic<int32_t> hub{0};
};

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

std::shared_ptr<Media::PixelMap> CreateWatermarkPixelMap()
{
    constexpr auto isUsePicture = true;
    constexpr const char* picturePath = "/data/test.png";
    if constexpr (isUsePicture) {
        return DecodePicture(picturePath);
    }
    constexpr uint32_t color[1] = { SURFACE_WATERMARK_COLOR };
    uint32_t colorLength = std::size(color);
    constexpr int32_t offset = 0;
    Media::InitializationOptions opts;
    opts.size.width = 1;
    opts.size.height = 1;
    opts.pixelFormat = Media::PixelFormat::RGBA_8888;
    opts.alphaType = Media::AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    int32_t stride = opts.size.width;
    return Media::PixelMap::Create(color, colorLength, offset, stride, opts);
}

StressConfig ReadStressConfig()
{
    StressConfig cfg;
    std::cout << "\n===== IPC Binder Protection Stress Test =====" << std::endl;
    std::cout << "Select test mode:" << std::endl;
    std::cout << "  0 - Mixed mode (all three IPC paths together)" << std::endl;
    std::cout << "  1 - To-Render only (GetBitmap)" << std::endl;
    std::cout << "  2 - To-Service only (GetTotalAppMemSize)" << std::endl;
    std::cout << "  3 - Hub only (CreateRenderConnection)" << std::endl;
    std::cout << "Enter test mode: ";
    int32_t modeVal = 0;
    std::cin >> modeVal;
    if (modeVal < 0 || modeVal > 3) {
        std::cout << "Invalid test mode, falling back to Mixed (0)." << std::endl;
        modeVal = 0;
    }
    cfg.testMode = static_cast<TestMode>(modeVal);

    std::cout << "Enter thread count: ";
    std::cin >> cfg.threadCount;
    std::cout << "Enter stress duration (ms): ";
    std::cin >> cfg.durationMs;
    std::cout << "Enter loop count: ";
    std::cin >> cfg.loopCount;
    std::cout << "Enter pause between loops (ms): ";
    std::cin >> cfg.pauseMs;
    std::cout << std::endl;
    if (cfg.threadCount <= 0 || cfg.durationMs <= 0 || cfg.loopCount <= 0) {
        MY_LOGE("invalid threadCount=", cfg.threadCount, " or durationMs=", cfg.durationMs,
            " or loopCount=", cfg.loopCount);
        return {};
    }
    return cfg;
}

std::string TestModeName(TestMode mode)
{
    switch (mode) {
        case TestMode::MIXED:      return "Mixed (all paths)";
        case TestMode::TO_RENDER:  return "To-Render (GetBitmap)";
        case TestMode::TO_SERVICE: return "To-Service (GetTotalAppMemSize)";
        case TestMode::HUB:        return "Hub (CreateRenderConnection)";
        default:                   return "Unknown";
    }
}

void StressWorker(int32_t threadId,
    const std::vector<NodeId>& nodeIds,
    const std::shared_ptr<RSRenderInterface>& rsRenderInterface,
    const sptr<IRemoteObject>& connectToRenderRemote,
    TestMode testMode,
    std::chrono::steady_clock::time_point deadline,
    std::atomic<uint64_t>& toRenderCount, std::atomic<uint64_t>& toServiceCount,
    std::atomic<uint64_t>& hubCount,
    InFlightTracker& inFlight)
{
    uint32_t localToRender = 0;
    uint32_t localToService = 0;
    uint32_t localHub = 0;
    auto& rsInterfaces = RSInterfaces::GetInstance();
    auto renderProcess = iface_cast<RSIConnectToRenderProcess>(connectToRenderRemote);
    // Persistent token + tokenMaskId for the hub path, same as
    // RSRenderServiceConnectHub::GetRenderProcessTokenMaskId: created once, reused
    // across all iterations so the server-side dedup by callingPid returns the
    // existing connection without allocating new resources each call.
    sptr<RSIConnectionToken> hubToken;
    uint64_t hubTokenMaskId = 0;
    if (renderProcess != nullptr) {
        hubToken = sptr<IRemoteStub<RSIConnectionToken>>::MakeSptr();
        hubTokenMaskId =
            (static_cast<uint64_t>(getpid()) << 32) |
            static_cast<uint64_t>(reinterpret_cast<unsigned long int>(hubToken.GetRefPtr()));
    }
    constexpr bool hubNeedRefresh = false;
    constexpr int32_t MIXED_PATH_COUNT = 3;
    std::mt19937 rng(static_cast<unsigned>(threadId));
    while (std::chrono::steady_clock::now() < deadline) {
        if (testMode == TestMode::MIXED) {
            // Randomly pick one of the three paths per iteration so they are
            // exercised evenly rather than always in render->service->hub order.
            std::uniform_int_distribution<int32_t> dist(0, MIXED_PATH_COUNT - 1);
            int32_t choice = dist(rng);
            if (choice == 0) {
                // torender: GET_BITMAP (TF_SYNC) — no system permission required
                inFlight.render.fetch_add(1, std::memory_order_relaxed);
                Drawing::Bitmap bitmap;
                rsRenderInterface->GetBitmap(nodeIds.front(), bitmap);
                inFlight.render.fetch_sub(1, std::memory_order_relaxed);
                localToRender++;
            } else if (choice == 1) {
                inFlight.service.fetch_add(1, std::memory_order_relaxed);
                float cpuMemSize = 0.f;
                float gpuMemSize = 0.f;
                rsInterfaces.GetTotalAppMemSize(cpuMemSize, gpuMemSize);
                inFlight.service.fetch_sub(1, std::memory_order_relaxed);
                localToService++;
            } else {
                if (renderProcess != nullptr && hubToken != nullptr) {
                    inFlight.hub.fetch_add(1, std::memory_order_relaxed);
                    renderProcess->CreateRenderConnection(hubTokenMaskId, hubToken, hubNeedRefresh);
                    inFlight.hub.fetch_sub(1, std::memory_order_relaxed);
                    localHub++;
                }
            }
        } else if (testMode == TestMode::TO_RENDER) {
            // torender: GET_BITMAP (TF_SYNC)
            inFlight.render.fetch_add(1, std::memory_order_relaxed);
            Drawing::Bitmap bitmap;
            rsRenderInterface->GetBitmap(nodeIds.front(), bitmap);
            inFlight.render.fetch_sub(1, std::memory_order_relaxed);
            localToRender++;
        } else if (testMode == TestMode::TO_SERVICE) {
            inFlight.service.fetch_add(1, std::memory_order_relaxed);
            float cpuMemSize = 0.f;
            float gpuMemSize = 0.f;
            rsInterfaces.GetTotalAppMemSize(cpuMemSize, gpuMemSize);
            inFlight.service.fetch_sub(1, std::memory_order_relaxed);
            localToService++;
        } else if (testMode == TestMode::HUB) {
            if (renderProcess != nullptr && hubToken != nullptr) {
                inFlight.hub.fetch_add(1, std::memory_order_relaxed);
                renderProcess->CreateRenderConnection(hubTokenMaskId, hubToken, hubNeedRefresh);
                inFlight.hub.fetch_sub(1, std::memory_order_relaxed);
                localHub++;
            }
        }
    }
    toRenderCount += localToRender;
    toServiceCount += localToService;
    hubCount += localHub;
    std::cout << "thread " << threadId << " done: toRender=" << localToRender
              << " toService=" << localToService << " hub=" << localHub << std::endl;
}

void PrintInFlight(const InFlightTracker& inFlight)
{
    int32_t r = inFlight.render.load(std::memory_order_relaxed);
    int32_t s = inFlight.service.load(std::memory_order_relaxed);
    int32_t h = inFlight.hub.load(std::memory_order_relaxed);
    std::cout << "\r[in-flight] render=" << r
              << " service=" << s
              << " hub=" << h
              << "   " << std::endl;
    RS_LOGI("RSBinderProtectionDemo [in-flight] render=%{public}d service=%{public}d hub=%{public}d", r, s, h);
}

void InFlightMonitor(const InFlightTracker& inFlight,
    std::chrono::steady_clock::time_point deadline, std::atomic<bool>& stopFlag)
{
    constexpr auto MONITOR_INTERVAL_MS = 10;
    while (!stopFlag.load(std::memory_order_relaxed) && std::chrono::steady_clock::now() < deadline) {
        PrintInFlight(inFlight);
        std::this_thread::sleep_for(std::chrono::milliseconds(MONITOR_INTERVAL_MS));
    }
    // final snapshot so the last state is visible
    PrintInFlight(inFlight);
    std::cout << std::endl;
}

StressResult RunStressTest(const StressConfig& cfg,
    const std::vector<NodeId>& nodeIds,
    const std::shared_ptr<RSRenderInterface>& rsRenderInterface,
    const sptr<IRemoteObject>& connectToRenderRemote)
{
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(cfg.durationMs);
    std::atomic<uint64_t> toRenderCount{0};
    std::atomic<uint64_t> toServiceCount{0};
    std::atomic<uint64_t> hubCount{0};
    InFlightTracker inFlight;
    std::atomic<bool> stopFlag{false};
    std::vector<std::thread> workers;
    workers.reserve(cfg.threadCount);
    for (int32_t t = 0; t < cfg.threadCount; t++) {
        workers.emplace_back(StressWorker, t, std::cref(nodeIds),
            std::cref(rsRenderInterface), std::cref(connectToRenderRemote),
            cfg.testMode, deadline,
            std::ref(toRenderCount), std::ref(toServiceCount), std::ref(hubCount),
            std::ref(inFlight));
    }
    std::thread monitor(InFlightMonitor, std::cref(inFlight), deadline, std::ref(stopFlag));
    for (auto& w : workers) {
        w.join();
    }
    stopFlag.store(true, std::memory_order_relaxed);
    if (monitor.joinable()) {
        monitor.join();
    }
    return { toRenderCount.load(), toServiceCount.load(), hubCount.load() };
}

int main(int argc, char* argv[])
{
    std::cout << "demo pid=" << getpid() << std::endl;
    auto rsUiDirector = InitRsUiDirector();
    if (rsUiDirector == nullptr) {
        return EXIT_FAILURE;
    }

    std::cout << "\n===== Permission Token Selection =====" << std::endl;
    std::cout << "  1 - System token (bypass throttle)" << std::endl;
    std::cout << "  2 - Non-system HAP token (throttle active)" << std::endl;
    std::cout << "Enter permission mode: ";
    int32_t mode = 1;
    std::cin >> mode;
    std::cout << std::endl;

    auto screenId = RSInterfaces::GetInstance().GetDefaultScreenId();
    if (screenId == INVALID_SCREEN_ID) {
        screenId = 0;
    }
    auto nodeList = CreateRSSurfaceNodeList(DEFAULT_NODE_NUM, screenId, rsUiDirector,
        VIEWPORT_WIDTH, VIEWPORT_HEIGHT);
    if (nodeList.first.empty()) {
        return EXIT_FAILURE;
    }
    // Obtain connectToRenderRemote for the render_service_hub (CreateRenderConnection) path.
    // GetConnectToRenderToken is itself a TF_SYNC IPC to the to-service stub; the returned
    // remote object is then used to call CreateRenderConnection on RSConnectToRenderProcessStub.
    auto connectToRenderRemote = RSInterfaces::GetInstance().GetConnectToRenderToken(screenId);
    if (connectToRenderRemote == nullptr) {
        MY_LOGE("GetConnectToRenderToken failed, hub path will be skipped");
    }

    std::unique_ptr<MockHapToken> mockHapToken;
    if (mode != 1) {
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

    auto cfg = ReadStressConfig();
    if (cfg.threadCount <= 0 || cfg.durationMs <= 0) {
        return EXIT_FAILURE;
    }
    std::cout << "Stress test start:" << std::endl;
    std::cout << "  mode: " << TestModeName(cfg.testMode) << std::endl;
    std::cout << "  permission: " << (mode == 1 ? "system/bypass" : "non-system/throttle") << std::endl;
    std::cout << "  threads: " << cfg.threadCount << std::endl;
    std::cout << "  duration: " << cfg.durationMs << "ms" << std::endl;
    std::cout << "  loops: " << cfg.loopCount << std::endl;
    std::cout << "  pause: " << cfg.pauseMs << "ms" << std::endl;

    StressResult grandTotal{};
    for (int32_t loop = 0; loop < cfg.loopCount; loop++) {
        std::cout << "\n===== Loop " << (loop + 1) << "/" << cfg.loopCount << " =====" << std::endl;
        auto result = RunStressTest(cfg, nodeList.first, rsRenderInterface, connectToRenderRemote);
        std::cout << "Loop " << (loop + 1) << " done:"
                  << " toRender=" << result.totalToRender
                  << " toService=" << result.totalToService
                  << " hub=" << result.totalHub << std::endl;
        grandTotal.totalToRender += result.totalToRender;
        grandTotal.totalToService += result.totalToService;
        grandTotal.totalHub += result.totalHub;
        if (loop < cfg.loopCount - 1) {
            std::cout << "Pausing " << cfg.pauseMs << "ms before next loop..." << std::endl;
            std::this_thread::sleep_for(std::chrono::milliseconds(cfg.pauseMs));
        }
    }
    std::cout << "\nAll loops done:" << std::endl;
    std::cout << "  totalToRender=" << grandTotal.totalToRender
              << " totalToService=" << grandTotal.totalToService
              << " totalHub=" << grandTotal.totalHub << std::endl;
    return EXIT_SUCCESS;
}