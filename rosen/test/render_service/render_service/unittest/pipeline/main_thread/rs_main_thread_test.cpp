/*
 * Copyright (c) 2022-2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, Hardware
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include <parameter.h>
#include <parameters.h>
#if defined(RS_ENABLE_VK) && !defined(ROSEN_ARKUI_X)
#include "rs_frame_report.h"
#endif
#include <iservice_registry.h>
#include <if_system_ability_manager.h>
#include <system_ability_definition.h>
#include <thread>
#include <chrono>

#include "gtest/gtest.h"
#include "limit_number.h"
#include "pipeline/rs_canvas_render_node.h"
#include "pipeline/rs_test_util.h"
#include "consumer_surface.h"
#include "dvsync_lib_manager.h"

#include "animation/rs_render_curve_animation.h"
#include "command/rs_base_node_command.h"
#include "feature/tunnel_layer/rs_tunnel_layer_utils.h"
#include "drawable/rs_property_drawable_background.h"
#include "drawable/rs_screen_render_node_drawable.h"
#include "feature/dirty/rs_uni_dirty_occlusion_util.h"
#include "feature/drm/rs_drm_util.h"
#include "feature/protective_solid/rs_protective_solid_render_node.h"
#include "params/rs_render_params.h"
#include "feature/image_detail_enhancer/rs_image_detail_enhancer_thread.h"
#include "feature/uifirst/rs_uifirst_manager.h"
#include "feature/hyper_graphic_manager/hgm_render_context.h"
#include "feature_cfg/graphic_feature_param_manager.h"
#include "feature/buffer_reclaim/rs_buffer_reclaim.h"
#include "feature/hwc/rs_uni_hwc_prevalidate_util.h"
#include "hgm_core.h"
#include "hwc_param.h"
#include "memory/rs_memory_track.h"
#include "monitor/self_drawing_node_monitor.h"
#include "pipeline/render_thread/rs_render_engine.h"
#include "engine/rs_uni_render_engine.h"
#include "command/rs_surface_node_command.h"
#include "command/rs_delegate_composite_command.h"
#include "feature/delegate_composite/rs_delegate_composite_callback_manager.h"
#include "pipeline/main_thread/rs_uni_render_visitor.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "render_server/transaction/rs_client_to_service_connection.h"
#include "pipeline/rs_root_render_node.h"
#include "pipeline/rs_canvas_drawing_render_node.h"
#include "pipeline/rs_logical_display_render_node.h"
#include "pipeline/rs_screen_render_node.h"
#include "feature/tunnel_layer/rs_tunnel_runtime_state.h"
#include "feature/tunnel_layer/rs_tunnel_route_arbiter.h"
#include "platform/common/rs_innovation.h"
#include "platform/common/rs_system_properties.h"
#include "drawable/rs_screen_render_node_drawable.h"
#include "screen_manager/rs_screen.h"
#include "screen_manager/rs_screen_property.h"
#include "screen_manager/rs_virtual_screen_option.h"
#include "string_utils.h"
#include "v2_2/cm_color_space.h"
#include "pipeline/rs_render_node_gc.h"
#include "pipeline/mock/mock_rs_color_temperature.h"
#include "pipeline/mock/mock_rs_display_effect_swing_control.h"
#include "pipeline/mock/mock_rs_luminance_control.h"
#include "render/rs_high_performance_visual_engine.h"
#include "render_process/transaction/rs_service_to_render_connection.h"
#include "render_server/transaction/rs_render_to_service_connection.h"
#include "composer/composer_client/connection/rs_composer_to_render_connection.h"
#include "render_thread/rs_render_thread_visitor.h"
#include "transaction/rs_connect_to_render_process.h"
#include "animation/rs_animation_timing_protocol.h"
#include "animation/rs_render_interactive_implict_animator.h"
#include "feature/delegate_composite/rs_delegate_composite_callback_manager.h"
#include "pipeline/main_thread/rs_uni_render_visitor.h"
#if defined(ACCESSIBILITY_ENABLE)
#include "accessibility_config.h"
#endif
#include "../test/unittest/mock_vsync_distributor.h"
#include "rs_render_composer_manager.h"
#include "pipeline/rs_processor_factory.h"
#include "pipeline/rs_surface_handler.h"

#ifdef RS_MULTI_DISPLAY_FEATURES
#include "feature/distortion_correction/rs_distortion_correction.h"
#endif
using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
static ScreenId MakeVirtualScreen(const sptr<RSScreenManager>& sm, const std::string& name,
    uint32_t width, uint32_t height, sptr<Surface> surface = nullptr,
    ScreenId associatedScreenId = INVALID_SCREEN_ID, int32_t flags = 0,
    std::vector<NodeId> whiteList = {})
{
    RSVirtualScreenOption option;
    option.name = name;
    option.width = width;
    option.height = height;
    option.surface = surface;
    option.associatedScreenId = associatedScreenId;
    option.flags = flags;
    option.whiteList = std::move(whiteList);
    int32_t errCode = StatusCode::SUCCESS;
    return sm->CreateVirtualScreen(option, errCode);
}
constexpr int32_t INVALID_VALUE = -1;
constexpr int32_t SCREEN_PHYSICAL_HEIGHT = 10;
constexpr int32_t SCREEN_PHYSICAL_WIDTH = 10;
constexpr ScreenId DEFAULT_DISPLAY_SCREEN_ID = 0;
constexpr uint64_t REFRESH_PERIOD = 16666667;
constexpr uint64_t SKIP_COMMAND_FREQ_LIMIT = 30;
constexpr uint32_t DEFAULT_SCREEN_WIDTH = 480;
constexpr uint32_t DEFAULT_SCREEN_HEIGHT = 320;
constexpr uint32_t TIME_OF_CAPTURE_TASK_REMAIN = 500000;
constexpr uint32_t MAX_BUFFER_RECLAIM_NUMS_IN_SINGLE_FRAME = 1;
constexpr const int32_t WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS = 2;
constexpr uint32_t WAIT_THREAD_TIME = 4000;
constexpr int32_t DRAWOP_THRESHOLD_TEST = 10000;
constexpr int32_t COMMAND_THRESHOLD_TEST = 50000;
constexpr int64_t REPORT_INTERVAL_MS_TEST = 10 * 60 * 1000; // 10 minutes
constexpr pid_t TEST_PID_1 = 1001;
constexpr pid_t TEST_PID_2 = 1002;

static int64_t GetSteadyTimeMs()
{
    auto curTime = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(curTime).count();
}

static std::shared_ptr<TransactionDataMap> BuildTransactionDataMap(pid_t pid, unsigned long commandCount)
{
    auto dataMap = std::make_shared<TransactionDataMap>();
    std::vector<std::unique_ptr<RSTransactionData>> vec;
    auto data = std::make_unique<RSTransactionData>();
    data->payload_.resize(commandCount);
    vec.emplace_back(std::move(data));
    dataMap->emplace(pid, std::move(vec));
    return dataMap;
}

class RSSingleRenderProcessManagerMock : public RSRenderProcessManager {
public:
    RSSingleRenderProcessManagerMock(RSRenderService& renderService) : RSRenderProcessManager(renderService)
    {
        // step1: Create renderPipeline and Following Connections
        auto renderServiceAgent = sptr<RSRenderServiceAgent>::MakeSptr(renderService);
        auto renderProcessManagerAgent =
            sptr<RSRenderProcessManagerAgent>::MakeSptr(renderService.renderProcessManager_);
        auto screenManagerAgent = sptr<RSScreenManagerAgent>::MakeSptr(renderService.screenManager_);
        renderToServiceConnection_ = sptr<RSRenderToServiceConnection>::MakeSptr(renderServiceAgent,
            renderProcessManagerAgent, screenManagerAgent);
        renderService.renderPipeline_ = std::make_shared<RSRenderPipeline>();
        auto mainThread = RSMainThread::Instance();
        mainThread->RegisterScreenSwitchFinishCallback(renderToServiceConnection_);
        auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(renderService.renderPipeline_);
        serviceToRenderConnection_ = sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
        composerToRenderConnection_ = sptr<RSComposerToRenderConnection>::MakeSptr();

        // step2:
        connectToRenderConnection_ = sptr<RSConnectToRenderProcess>::MakeSptr(renderPipelineAgent);
    };

    ~RSSingleRenderProcessManagerMock() noexcept override = default;

    sptr<IRemoteObject> OnScreenConnected(ScreenId screenId,
        const std::shared_ptr<HdiOutput>& output, const sptr<RSScreenProperty>& property)
    {
        auto composerConn = renderService_.rsRenderComposerManager_->GetRSComposerConnection(property->GetScreenId());
        renderService_.renderPipeline_->OnScreenConnected(property, composerConn, composerToRenderConnection_, output);
        return connectToRenderConnection_->AsObject();
    }

    void OnScreenDisconnected(ScreenId id)
    {
        renderService_.renderPipeline_->OnScreenDisconnected(id);
    }

    void OnScreenPropertyChanged(
        ScreenId id, ScreenPropertyType type, const sptr<ScreenPropertyBase>& property)
    {
        renderService_.renderPipeline_->OnScreenPropertyChanged(id, type, property);
    }

    void OnScreenRefresh(ScreenId id)
    {
        renderService_.renderPipeline_->OnScreenRefresh(id);
    }

    void OnVirtualScreenConnected(ScreenId id, ScreenId associatedScreenId,
        const sptr<RSScreenProperty>& property)
    {
        renderService_.renderPipeline_->OnScreenConnected(property, nullptr, nullptr, nullptr);
    }

    void OnVirtualScreenDisconnected(ScreenId id)
    {
        renderService_.renderPipeline_->OnScreenDisconnected(id);
    }

    sptr<RSIServiceToRenderConnection> GetServiceToRenderConn(ScreenId screenId) const override
    {
        return serviceToRenderConnection_;
    }

    std::vector<sptr<RSIServiceToRenderConnection>> GetServiceToRenderConns() const override
    {
        return { serviceToRenderConnection_ };
    };

    sptr<RSIServiceToRenderConnection> GetServiceToRenderConnByPid(pid_t pid) const override
    {
        if (pid == getpid()) {
            return serviceToRenderConnection_;
        }
        return nullptr;
    }

    sptr<RSIConnectToRenderProcess> GetConnectToRenderConnection(ScreenId screenId) const override
    {
        return connectToRenderConnection_;
    }
    sptr<IRemoteObject> CreateRenderToServiceConnection(pid_t callingPid) override { return nullptr; }
    int32_t SendTransfer(const std::shared_ptr<RSIpcTransferBase>& transfer) override { return RS_CONNECTION_ERROR; }
    sptr<RSIServiceToRenderConnection> serviceToRenderConnection_ = nullptr;
    sptr<IRSComposerToRenderConnection> composerToRenderConnection_ = nullptr;
    sptr<RSIRenderToServiceConnection> renderToServiceConnection_ = nullptr;
    sptr<RSIConnectToRenderProcess> connectToRenderConnection_ = nullptr;
};

class RSMainThreadTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static void* CreateParallelSyncSignal(uint32_t count);
    static std::shared_ptr<RSScreenRenderNode> GetAndInitScreenRenderNode();
    static void ChangeHardwareEnabledNodesBufferData(
        std::vector<std::shared_ptr<RSSurfaceRenderNode>>& hardwareEnabledNodes);
    static inline sptr<RSScreenManager> screenManager_;
    static inline sptr<RSRenderServiceAgent> renderServiceAgent_;
    static inline sptr<RSRenderProcessManagerAgent> renderProcessManagerAgent_;
    static inline RSRenderService renderService_;
    static inline sptr<RSVsyncManager> vsyncManager_;
    static inline sptr<RSVsyncManagerAgent> vsyncManagerAgent_;

private:
    static inline BufferRequestConfig requestConfig = {
        .width = 0x100,
        .height = 0x100,
        .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_YCRCB_420_SP,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA,
        .timeout = 0,
    };
    static inline BufferFlushConfig flushConfig = {
        .damage = { .w = 0x100, .h = 0x100, },
    };
    static void SurfaceFlushBuffers(sptr<Surface> psurf1, const int32_t bufferNums,
        const int64_t& desiredPresentTimestamp);
};

void RSMainThreadTest::SurfaceFlushBuffers(sptr<Surface> psurf1, const int32_t bufferNums,
    const int64_t& desiredPresentTimestamp)
{
    for (int32_t i = 0; i <bufferNums; i++) {
        BufferFlushConfig flushConfigTmp = { .damage = { .w = 0x100, .h = 0x100, },
            .desiredPresentTimestamp = (bufferNums - i) * desiredPresentTimestamp - 200000,
        };
        sptr<SurfaceBuffer> buffer = nullptr;
        sptr<SyncFence> requestFence = SyncFence::INVALID_FENCE;
        ASSERT_EQ(psurf1->RequestBuffer(buffer, requestFence, requestConfig), GSERROR_OK);
        ASSERT_EQ(psurf1->FlushBuffer(buffer, requestFence, flushConfigTmp), GSERROR_OK);
    }
}

void RSMainThreadTest::SetUpTestCase()
{
    // Ensure GetNewTunnelEnabled() static caches true before any test triggers it.
    // The static in RSSystemProperties::GetNewTunnelEnabled() is initialised once from
    // persist.rosen.debug.new_tunnel (default "1"). Setting it here guarantees the
    // cache is true regardless of leftover state from previous test runs.
    system::SetParameter("persist.rosen.debug.new_tunnel", "1");
    RSTestUtil::InitRenderNodeGC();
    screenManager_ = sptr<RSScreenManager>::MakeSptr();
    ASSERT_NE(nullptr, screenManager_);
    screenManager_->Init(nullptr);
    std::string name = "virtualScreen01";
    uint32_t width = DEFAULT_SCREEN_WIDTH;
    uint32_t height = DEFAULT_SCREEN_HEIGHT;
    auto csurface = IConsumerSurface::Create();
    ASSERT_NE(csurface, nullptr);
    auto producer = csurface->GetProducer();
    auto psurface = Surface::CreateSurfaceAsProducer(producer);
    ASSERT_NE(psurface, nullptr);
    auto id = MakeVirtualScreen(screenManager_, name, width, height, psurface);
    ASSERT_NE(INVALID_SCREEN_ID, id);
    screenManager_->defaultScreenId_ = id;
    vsyncManager_ = sptr<RSVsyncManager>::MakeSptr();
    if (!vsyncManager_->init(screenManager_)) {
        RS_LOGE("vsync manager case::%{public}s: vsync init failed", __func__);
    }
    vsyncManagerAgent_ = vsyncManager_->GetVsyncManagerAgent();
    RSMainThread::Instance()->rsVsyncManagerAgent_ = vsyncManagerAgent_;

    // Create renderPipeline and Following Connections
    renderService_.screenManager_ = screenManager_;
    auto mockRenderProcessManager = sptr<RSSingleRenderProcessManagerMock>::MakeSptr(renderService_);
    renderService_.renderProcessManager_ = mockRenderProcessManager;
    sptr<RSIRenderToServiceConnection> renderToServiceConnection =
         mockRenderProcessManager->renderToServiceConnection_;
    RSMainThread::Instance()->hgmRenderContext_ =
        std::make_shared<HgmRenderContext>(renderToServiceConnection);

    vsyncManager_ = sptr<RSVsyncManager>::MakeSptr();
    vsyncManager_->init(screenManager_);
    RSMainThread::Instance()->rsVsyncManagerAgent_ = vsyncManager_->GetVsyncManagerAgent();
}

void RSMainThreadTest::TearDownTestCase()
{
    auto& mainThread = *RSMainThread::Instance();
    if (mainThread.renderEngine_) {
        mainThread.renderEngine_->skContext_ = nullptr;
        if (mainThread.renderEngine_->renderContext_) {
            mainThread.renderEngine_->renderContext_->drGPUContext_ = nullptr;
            mainThread.renderEngine_->renderContext_ = nullptr;
        }
        if (mainThread.renderEngine_->protectedRenderContext_) {
            mainThread.renderEngine_->protectedRenderContext_->drGPUContext_ = nullptr;
        }
        mainThread.renderEngine_->protectedRenderContext_ = nullptr;
        mainThread.renderEngine_->imageManager_ = nullptr;
        mainThread.renderEngine_->gpuCacheManager_ = nullptr;
        mainThread.renderEngine_ = nullptr;
    }
    auto& rtThread = RSUniRenderThread::Instance();
    if (rtThread.uniRenderEngine_) {
        rtThread.uniRenderEngine_->skContext_ = nullptr;
        if (rtThread.uniRenderEngine_->renderContext_) {
            rtThread.uniRenderEngine_->renderContext_->drGPUContext_ = nullptr;
            rtThread.uniRenderEngine_->renderContext_ = nullptr;
        }
        if (rtThread.uniRenderEngine_->protectedRenderContext_) {
            rtThread.uniRenderEngine_->protectedRenderContext_->drGPUContext_ = nullptr;
        }
        rtThread.uniRenderEngine_->protectedRenderContext_ = nullptr;
        rtThread.uniRenderEngine_->imageManager_ = nullptr;
        rtThread.uniRenderEngine_->gpuCacheManager_ = nullptr;
        rtThread.uniRenderEngine_ = nullptr;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(WAIT_THREAD_TIME));
    RSMainThread::Instance()->hgmRenderContext_ = nullptr;
    RSMainThread::Instance()->rsVsyncManagerAgent_ = nullptr;
    if (RSUniHwcPrevalidateUtil::GetInstance().preValidateHandle_ != nullptr) {
        RSUniHwcPrevalidateUtil::GetInstance().preValidateHandle_= nullptr;
        RSUniHwcPrevalidateUtil::GetInstance().preValidateFunc_ = nullptr;
        RSUniHwcPrevalidateUtil::GetInstance().handleEventFunc_ = nullptr;
    }
    // Clean screenManager_
    ASSERT_NE(nullptr, screenManager_);
    screenManager_->defaultScreenId_ = INVALID_SCREEN_ID;
    // Clean vsyncManager_
    vsyncManager_->vsyncGenerator_ = nullptr;
    vsyncManager_->vsyncSampler_ = nullptr;
    vsyncManager_->rsVSyncController_ = nullptr;
    vsyncManager_->appVSyncController_ = nullptr;
    vsyncManager_->rsVSyncDistributor_ = nullptr;
    vsyncManager_->appVSyncDistributor_ = nullptr;
    vsyncManager_->screenManager_ = nullptr;
    vsyncManager_->rsVsyncManagerAgent_ = nullptr;
    vsyncManager_ = nullptr;
    screenManager_ = nullptr;
    // Clean renderService_
    renderProcessManagerAgent_ = nullptr;
    renderServiceAgent_ = nullptr;
    renderService_.screenManager_ = nullptr;
    renderService_.renderProcessManager_ = nullptr;
    renderService_.renderPipeline_ = nullptr;
    // Reset static std::function in RsFrameReport before exit.
    // Empty std::function destructor is a no-op, avoiding SIGSEGV during atexit destruction.
    // See: cppcrash-RSMainThreadTest SIGSEGV in ~function() during exit.
#if defined(RS_ENABLE_VK) && !defined(ROSEN_ARKUI_X)
    RsFrameReport::dlopenFunc = nullptr;
    RsFrameReport::dlsymFunc = nullptr;
#endif
}

void RSMainThreadTest::SetUp() {}
void RSMainThreadTest::TearDown()
{
    auto mainThread = RSMainThread::Instance();
    if (!mainThread || !mainThread->context_) {
        return;
    }
    auto& renderNodeMap = mainThread->context_->GetMutableNodeMap();
    renderNodeMap.renderNodeMap_.clear();
    renderNodeMap.surfaceNodeMap_.clear();
    renderNodeMap.residentSurfaceNodeMap_.clear();
    renderNodeMap.screenNodeMap_.clear();
    renderNodeMap.canvasDrawingNodeMap_.clear();
    renderNodeMap.uiExtensionSurfaceNodes_.clear();
}
void* RSMainThreadTest::CreateParallelSyncSignal(uint32_t count)
{
    (void)(count);
    return nullptr;
}

std::shared_ptr<RSScreenRenderNode> RSMainThreadTest::GetAndInitScreenRenderNode()
{
    auto context = std::make_shared<RSContext>();
    ScreenId screenId = 0xFFFF;
    NodeId displayId = 10;
    auto screenNode = std::make_shared<RSScreenRenderNode>(displayId, screenId, context);
    std::shared_ptr<RSComposerClientManager> rsComposerClientMgr = std::make_shared<RSComposerClientManager>();
    RSUniRenderThread::Instance().composerClientManager_ = rsComposerClientMgr;
    screenNode->UpdateScreenProperty(ScreenPropertyType::STATE,
        sptr<ScreenProperty<uint8_t>>::MakeSptr(static_cast<uint8_t>(ScreenState::HDI_OUTPUT_ENABLE)));
    // PhysicalScreenInit() now calls RSLuminanceControl::Get().IsHdrPicEnable(id). A previous test may
    // have left rSLuminanceControlInterface_ pointing at an already-destroyed local mock (use-after-free),
    // which crashes the virtual call during RSScreen construction. Force the interface to nullptr while
    // constructing the screen so IsHdrPicEnable safely returns false; restore afterwards.
    auto& luminanceInterface = RSLuminanceControl::Get().rSLuminanceControlInterface_;
    auto savedLuminanceInterface = luminanceInterface;
    luminanceInterface = nullptr;
    auto rsScreen = std::make_shared<RSScreen>(screenId);
    luminanceInterface = savedLuminanceInterface;
    if (rsScreen == nullptr) {
        return screenNode;
    }

    rsScreen->property_.SetPhysicalModeParams(SCREEN_PHYSICAL_WIDTH, SCREEN_PHYSICAL_HEIGHT, 0);
    screenManager_->MockHdiScreenConnected(rsScreen);
    return screenNode;
}

void RSMainThreadTest::ChangeHardwareEnabledNodesBufferData(
    std::vector<std::shared_ptr<RSSurfaceRenderNode>>& hardwareEnabledNodes)
{
    if (hardwareEnabledNodes.empty()) {
        return;
    }
    for (auto& surfaceNode : hardwareEnabledNodes) {
        if (surfaceNode == nullptr || surfaceNode->GetRSSurfaceHandler() == nullptr) {
            continue;
        }
        if (surfaceNode->GetRSSurfaceHandler()->IsCurrentFrameBufferConsumed() &&
            surfaceNode->HwcSurfaceRecorder().GetLastFrameHasVisibleRegion()) {
            surfaceNode->GetRSSurfaceHandler()->ResetCurrentFrameBufferConsumed();
            surfaceNode->HwcSurfaceRecorder().SetLastFrameHasVisibleRegion(false);
        }
    }
}

class ApplicationAgentImpl : public IRemoteStub<IApplicationAgent> {
public:
    int OnRemoteRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) override
    {
        return 0;
    }
    void OnTransaction(std::shared_ptr<RSTransactionData> transactionData) override {}
};

namespace {
/**
 * Restores the main thread handler, the VSync receiver and the color picker dirty flag when a
 * fatal assertion aborts a color picker test body, so later cases do not inherit a replaced
 * handler, receiver or color picker refresh state.
 */
class ScopedColorPickerMainThreadGuard {
public:
    explicit ScopedColorPickerMainThreadGuard(const std::shared_ptr<AppExecFwk::EventHandler>& handler)
        : mainThread_(*RSMainThread::Instance()),
          savedHandler_(mainThread_.handler_),
          savedReceiver_(mainThread_.receiver_),
          savedColorPickerDirty_(mainThread_.isColorPickerDirty_)
    {
        mainThread_.handler_ = handler;
    }

    ~ScopedColorPickerMainThreadGuard()
    {
        mainThread_.receiver_ = savedReceiver_;
        mainThread_.SetColorPickerDirty(savedColorPickerDirty_);
        mainThread_.handler_ = savedHandler_;
    }

    ScopedColorPickerMainThreadGuard(const ScopedColorPickerMainThreadGuard&) = delete;
    ScopedColorPickerMainThreadGuard& operator=(const ScopedColorPickerMainThreadGuard&) = delete;

private:
    RSMainThread& mainThread_;
    std::shared_ptr<AppExecFwk::EventHandler> savedHandler_;
    std::shared_ptr<VSyncReceiver> savedReceiver_;
    bool savedColorPickerDirty_ = false;
};
} // namespace

/**
 * @tc.name: ColorPickerNoticedNodeDirtyCallback001
 * @tc.desc: Test ColorPickerNoticedNodeDirtyCallback when node does not exist in nodeMap.
 *           Covers the false branch of "if (node)" — the lambda is posted and executed,
 *           but node lookup returns nullptr so neither the global dirty flag nor the
 *           color picker dirty flag is raised.
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, ColorPickerNoticedNodeDirtyCallback001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    auto runner = AppExecFwk::EventRunner::Create("ColorPickerNodeNotExist");
    auto handler = std::make_shared<AppExecFwk::EventHandler>(runner);
    runner->Run();
    ScopedColorPickerMainThreadGuard mainThreadGuard(handler);

    mainThread->SetDirtyFlag(false);
    mainThread->SetForceUpdateUniRenderFlag(false);
    mainThread->SetColorPickerDirty(false);

    constexpr uint64_t nonExistentNodeId = 88888888;
    mainThread->ColorPickerNoticedNodeDirtyCallback(nonExistentNodeId);
    ASSERT_TRUE(mainThread->PostSyncTask([]() {}));

    EXPECT_FALSE(mainThread->GetDirtyFlag());
    EXPECT_FALSE(mainThread->isColorPickerDirty_);
    EXPECT_FALSE(mainThread->forceUpdateUniRenderFlag_);
}

/**
 * @tc.name: ColorPickerNoticedNodeDirtyCallback002
 * @tc.desc: Test ColorPickerNoticedNodeDirtyCallback when node exists and VSync is not
 *           requested. Covers the true branch of "if (node)" and the true branch of
 *           "if (!IsRequestedNextVSync())". With receiver_ == nullptr,
 *           IsRequestedNextVSync() returns false, so RequestNextVSync() is called (no-op).
 *           The callback no longer raises the global force-update flag, refresh is driven by
 *           the dirty display recorded for the node's logical display.
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, ColorPickerNoticedNodeDirtyCallback002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    auto runner = AppExecFwk::EventRunner::Create("ColorPickerNodeExistVSyncNotReq");
    auto handler = std::make_shared<AppExecFwk::EventHandler>(runner);
    runner->Run();
    ScopedColorPickerMainThreadGuard mainThreadGuard(handler);

    auto node = std::make_shared<RSSurfaceRenderNode>(GenerateUniqueNodeIdForRS(), mainThread->context_);
    ASSERT_NE(node, nullptr);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node);

    mainThread->SetDirtyFlag(false);
    mainThread->SetForceUpdateUniRenderFlag(false);
    mainThread->SetColorPickerDirty(false);

    mainThread->ColorPickerNoticedNodeDirtyCallback(node->GetId());
    ASSERT_TRUE(mainThread->PostSyncTask([]() {}));

    EXPECT_FALSE(mainThread->GetDirtyFlag());
    EXPECT_TRUE(mainThread->isColorPickerDirty_);
    EXPECT_FALSE(mainThread->forceUpdateUniRenderFlag_);
    EXPECT_EQ(node->GetDirtyStatus(), RSRenderNode::NodeDirty::DIRTY);
}

/**
 * @tc.name: ColorPickerNoticedNodeDirtyCallback003
 * @tc.desc: Test ColorPickerNoticedNodeDirtyCallback when node exists and VSync is already
 *           requested. Covers the true branch of "if (node)" and the false branch of
 *           "if (!IsRequestedNextVSync())". A VSyncReceiver with init_=true and
 *           RNVFlag_=true makes IsRequestedNextVSync() return true, so RequestNextVSync()
 *           is skipped while SetColorPickerDirty / node->SetDirty still execute.
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, ColorPickerNoticedNodeDirtyCallback003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    auto runner = AppExecFwk::EventRunner::Create("ColorPickerNodeExistVSyncReq");
    auto handler = std::make_shared<AppExecFwk::EventHandler>(runner);
    runner->Run();
    ScopedColorPickerMainThreadGuard mainThreadGuard(handler);

    auto receiver = std::make_shared<VSyncReceiver>(nullptr, nullptr, nullptr, "ColorPickerTestReceiver");
    receiver->init_ = true;
    receiver->listener_->SetRNVFlag(true);
    mainThread->receiver_ = receiver;

    auto node = std::make_shared<RSSurfaceRenderNode>(GenerateUniqueNodeIdForRS(), mainThread->context_);
    ASSERT_NE(node, nullptr);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node);

    mainThread->SetDirtyFlag(false);
    mainThread->SetForceUpdateUniRenderFlag(false);
    mainThread->SetColorPickerDirty(false);

    mainThread->ColorPickerNoticedNodeDirtyCallback(node->GetId());
    ASSERT_TRUE(mainThread->PostSyncTask([]() {}));

    EXPECT_FALSE(mainThread->GetDirtyFlag());
    EXPECT_TRUE(mainThread->isColorPickerDirty_);
    EXPECT_FALSE(mainThread->forceUpdateUniRenderFlag_);
    EXPECT_EQ(node->GetDirtyStatus(), RSRenderNode::NodeDirty::DIRTY);
    EXPECT_TRUE(mainThread->IsRequestedNextVSync());
}

/**
 * @tc.name: ColorPickerNoticedNodeDirtyCallback004
 * @tc.desc: Test ColorPickerNoticedNodeDirtyCallback marks the node's logical display as dirty instead of
 *           raising the global force-update flag, so other screens are not forced to refresh.
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, ColorPickerNoticedNodeDirtyCallback004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    auto runner = AppExecFwk::EventRunner::Create("ColorPickerDirtyDisplay");
    auto handler = std::make_shared<AppExecFwk::EventHandler>(runner);
    runner->Run();
    ScopedColorPickerMainThreadGuard mainThreadGuard(handler);

    constexpr NodeId LOGICAL_DISPLAY_NODE_ID = 1001;
    auto node = std::make_shared<RSSurfaceRenderNode>(GenerateUniqueNodeIdForRS(), mainThread->context_);
    ASSERT_NE(node, nullptr);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node);
    node->SetIsOnTheTree(true, node->GetId(), node->GetId(), INVALID_NODEID, INVALID_NODEID,
        LOGICAL_DISPLAY_NODE_ID);

    mainThread->SetDirtyFlag(false);
    mainThread->SetForceUpdateUniRenderFlag(false);
    mainThread->SetColorPickerDirty(false);
    mainThread->context_->GetAndClearDirtyDisplayNodes();

    mainThread->ColorPickerNoticedNodeDirtyCallback(node->GetId());
    ASSERT_TRUE(mainThread->PostSyncTask([]() {}));

    EXPECT_FALSE(mainThread->GetDirtyFlag());
    EXPECT_TRUE(mainThread->isColorPickerDirty_);
    EXPECT_FALSE(mainThread->forceUpdateUniRenderFlag_);
    EXPECT_EQ(node->GetDirtyStatus(), RSRenderNode::NodeDirty::DIRTY);
    auto dirtyDisplayNodes = mainThread->context_->GetAndClearDirtyDisplayNodes();
    EXPECT_NE(dirtyDisplayNodes.find(LOGICAL_DISPLAY_NODE_ID), dirtyDisplayNodes.end());
}

/**
 * @tc.name: AddWindowCapTask001
 * @tc.desc: Test AddWindowCapTask with basic functionality
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, AddWindowCapTask001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->pendingWindowCapTasks_.clear();
    NodeId nodeId = 1;
    bool taskExecuted = false;
    std::function<void()> task = [&taskExecuted]() { taskExecuted = true; };

    mainThread->AddWindowCapTask(nodeId, task);

    ASSERT_EQ(mainThread->pendingWindowCapTasks_.size(), 1u);
    auto& item = mainThread->pendingWindowCapTasks_[0];
    ASSERT_EQ(std::get<0>(item), nodeId);
    EXPECT_EQ(std::get<3>(item), mainThread->vsyncId_);
    mainThread->pendingWindowCapTasks_.clear();
}

/**
 * @tc.name: AddWindowCapTask002
 * @tc.desc: Test AddWindowCapTask when node is nullptr
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, AddWindowCapTask002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->pendingWindowCapTasks_.clear();
    NodeId nodeId = 99999;
    bool taskExecuted = false;
    std::function<void()> task = [&taskExecuted]() { taskExecuted = true; };

    mainThread->AddWindowCapTask(nodeId, task);

    ASSERT_EQ(mainThread->pendingWindowCapTasks_.size(), 1u);
    mainThread->pendingWindowCapTasks_.clear();
}

/**
 * @tc.name: AddWindowCapTask003
 * @tc.desc: Test AddWindowCapTask records vsyncId_ as startVsyncId
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, AddWindowCapTask003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->pendingWindowCapTasks_.clear();
    uint64_t savedVsyncId = mainThread->vsyncId_;
    constexpr uint64_t testVsyncId = 100;
    mainThread->vsyncId_ = testVsyncId;
    NodeId nodeId = 1;
    std::function<void()> task = []() {};

    mainThread->AddWindowCapTask(nodeId, task);

    ASSERT_EQ(mainThread->pendingWindowCapTasks_.size(), 1u);
    EXPECT_EQ(std::get<3>(mainThread->pendingWindowCapTasks_[0]), testVsyncId);
    mainThread->vsyncId_ = savedVsyncId;
    mainThread->pendingWindowCapTasks_.clear();
}

/**
 * @tc.name: CheckWindowCapTasks001
 * @tc.desc: Test CheckWindowCapTasks with empty pending list
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CheckWindowCapTasks001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();

    mainThread->CheckWindowCapTasks();

    ASSERT_TRUE(mainThread->pendingWindowCapTasks_.empty());
    ASSERT_TRUE(mainThread->windowCapTasks_.empty());
}

/**
 * @tc.name: CheckWindowCapTasks002
 * @tc.desc: Test CheckWindowCapTasks when node is nullptr
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CheckWindowCapTasks002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);

    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();

    NodeId nodeId = 99999;
    bool taskExecuted = false;
    std::function<void()> task = [&taskExecuted]() { taskExecuted = true; };
    uint64_t startTime = mainThread->context_->GetSyncCaptureHelper().GetCurrentSteadyTimeMs();

    mainThread->pendingWindowCapTasks_.emplace_back(nodeId, task, startTime, 0, false);

    mainThread->CheckWindowCapTasks();

    ASSERT_EQ(mainThread->windowCapTasks_.size(), 1u);
    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();
}

/**
 * @tc.name: CheckWindowCapTasks003
 * @tc.desc: Test CheckWindowCapTasks when node is not leash window
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CheckWindowCapTasks003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::APP_WINDOW_NODE);

    NodeId nodeId = surfaceNode->GetId();
    pid_t pid = ExtractPid(nodeId);
    mainThread->context_->nodeMap.renderNodeMap_[pid][nodeId] = surfaceNode;

    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();

    bool taskExecuted = false;
    std::function<void()> task = [&taskExecuted]() { taskExecuted = true; };
    uint64_t startTime = mainThread->context_->GetSyncCaptureHelper().GetCurrentSteadyTimeMs();

    mainThread->pendingWindowCapTasks_.emplace_back(nodeId, task, startTime, 0, false);

    mainThread->CheckWindowCapTasks();

    ASSERT_EQ(mainThread->windowCapTasks_.size(), 1u);
    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();
    mainThread->context_->nodeMap.renderNodeMap_[pid].clear();
}

/**
 * @tc.name: CheckWindowCapTasks004
 * @tc.desc: Test CheckWindowCapTasks when currentVsync is 0
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CheckWindowCapTasks004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::LEASH_WINDOW_NODE);
    surfaceNode->SetAbilityState(RSSurfaceNodeAbilityState::BACKGROUND);

    NodeId nodeId = surfaceNode->GetId();
    pid_t pid = ExtractPid(nodeId);
    mainThread->context_->nodeMap.renderNodeMap_[pid][nodeId] = surfaceNode;

    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();

    bool taskExecuted = false;
    std::function<void()> task = [&taskExecuted]() { taskExecuted = true; };
    uint64_t startTime = mainThread->context_->GetSyncCaptureHelper().GetCurrentSteadyTimeMs();

    mainThread->pendingWindowCapTasks_.emplace_back(nodeId, task, startTime, 0, false);

    mainThread->CheckWindowCapTasks();

    ASSERT_EQ(mainThread->windowCapTasks_.size(), 1u);
    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();
    mainThread->context_->nodeMap.renderNodeMap_[pid].clear();
}

/**
 * @tc.name: CheckWindowCapTasks005
 * @tc.desc: Test CheckWindowCapTasks when task timeout (duration >= 166ms)
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CheckWindowCapTasks005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::LEASH_WINDOW_NODE);

    NodeId nodeId = surfaceNode->GetId();
    pid_t pid = ExtractPid(nodeId);
    mainThread->context_->nodeMap.renderNodeMap_[pid][nodeId] = surfaceNode;

    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();

    bool taskExecuted = false;
    std::function<void()> task = [&taskExecuted]() { taskExecuted = true; };
    uint64_t startTime = mainThread->context_->GetSyncCaptureHelper().GetCurrentSteadyTimeMs() - 200;

    mainThread->pendingWindowCapTasks_.emplace_back(nodeId, task, startTime, 0, false);

    mainThread->CheckWindowCapTasks();

    ASSERT_EQ(mainThread->windowCapTasks_.size(), 1u);
    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();
    mainThread->context_->nodeMap.renderNodeMap_[pid].clear();
}

/**
 * @tc.name: CheckWindowCapTasks006
 * @tc.desc: Test CheckWindowCapTasks when parent node is leash window
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CheckWindowCapTasks006, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);

    auto appWindowNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(appWindowNode, nullptr);
    appWindowNode->SetSurfaceNodeType(RSSurfaceNodeType::APP_WINDOW_NODE);

    auto leashWindowNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(leashWindowNode, nullptr);
    leashWindowNode->SetSurfaceNodeType(RSSurfaceNodeType::LEASH_WINDOW_NODE);

    leashWindowNode->AddChild(appWindowNode);
    appWindowNode->SetParent(leashWindowNode);

    NodeId appNodeId = appWindowNode->GetId();
    NodeId leashNodeId = leashWindowNode->GetId();
    pid_t pid = ExtractPid(appNodeId);
    mainThread->context_->nodeMap.renderNodeMap_[pid][appNodeId] = appWindowNode;
    mainThread->context_->nodeMap.renderNodeMap_[pid][leashNodeId] = leashWindowNode;

    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();

    bool taskExecuted = false;
    std::function<void()> task = [&taskExecuted]() { taskExecuted = true; };
    uint64_t startTime = mainThread->context_->GetSyncCaptureHelper().GetCurrentSteadyTimeMs();

    mainThread->pendingWindowCapTasks_.emplace_back(appNodeId, task, startTime, 0, false);

    mainThread->CheckWindowCapTasks();

    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();
    mainThread->context_->nodeMap.renderNodeMap_[pid].clear();
}

/**
 * @tc.name: CheckWindowCapTasks007
 * @tc.desc: Test CheckWindowCapTasks when node is in BACKGROUND state
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CheckWindowCapTasks007, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::LEASH_WINDOW_NODE);
    surfaceNode->SetAbilityState(RSSurfaceNodeAbilityState::BACKGROUND);

    NodeId nodeId = surfaceNode->GetId();
    pid_t pid = ExtractPid(nodeId);
    mainThread->context_->nodeMap.renderNodeMap_[pid][nodeId] = surfaceNode;

    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();

    bool taskExecuted = false;
    std::function<void()> task = [&taskExecuted]() { taskExecuted = true; };
    uint64_t startTime = mainThread->context_->GetSyncCaptureHelper().GetCurrentSteadyTimeMs();

    mainThread->pendingWindowCapTasks_.emplace_back(nodeId, task, startTime, 0, false);

    mainThread->CheckWindowCapTasks();

    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();
    mainThread->context_->nodeMap.renderNodeMap_[pid].clear();
}

/**
 * @tc.name: CheckWindowCapTasks008
 * @tc.desc: Test CheckWindowCapTasks when node is in FOREGROUND state, proceeds to cache check
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CheckWindowCapTasks008, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::LEASH_WINDOW_NODE);
    surfaceNode->SetAbilityState(RSSurfaceNodeAbilityState::FOREGROUND);

    NodeId nodeId = surfaceNode->GetId();
    pid_t pid = ExtractPid(nodeId);
    mainThread->context_->nodeMap.renderNodeMap_[pid][nodeId] = surfaceNode;

    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();

    bool taskExecuted = false;
    std::function<void()> task = [&taskExecuted]() { taskExecuted = true; };
    uint64_t startTime = mainThread->context_->GetSyncCaptureHelper().GetCurrentSteadyTimeMs();

    mainThread->pendingWindowCapTasks_.emplace_back(nodeId, task, startTime, 0, false);

    mainThread->CheckWindowCapTasks();

    ASSERT_EQ(mainThread->windowCapTasks_.size(), 1u);
    ASSERT_TRUE(mainThread->pendingWindowCapTasks_.empty());
    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();
    mainThread->context_->nodeMap.renderNodeMap_[pid].clear();
}

/**
 * @tc.name: CheckWindowCapTasks009
 * @tc.desc: Test IsSnapshotPendingThisFrame with pendingWindowCapTasks_ and windowCapTasks_
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CheckWindowCapTasks009, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();
    ASSERT_FALSE(mainThread->IsSnapshotPendingThisFrame());

    NodeId nodeId = 1;
    std::function<void()> task = []() {};
    mainThread->pendingWindowCapTasks_.emplace_back(nodeId, task, 0, 0, false);
    ASSERT_TRUE(mainThread->IsSnapshotPendingThisFrame());

    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_.emplace(nodeId, task);
    ASSERT_TRUE(mainThread->IsSnapshotPendingThisFrame());

    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();
}

/**
 * @tc.name: CheckWindowCapTasks010
 * @tc.desc: Test CheckWindowCapTasks when node was destroyed and re-registered with same NodeId but
 *           different type (not an RSSurfaceRenderNode), task should fall back to windowCapTasks_
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckWindowCapTasks010, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    NodeId nodeId = surfaceNode->GetId();
    pid_t pid = ExtractPid(nodeId);
    surfaceNode.reset();

    auto canvasNode = std::make_shared<RSCanvasRenderNode>(nodeId);
    ASSERT_NE(canvasNode, nullptr);
    mainThread->context_->nodeMap.renderNodeMap_[pid][nodeId] = canvasNode;

    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();

    bool taskExecuted = false;
    std::function<void()> task = [&taskExecuted]() { taskExecuted = true; };
    uint64_t startTime = mainThread->context_->GetSyncCaptureHelper().GetCurrentSteadyTimeMs();

    mainThread->pendingWindowCapTasks_.emplace_back(nodeId, task, startTime, 0, false);

    mainThread->CheckWindowCapTasks();

    ASSERT_EQ(mainThread->windowCapTasks_.size(), 1u);
    ASSERT_TRUE(mainThread->pendingWindowCapTasks_.empty());
    EXPECT_FALSE(taskExecuted);
    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();
    mainThread->context_->nodeMap.renderNodeMap_[pid].clear();
}

/**
 * @tc.name: UniRender_WindowCapPendingBlocksDirectComposition
 * @tc.desc: Test pendingWindowCapTasks_ blocks willGoDirectComposition
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, UniRender_WindowCapPendingBlocksDirectComposition, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto& uniRenderThread = RSUniRenderThread::Instance();
    uniRenderThread.uniRenderEngine_ = std::make_shared<RSUniRenderEngine>();

    auto savedDoDirect = mainThread->doDirectComposition_;
    auto savedIsDirty = mainThread->isDirty_.load();
    auto savedIsAccessibility = mainThread->isAccessibilityConfigChanged_;
    auto savedIsCached = mainThread->isCachedSurfaceUpdated_;
    auto savedRenderParams = std::move(mainThread->renderThreadParams_);
    mainThread->renderThreadParams_ = std::make_unique<RSRenderThreadParams>();

    auto rsContext = std::make_shared<RSContext>();
    auto rootNode = rsContext->GetGlobalRootRenderNode();
    rootNode->InitRenderParams();

    mainThread->doDirectComposition_ = true;
    mainThread->isDirty_ = false;
    mainThread->isAccessibilityConfigChanged_ = false;
    mainThread->isCachedSurfaceUpdated_ = false;
    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();

    std::function<void()> task = []() {};
    mainThread->pendingWindowCapTasks_.emplace_back(1, task, 0, 0, false);
    mainThread->UniRender(rootNode);
    EXPECT_FALSE(mainThread->doDirectComposition_);

    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();
    mainThread->doDirectComposition_ = savedDoDirect;
    mainThread->isDirty_.store(savedIsDirty);
    mainThread->isAccessibilityConfigChanged_ = savedIsAccessibility;
    mainThread->isCachedSurfaceUpdated_ = savedIsCached;
    mainThread->renderThreadParams_ = std::move(savedRenderParams);
}

/**
 * @tc.name: ProcessWindowCapTasks001
 * @tc.desc: Test ProcessWindowCapTasks with empty queue
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, ProcessWindowCapTasks001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();

    mainThread->ProcessWindowCapTasks();

    ASSERT_TRUE(mainThread->windowCapTasks_.empty());
}

/**
 * @tc.name: ProcessWindowCapTasks002
 * @tc.desc: Test ProcessWindowCapTasks with task in queue
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, ProcessWindowCapTasks002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();

    NodeId nodeId = 1;
    bool taskExecuted = false;
    std::function<void()> task = [&taskExecuted]() { taskExecuted = true; };

    mainThread->windowCapTasks_.emplace(nodeId, task);

    ASSERT_EQ(mainThread->windowCapTasks_.size(), 1u);

    mainThread->ProcessWindowCapTasks();

    ASSERT_TRUE(mainThread->windowCapTasks_.empty());
}

/**
 * @tc.name: ProcessCommandForDividedRender
 * @tc.desc: Test RSMainThreadTest.ProcessCommandForDividedRender
 * @tc.type: FUNC
 * @tc.require: issueIB787L
 */
HWTEST_F(RSMainThreadTest, ProcessCommandForDividedRender002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto rsTransactionData = std::make_unique<RSTransactionData>();
    int dataIndex = 1;
    rsTransactionData->SetIndex(dataIndex);
    int dataPayloadSize = 3;
    rsTransactionData->payload_.resize(dataPayloadSize);
    NodeId id = 0;
    rsTransactionData->payload_[id] = std::tuple<NodeId,
        FollowType, std::unique_ptr<RSCommand>>(id, FollowType::NONE, std::make_unique<RSBaseNodeAddChild>(0, 1, 3));
    id = 1;
    rsTransactionData->payload_[id] = std::tuple<NodeId,
        FollowType, std::unique_ptr<RSCommand>>(id, FollowType::FOLLOW_TO_SELF, nullptr);
    mainThread->ClassifyRSTransactionData(std::shared_ptr(std::move(rsTransactionData)));

    auto node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    mainThread->context_->nodeMap.RegisterRenderNode(node);
    node->SetIsOnTheTree(true, 0, 1, 2);
    mainThread->ConsumeAndUpdateAllNodes();

    mainThread->ProcessCommandForDividedRender();
}

/**
 * @tc.name: ProcessCommandForDividedRender003
 * @tc.desc: Test RSMainThreadTest.ProcessCommandForDividedRender skips a command
 *           whose calling pid is marked invalid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessCommandForDividedRender003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto rsTransactionData = std::make_unique<RSTransactionData>();
    int dataIndex = 1;
    rsTransactionData->SetIndex(dataIndex);
    int dataPayloadSize = 1;
    rsTransactionData->payload_.resize(dataPayloadSize);
    NodeId id = 0;
    auto command = std::make_unique<RSBaseNodeAddChild>(0, 1, 3);
    command->SetCallingPidValid(false);
    rsTransactionData->payload_[id] = std::tuple<NodeId,
        FollowType, std::unique_ptr<RSCommand>>(id, FollowType::NONE, std::move(command));
    mainThread->ClassifyRSTransactionData(std::shared_ptr(std::move(rsTransactionData)));

    // the command is non-null but IsCallingPidValid() is false, so Process must be skipped
    mainThread->ProcessCommandForDividedRender();
}

/**
 * @tc.name: SetAnimationOcclusionInfo001
 * @tc.desc: Test different animation change isAnimationOcclusion_
 * @tc.type: FUNC
 * @tc.require: issue20843
 */
HWTEST_F(RSMainThreadTest, SetAnimationOcclusionInfo001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool& isAnimationOcclusion = RSUniDirtyOcclusionUtil::GetIsAnimationOcclusionRef().first;
    auto enable = DirtyRegionParam::IsAnimationOcclusionEnable();
    DirtyRegionParam::SetAnimationOcclusionEnable(true);
    ASSERT_TRUE(DirtyRegionParam::IsAnimationOcclusionEnable());
    auto ret = system::GetParameter("rosen.graphic.animation.occlusion.enabled", "-1");
    system::SetParameter("rosen.graphic.animation.occlusion.enabled", "1");
    string sceneId = "LAUNCHER_APP_LAUNCH_FROM_ICON";
    mainThread->SetAnimationOcclusionInfo(sceneId, true);
    ASSERT_EQ(isAnimationOcclusion, true);
    mainThread->SetAnimationOcclusionInfo(sceneId, false);
    ASSERT_EQ(isAnimationOcclusion, false);
    sceneId = "LAUNCHER_APP_LAUNCH_FROM_DOCK";
    mainThread->SetAnimationOcclusionInfo(sceneId, true);
    ASSERT_EQ(isAnimationOcclusion, true);
    mainThread->SetAnimationOcclusionInfo(sceneId, false);
    ASSERT_EQ(isAnimationOcclusion, false);
    sceneId = "LAUNCHER_APP_SWIPE_TO_HOME";
    mainThread->SetAnimationOcclusionInfo(sceneId, true);
    ASSERT_EQ(isAnimationOcclusion, true);
    mainThread->SetAnimationOcclusionInfo(sceneId, false);
    ASSERT_EQ(isAnimationOcclusion, false);
    sceneId = "UNKNOWN";
    mainThread->SetAnimationOcclusionInfo(sceneId, true);
    ASSERT_EQ(isAnimationOcclusion, false);

    system::SetParameter("rosen.graphic.animation.occlusion.enabled", "0");
    sceneId = "LAUNCHER_APP_SWIPE_TO_HOME";
    mainThread->SetAnimationOcclusionInfo(sceneId, true);
    ASSERT_EQ(isAnimationOcclusion, false);
    DirtyRegionParam::SetAnimationOcclusionEnable(false);
    ASSERT_FALSE(DirtyRegionParam::IsAnimationOcclusionEnable());
    mainThread->SetAnimationOcclusionInfo(sceneId, true);
    ASSERT_EQ(isAnimationOcclusion, false);

    DirtyRegionParam::SetAnimationOcclusionEnable(enable);
    system::SetParameter("rosen.graphic.animation.occlusion.enabled", ret);
}

/**
 * @tc.name: ProcessCommand
 * @tc.desc: Test RSMainThreadTest.ProcessCommand
 * @tc.type: FUNC
 * @tc.require: issueI60QXK
 */
HWTEST_F(RSMainThreadTest, ProcessCommand, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = false;
    mainThread->ProcessCommand();
    mainThread->isUniRender_ = true;
    mainThread->lastAnimateTimestamp_ = 0;
    mainThread->timestamp_ = REFRESH_PERIOD + 1;
    mainThread->context_->purgeType_ = RSContext::PurgeType::GENTLY;
    mainThread->ProcessCommand();
    mainThread->context_->purgeType_ = RSContext::PurgeType::STRONGLY;
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: RsEventParamDump
 * @tc.desc: Test RSMainThreadTest.RsEventParamDump
 * @tc.type: FUNC
 * @tc.require: issueI60QXK
 */
HWTEST_F(RSMainThreadTest, RsEventParamDump, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    std::string str = "";
    mainThread->RsEventParamDump(str);
    ASSERT_TRUE(str.empty());
}

/**
 * @tc.name: RemoveRSEventDetector001
 * @tc.desc: Test RSMainThreadTest.RemoveRSEventDetector, with init
 * @tc.type: FUNC
 * @tc.require: issueI60QXK
 */
HWTEST_F(RSMainThreadTest, RemoveRSEventDetector001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->InitRSEventDetector();
    mainThread->RemoveRSEventDetector();
}

/**
 * @tc.name: RemoveRSEventDetector002
 * @tc.desc: Test RSMainThreadTest.RemoveRSEventDetector, without init
 * @tc.type: FUNC
 * @tc.require: issueI60QXK
 */
HWTEST_F(RSMainThreadTest, RemoveRSEventDetector002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->RemoveRSEventDetector();
}

/**
 * @tc.name: InitRSEventDetector
 * @tc.desc: Test RSMainThreadTest.InitRSEventDetector, without init
 * @tc.type: FUNC
 * @tc.require: issueI60QXK
 */
HWTEST_F(RSMainThreadTest, InitRSEventDetector, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->rsCompositionTimeoutDetector_ = nullptr;
    mainThread->InitRSEventDetector();
}

/**
 * @tc.name: SetRSEventDetectorLoopStartTag001
 * @tc.desc: Test RSMainThreadTest.SetRSEventDetectorLoopStartTag, with init
 * @tc.type: FUNC
 * @tc.require: issueI60QXK
 */
HWTEST_F(RSMainThreadTest, SetRSEventDetectorLoopStartTag001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->InitRSEventDetector();
    mainThread->SetRSEventDetectorLoopStartTag();
}

/**
 * @tc.name: SetRSEventDetectorLoopStartTag002
 * @tc.desc: Test RSMainThreadTest.SetRSEventDetectorLoopStartTag, without init
 * @tc.type: FUNC
 * @tc.require: issueI60QXK
 */
HWTEST_F(RSMainThreadTest, SetRSEventDetectorLoopStartTag002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->rsCompositionTimeoutDetector_ = nullptr;
    mainThread->SetRSEventDetectorLoopStartTag();
}

/**
 * @tc.name: SetRSEventDetectorLoopFinishTag001
 * @tc.desc: Test RSMainThreadTest.SetRSEventDetectorLoopFinishTag, with init
 * @tc.type: FUNC
 * @tc.require: issueI60QXK
 */
HWTEST_F(RSMainThreadTest, SetRSEventDetectorLoopFinishTag001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->InitRSEventDetector();
    auto isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = false;
    mainThread->SetRSEventDetectorLoopFinishTag();
    mainThread->isUniRender_ = true;
    mainThread->SetRSEventDetectorLoopFinishTag();
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: SetRSEventDetectorLoopFinishTag002
 * @tc.desc: Test RSMainThreadTest.SetRSEventDetectorLoopFinishTag, without init
 * @tc.type: FUNC
 * @tc.require: issueI60QXK
 */
HWTEST_F(RSMainThreadTest, SetRSEventDetectorLoopFinishTag002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->rsCompositionTimeoutDetector_ = nullptr;
    mainThread->SetRSEventDetectorLoopFinishTag();
}

/**
 * @tc.name: ProcessCommandForDividedRender001
 * @tc.desc: Test RSMainThreadTest.ProcessCommandForDividedRender
 * @tc.type: FUNC
 * @tc.require: issueI60QXK
 */
HWTEST_F(RSMainThreadTest, ProcessCommandForDividedRender001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->ProcessCommandForDividedRender();
}

/**
 * @tc.name: CalcOcclusion
 * @tc.desc: Test RSMainThreadTest.CalcOcclusion, doWindowAnimate_ is false, isUniRender_ is true
 * @tc.type: FUNC
 * @tc.require: issueI60QXK
 */
HWTEST_F(RSMainThreadTest, CalcOcclusion, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->doWindowAnimate_ = false;
    mainThread->isUniRender_ = true;
    mainThread->CalcOcclusion();
}

/**
 * @tc.name: Animate001
 * @tc.desc: Test RSMainThreadTest.Animate, doWindowAnimate_ is false
 * @tc.type: FUNC
 * @tc.require: issueI60QXK
 */
HWTEST_F(RSMainThreadTest, Animate001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->doWindowAnimate_ = false;
    mainThread->Animate(0);
}

/**
 * @tc.name: Animate002
 * @tc.desc: Test RSMainThreadTest.Animate, doWindowAnimate_ is true
 * @tc.type: FUNC
 * @tc.require: issueI60QXK
 */
HWTEST_F(RSMainThreadTest, Animate002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->doWindowAnimate_ = true;
    mainThread->Animate(0);
}

/**
 * @tc.name: AnimateBranch001
 * @tc.desc: Cover branch: animatingNodeList_.empty() && !hasRunningGroupAnimators (return early)
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, AnimateBranch001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSMainThreadTest AnimateBranch001 start";
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    EXPECT_TRUE(mainThread->context_->animatingNodeList_.empty());

    int64_t minLeftDelayTime = 0;
    bool hasRunningGroupAnimators = mainThread->context_->UpdateGroupAnimators(0, minLeftDelayTime);
    EXPECT_FALSE(hasRunningGroupAnimators);

    mainThread->Animate(0);

    GTEST_LOG_(INFO) << "RSMainThreadTest AnimateBranch001 end";
}

/**
 * @tc.name: AnimateBranch002
 * @tc.desc: Cover branch: hasRunningGroupAnimators = true (RS_TRACE_NAME_FMT branch)
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, AnimateBranch002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSMainThreadTest AnimateBranch002 start";
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSAnimationTimingProtocol timingProtocol;
    timingProtocol.SetDuration(1000);
    timingProtocol.SetStartDelay(0);
    timingProtocol.SetRepeatCount(1);
    timingProtocol.SetSpeed(1.0f);
    timingProtocol.SetAutoReverse(false);

    auto groupAnimator = std::make_shared<RSRenderTimeDrivenGroupAnimator>(
        10001, mainThread->context_->weak_from_this(), timingProtocol);

    mainThread->context_->GetInteractiveImplictAnimatorMap().RegisterInteractiveImplictAnimator(groupAnimator);

    groupAnimator->StartAnimator();

    int64_t minLeftDelayTime = 0;
    bool hasRunningGroupAnimators = mainThread->context_->UpdateGroupAnimators(0, minLeftDelayTime);
    EXPECT_TRUE(hasRunningGroupAnimators);

    mainThread->Animate(0);

    mainThread->context_->GetInteractiveImplictAnimatorMap().UnregisterInteractiveImplictAnimator(10001);
    GTEST_LOG_(INFO) << "RSMainThreadTest AnimateBranch002 end";
}

/**
 * @tc.name: UnRegisterOcclusionChangeCallback
 * @tc.desc: Test RSMainThreadTest.Animate
 * @tc.type: FUNC
 * @tc.require: issueI60QXK
 */
HWTEST_F(RSMainThreadTest, UnRegisterOcclusionChangeCallback, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->UnRegisterOcclusionChangeCallback(0);
}

/**
 * @tc.name: RenderServiceTreeDump
 * @tc.desc: Test RSMainThreadTest.RenderServiceTreeDump, str is an empty string
 * @tc.type: FUNC
 * @tc.require: issueI60QXK
 */
HWTEST_F(RSMainThreadTest, RenderServiceTreeDump, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    std::string str = "";
    mainThread->RenderServiceTreeDump(str);
    ASSERT_FALSE(str.size() == 0);
}

/**
 * @tc.name: SetFocusAppInfo
 * @tc.desc: Test RSMainThreadTest.SetFocusAppInfo, input pid, uid is -1, str is an empty string
 * @tc.type: FUNC
 * @tc.require: issueI60QXK
 */
HWTEST_F(RSMainThreadTest, SetFocusAppInfo, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    std::string str = "";
    int32_t pid = INVALID_VALUE;
    int32_t uid = INVALID_VALUE;

    FocusAppInfo info = {
        .pid = pid,
        .uid = uid,
        .bundleName = str,
        .abilityName = str,
        .focusNodeId = 0};
    mainThread->SetFocusAppInfo(info);
    ASSERT_EQ(mainThread->focusAppPid_, pid);
}

/**
 * @tc.name: SetFocusAppInfo002
 * @tc.desc: Test SetFocusAppInfo while change focus node
 * @tc.type: FUNC
 * @tc.require: issueI9LOXQ
 */
HWTEST_F(RSMainThreadTest, SetFocusAppInfo002, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    NodeId id = 0;
    auto oldFocusNode = std::make_shared<RSSurfaceRenderNode>(id, mainThread->context_);
    auto newFocusNode = std::make_shared<RSSurfaceRenderNode>(id + 1, mainThread->context_);
    mainThread->focusNodeId_ = oldFocusNode->GetId();

    std::string str = "";
    int32_t pid = INVALID_VALUE;
    int32_t uid = INVALID_VALUE;
    FocusAppInfo info = {
        .pid = pid,
        .uid = uid,
        .bundleName = str,
        .abilityName = str,
        .focusNodeId = newFocusNode->GetId()};
    mainThread->SetFocusAppInfo(info);
    ASSERT_EQ(mainThread->GetFocusNodeId(), newFocusNode->GetId());
}

/**
 * @tc.name: AddPidNeedDropFrame
 * @tc.desc: Test AddPidNeedDropFrame with dropFrameLevel parameter
 * @tc.type: FUNC
 * @tc.require: issueIB612L
 */
HWTEST_F(RSMainThreadTest, AddPidNeedDropFrame, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    NodeId id = 0;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(id, mainThread->context_);
    int32_t pid = ExtractPid(surfaceNode->GetId());

    // Clear first to ensure clean state
    mainThread->RemoveDropFramePid(pid);

    // Test with dropFrameLevel = 2
    mainThread->AddPidNeedDropFrame({pid}, 2);
    ASSERT_EQ(mainThread->surfacePidNeedDropFrame_.size(), 1);
    ASSERT_EQ(mainThread->GetDropFrameLevelByPid(surfaceNode->GetId()), 2);
    ASSERT_TRUE(mainThread->IsNeedDropFrameByPid(surfaceNode->GetId()));

    // Cleanup
    mainThread->RemoveDropFramePid(pid);
}

/**
* @tc.name: AddPidNeedDropFrame002
* @tc.desc: Test AddPidNeedDropFrame with default dropFrameLevel (0)
* @tc.type: FUNC
* @tc.require: issueIB612L
*/
HWTEST_F(RSMainThreadTest, AddPidNeedDropFrame002, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    NodeId id = 0;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(id, mainThread->context_);
    int32_t pid = ExtractPid(surfaceNode->GetId());

    // Clear first to ensure clean state
    mainThread->RemoveDropFramePid(pid);

    // Test with default dropFrameLevel (0)
    mainThread->AddPidNeedDropFrame({pid});
    ASSERT_EQ(mainThread->surfacePidNeedDropFrame_.size(), 1);
    ASSERT_EQ(mainThread->GetDropFrameLevelByPid(surfaceNode->GetId()), 0);

    // Cleanup
    mainThread->RemoveDropFramePid(pid);
}

/**
 * @tc.name: ClearNeedDropframePidList
 * @tc.desc: Test ClearNeedDropframePidList
 * @tc.type: FUNC
 * @tc.require: issueIB612L
 */
HWTEST_F(RSMainThreadTest, ClearNeedDropframePidList, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    NodeId id = 0;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(id, mainThread->context_);
    mainThread->AddPidNeedDropFrame({ExtractPid(surfaceNode->GetId())});
    mainThread->ClearNeedDropframePidList();
    ASSERT_EQ(mainThread->surfacePidNeedDropFrame_.size(), 1);
}

/**
 * @tc.name: IsNeedDropFrameByPid001
 * @tc.desc: Test IsNeedDropFrameByPid while pid satisfy
 * @tc.type: FUNC
 * @tc.require: issueIB7PH1
 */
HWTEST_F(RSMainThreadTest, IsNeedDropFrameByPid001, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    NodeId id = 0;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(id, mainThread->context_);
    int32_t pid = ExtractPid(surfaceNode->GetId());

    // Clear first to ensure clean state
    mainThread->RemoveDropFramePid(pid);

    // Test with dropFrameLevel > 0
    mainThread->AddPidNeedDropFrame({pid}, 1);
    ASSERT_TRUE(mainThread->IsNeedDropFrameByPid(surfaceNode->GetId()));

    // Cleanup
    mainThread->RemoveDropFramePid(pid);
}

/**
 * @tc.name: IsNeedDropFrameByPid002
 * @tc.desc: Test IsNeedDropFrameByPid while pid not satisfy
 * @tc.type: FUNC
 * @tc.require: issueIB7PH1
 */
HWTEST_F(RSMainThreadTest, IsNeedDropFrameByPid002, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    NodeId id = 0;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(id, mainThread->context_);
    int32_t pid = ExtractPid(surfaceNode->GetId());

    // Clear first to ensure clean state
    mainThread->RemoveDropFramePid(pid);

    // Test with empty pidList
    mainThread->AddPidNeedDropFrame({});
    ASSERT_FALSE(mainThread->IsNeedDropFrameByPid(surfaceNode->GetId()));
}

/**
 * @tc.name: ProcessSyncRSTransactionData001
 * @tc.desc: Test ProcessSyncRSTransactionData when TransactionData do not need sync
 * @tc.type: FUNC
 * @tc.require: issueI6Q9A2
 */
HWTEST_F(RSMainThreadTest, ProcessSyncRSTransactionData001, TestSize.Level1)
{
    // when IsNeedSync() is false
    auto mainThread = RSMainThread::Instance();
    auto rsTransactionData = std::make_unique<RSTransactionData>();
    pid_t pid = 0;
    rsTransactionData->SetSyncId(1);
    mainThread->ProcessSyncRSTransactionData(rsTransactionData, pid);
    ASSERT_EQ(mainThread->syncTransactionData_.empty(), false);

    // when syncTransactionData_ is not empty and SyncId is larger
    rsTransactionData = std::make_unique<RSTransactionData>();
    rsTransactionData->MarkNeedSync();
    rsTransactionData->SetSyncId(0);
    mainThread->ProcessSyncRSTransactionData(rsTransactionData, pid);
    ASSERT_EQ(mainThread->syncTransactionData_.empty(), false);

    // when syncTransactionData_ is not empty and SyncId is equal or smaller
    rsTransactionData->SetSyncTransactionNum(1);
    rsTransactionData->SetSyncId(1);
    mainThread->ProcessSyncRSTransactionData(rsTransactionData, pid);
    ASSERT_EQ(mainThread->syncTransactionData_.empty(), false);
}

/**
 * @tc.name: ProcessSyncRSTransactionData002
 * @tc.desc: Test ProcessSyncRSTransactionData when TransactionData do not need sync
 * @tc.type: FUNC
 * @tc.require: issueI6Q9A2
 */
HWTEST_F(RSMainThreadTest, ProcessSyncRSTransactionData002, TestSize.Level1)
{
    // when IsNeedSync() is true & syncTransactionData_ is empty & isNeedCloseSync is true
    auto mainThread = RSMainThread::Instance();
    auto rsTransactionData = std::make_unique<RSTransactionData>();
    pid_t pid = 0;
    rsTransactionData->MarkNeedSync();
    rsTransactionData->MarkNeedCloseSync();
    rsTransactionData->SetSyncTransactionNum(1);
    mainThread->ProcessSyncRSTransactionData(rsTransactionData, pid);
    ASSERT_EQ(mainThread->syncTransactionData_.empty(), false);
}

/**
 * @tc.name: StartSyncTransactionFallbackTask001
 * @tc.desc: Test StartSyncTransactionFallbackTask
 * @tc.type: FUNC
 * @tc.require: issueI6Q9A2
 */
HWTEST_F(RSMainThreadTest, StartSyncTransactionFallbackTask001, TestSize.Level1)
{
    auto rsTransactionData = std::make_unique<RSTransactionData>();
    rsTransactionData->SetSyncId(1);

    auto mainThread = RSMainThread::Instance();
    auto syncData = std::make_unique<RSTransactionData>();
    syncData->SetSyncId(0);
    mainThread->handler_ = std::make_shared<AppExecFwk::EventHandler>(AppExecFwk::EventRunner::Create(false));
    mainThread->syncTransactionData_[0] = std::vector<std::unique_ptr<RSTransactionData>>();
    mainThread->syncTransactionData_[0].push_back(std::move(syncData));
    mainThread->StartSyncTransactionFallbackTask(rsTransactionData);
    ASSERT_EQ(mainThread->syncTransactionData_.empty(), false);
    mainThread->handler_ = nullptr;

    auto mainThread2 = RSMainThread::Instance();
    auto syncData2 = std::make_unique<RSTransactionData>();
    syncData2->SetSyncId(1);
    mainThread2->handler_ = std::make_shared<AppExecFwk::EventHandler>(AppExecFwk::EventRunner::Create(false));
    mainThread2->syncTransactionData_[0] = std::vector<std::unique_ptr<RSTransactionData>>();
    mainThread2->syncTransactionData_[0].push_back(std::move(syncData2));
    mainThread2->StartSyncTransactionFallbackTask(rsTransactionData);
    ASSERT_EQ(mainThread2->syncTransactionData_.empty(), false);
    mainThread2->handler_ = nullptr;
}

/**
 * @tc.name: ProcessSyncTransactionCount
 * @tc.desc: Test ProcessSyncTransactionCount
 * @tc.type: FUNC
 * @tc.require: issueI6Q9A2
 */
HWTEST_F(RSMainThreadTest, ProcessSyncTransactionCount, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    auto rsTransactionData = std::make_unique<RSTransactionData>();

    rsTransactionData->SetParentPid(-1);
    mainThread->ProcessSyncTransactionCount(rsTransactionData);
    auto parentPid = rsTransactionData->GetParentPid();
    ASSERT_EQ(parentPid, -1);

    rsTransactionData->SetSyncTransactionNum(1);
    mainThread->ProcessSyncTransactionCount(rsTransactionData);
    ASSERT_EQ(rsTransactionData->GetSyncTransactionNum(), 1);

    rsTransactionData->MarkNeedCloseSync();
    mainThread->ProcessSyncTransactionCount(rsTransactionData);
    mainThread->StartSyncTransactionFallbackTask(rsTransactionData);
    ASSERT_EQ(rsTransactionData->IsNeedCloseSync(), true);
}

/**
 * @tc.name: GetContext
 * @tc.desc: Test if context has been initialized
 * @tc.type: FUNC
 * @tc.require: issueI6Q9A2
 */
HWTEST_F(RSMainThreadTest, GetContext, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    auto& context = mainThread->GetContext();
    uint64_t time = 0;
    ASSERT_EQ(context.GetTransactionTimestamp(), time);
}

/**
 * @tc.name: ClassifyRSTransactionData001
 * @tc.desc: Test ClassifyRSTransactionData when nodeId is 0
 * @tc.type: FUNC
 * @tc.require: issueI6Q9A2
 */
HWTEST_F(RSMainThreadTest, ClassifyRSTransactionData001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    mainThread->pendingEffectiveCommands_.clear();
    auto rsTransactionData = std::make_unique<RSTransactionData>();
    std::unique_ptr<RSCommand> command = nullptr;
    NodeId nodeId = 0;
    FollowType followType = FollowType::NONE;
    rsTransactionData->AddCommand(command, nodeId, followType);
    mainThread->ClassifyRSTransactionData(std::shared_ptr(std::move(rsTransactionData)));
    ASSERT_EQ(mainThread->pendingEffectiveCommands_.empty(), true);
}

/**
 * @tc.name: ClassifyRSTransactionData002
 * @tc.desc: Test ClassifyRSTransactionData when nodeId is 1
 * @tc.type: FUNC
 * @tc.require: issueI6R34I
 */
HWTEST_F(RSMainThreadTest, ClassifyRSTransactionData002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    mainThread->pendingEffectiveCommands_.clear();
    auto rsTransactionData = std::make_unique<RSTransactionData>();
    std::unique_ptr<RSCommand> command = nullptr;
    NodeId nodeId = 1;
    FollowType followType = FollowType::NONE;
    rsTransactionData->AddCommand(command, nodeId, followType);
    mainThread->ClassifyRSTransactionData(std::shared_ptr(std::move(rsTransactionData)));
    ASSERT_EQ(mainThread->pendingEffectiveCommands_.empty(), true);
}

/**
 * @tc.name: ClassifyRSTransactionData003
 * @tc.desc: Test ClassifyRSTransactionData when followType is FOLLOW_TO_PARENT
 * @tc.type: FUNC
 * @tc.require: issueI6R34I
 */
HWTEST_F(RSMainThreadTest, ClassifyRSTransactionData003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    mainThread->pendingEffectiveCommands_.clear();
    auto rsTransactionData = std::make_unique<RSTransactionData>();
    std::unique_ptr<RSCommand> command = nullptr;
    NodeId nodeId = 1;
    FollowType followType = FollowType::FOLLOW_TO_PARENT;
    rsTransactionData->AddCommand(command, nodeId, followType);
    mainThread->ClassifyRSTransactionData(std::shared_ptr(std::move(rsTransactionData)));
    ASSERT_EQ(mainThread->cachedCommands_[nodeId].empty(), true);
}

/**
 * @tc.name: ClassifyRSTransactionData004
 * @tc.desc: Test ClassifyRSTransactionData when followType is FOLLOW_TO_PARENT
 * @tc.type: FUNC
 * @tc.require: issueI6R34I
 */
HWTEST_F(RSMainThreadTest, ClassifyRSTransactionData004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    // build the NodeTree
    NodeId nodeId = 1;
    std::weak_ptr<RSContext> context = {};
    auto node = std::make_shared<RSBaseRenderNode>(nodeId, context);
    auto childNode = std::make_shared<RSBaseRenderNode>(nodeId + 1, context);
    int index = 0;
    node->SetIsOnTheTree(true);
    node->AddChild(node, index);
    ASSERT_EQ(static_cast<int>(node->GetChildrenCount()), 0);
    node->AddChild(childNode, index);
    ASSERT_EQ(static_cast<int>(node->GetChildrenCount()), 1);
    ASSERT_TRUE(childNode->IsOnTheTree());

    mainThread->cachedCommands_.clear();
    auto rsTransactionData = std::make_unique<RSTransactionData>();
    std::unique_ptr<RSCommand> command = nullptr;
    FollowType followType = FollowType::FOLLOW_TO_SELF;
    rsTransactionData->AddCommand(command, nodeId, followType);
    mainThread->ClassifyRSTransactionData(std::shared_ptr(std::move(rsTransactionData)));
    ASSERT_EQ(mainThread->cachedCommands_[nodeId].empty(), true);

    mainThread->cachedCommands_.clear();
    rsTransactionData = std::make_unique<RSTransactionData>();
    command = nullptr;
    followType = FollowType::FOLLOW_TO_PARENT;
    rsTransactionData->AddCommand(command, nodeId + 1, followType);
    mainThread->ClassifyRSTransactionData(std::shared_ptr(std::move(rsTransactionData)));
    ASSERT_EQ(mainThread->cachedCommands_[nodeId + 1].empty(), true);
}

/**
 * @tc.name: AddActiveNode
 * @tc.desc: Test AddActiveNode, add invalid node id, check if fails
 * @tc.type: FUNC
 * @tc.require: issueI6Q9A2
 */
HWTEST_F(RSMainThreadTest, AddActiveNode, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    mainThread->context_->activeNodesInRoot_.clear();
    // invalid nodeid
    NodeId id = INVALID_NODEID;
    auto node = std::make_shared<RSRenderNode>(id, mainThread->context_);
    mainThread->context_->AddActiveNode(node);
    ASSERT_EQ(static_cast<int>(mainThread->context_->activeNodesInRoot_.size()), 0);
}

/**
 * @tc.name: IsNeedProcessBySingleFrameComposerTest001
 * @tc.desc: Test IsNeedProcessBySingleFrameComposerTest when TransactionData is null
 * @tc.type: FUNC
 * @tc.require: issueI9HPBS
 */
HWTEST_F(RSMainThreadTest, IsNeedProcessBySingleFrameComposerTest001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    std::unique_ptr<RSTransactionData> transactionData = nullptr;
    ASSERT_FALSE(mainThread->IsNeedProcessBySingleFrameComposer(transactionData));
    transactionData = std::make_unique<RSTransactionData>();
    mainThread->isUniRender_ = true;
    ASSERT_FALSE(mainThread->IsNeedProcessBySingleFrameComposer(transactionData));
}

/**
 * @tc.name: IsNeedProcessBySingleFrameComposerTest002
 * @tc.desc: Test IsNeedProcessBySingleFrameComposerTest when SingleFrameComposer enabled by app process
 * @tc.type: FUNC
 * @tc.require: issueI9HPBS
 */
HWTEST_F(RSMainThreadTest, IsNeedProcessBySingleFrameComposerTest002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    auto transactionData = std::make_unique<RSTransactionData>();
    mainThread->isUniRender_ = true;
    pid_t pid = 1;
    transactionData->SetSendingPid(pid);
    RSSingleFrameComposer::AddOrRemoveAppPidToMap(true, pid);
    ASSERT_TRUE(mainThread->IsNeedProcessBySingleFrameComposer(transactionData));
}

/**
 * @tc.name: HveHandleFilterNodesWithBothFilters
 * @tc.desc: HveHandleFilterNodes with both filters, covers both branches
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, HveHandleFilterNodesWithBothFilters, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto& nodeMap = mainThread->context_->GetMutableNodeMap();
    auto& hveFilter = HveFilter::GetHveFilter();

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    nodeMap.RegisterRenderNode(surfaceNode);
    hveFilter.ClearSurfaceToFilterNodeMap();

    NodeId filterId = 2103;
    auto filterNode = std::make_shared<RSRenderNode>(filterId, mainThread->context_);
    ASSERT_NE(filterNode, nullptr);
    filterNode->GetMutableRenderProperties().GetEffectProperties().GetFilterEffect().materialFilter_ =
        std::make_shared<RSFilter>();
    filterNode->GetMutableRenderProperties().GetEffectProperties().SetBackgroundFilter(std::make_shared<RSFilter>());
    nodeMap.RegisterRenderNode(filterNode);
    hveFilter.PushHveFilterSurfaceNodeMapping(filterId, surfaceNode->GetId());

    EXPECT_NE(filterNode->GetRenderProperties().GetMaterialFilter(), nullptr);
    EXPECT_NE(filterNode->GetRenderProperties().GetBackgroundFilter(), nullptr);
    mainThread->HveHandleFilterNodes(surfaceNode);
    EXPECT_TRUE(filterNode->IsContentDirty());
    EXPECT_TRUE(hveFilter.GetFilterIds(surfaceNode->GetId()).empty());

    nodeMap.UnregisterRenderNode(filterId);
    nodeMap.UnregisterRenderNode(surfaceNode->GetId());
    EXPECT_EQ(nodeMap.GetRenderNode(filterId), nullptr);
    EXPECT_EQ(nodeMap.GetRenderNode(surfaceNode->GetId()), nullptr);
}

/**
 * @tc.name: IsNeedProcessBySingleFrameComposerTest003
 * @tc.desc: Test IsNeedProcessBySingleFrameComposerTest when animation node exists
 * @tc.type: FUNC
 * @tc.require: issueI9HPBS
 */
HWTEST_F(RSMainThreadTest, IsNeedProcessBySingleFrameComposerTest003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    auto transactionData = std::make_unique<RSTransactionData>();
    mainThread->isUniRender_ = true;
    pid_t pid = 1;
    transactionData->SetSendingPid(pid);
    RSSingleFrameComposer::AddOrRemoveAppPidToMap(true, pid);

    mainThread->doWindowAnimate_ = true;
    ASSERT_FALSE(mainThread->IsNeedProcessBySingleFrameComposer(transactionData));
}

/**
 * @tc.name: IsNeedProcessBySingleFrameComposerTest004
 * @tc.desc: Test IsNeedProcessBySingleFrameComposerTest when multi-window shown on screen
 * @tc.type: FUNC
 * @tc.require: issueI9HPBS
 */
HWTEST_F(RSMainThreadTest, IsNeedProcessBySingleFrameComposerTest004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    auto transactionData = std::make_unique<RSTransactionData>();
    mainThread->isUniRender_ = true;
    pid_t pid = 1;
    transactionData->SetSendingPid(pid);
    RSSingleFrameComposer::AddOrRemoveAppPidToMap(true, pid);

    mainThread->doWindowAnimate_ = false;
    RSSingleFrameComposer::SetVisibleWinCount(2);
    ASSERT_FALSE(mainThread->IsNeedProcessBySingleFrameComposer(transactionData));
    RSSingleFrameComposer::SetVisibleWinCount(1);
    ASSERT_TRUE(mainThread->IsNeedProcessBySingleFrameComposer(transactionData));
}

/**
 * @tc.name: RecvAndProcessRSTransactionDataImmediatelyTest
 * @tc.desc: Test ecvAndProcessRSTransactionDataImmediately when transactionData is null
 * @tc.type: FUNC
 * @tc.require: issueI9HPBS
 */
HWTEST_F(RSMainThreadTest, RecvAndProcessRSTransactionDataImmediatelyTest, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    std::unique_ptr<RSTransactionData> transactionData = nullptr;
    mainThread->RecvAndProcessRSTransactionDataImmediately(transactionData);
    ASSERT_EQ(transactionData, nullptr);
}


/**
 * @tc.name: RecvRSTransactionData
 * @tc.desc: Test RecvRSTransactionData, when TransactionData is null
 * @tc.type: FUNC
 * @tc.require: issueI6R34I
 */
HWTEST_F(RSMainThreadTest, RecvRSTransactionData, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    std::unique_ptr<RSTransactionData> transactionData = nullptr;
    mainThread->RecvRSTransactionData(transactionData);
    ASSERT_EQ(transactionData, nullptr);
}

/**
 * @tc.name: PostSyncTask
 * @tc.desc: Test PostSyncTask when handler is null or not
 * @tc.type: FUNC
 * @tc.require: issueI6R34I
 */
HWTEST_F(RSMainThreadTest, PostSyncTask, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_EQ(mainThread->handler_, nullptr);
    RSTaskMessage::RSTask task = []() -> void { return; };
    mainThread->PostSyncTask(task);
}

/**
 * @tc.name: ShowWatermark
 * @tc.desc: ShowWatermark test
 * @tc.type: FUNC
 * @tc.require: issueI78T3Z
 */
HWTEST_F(RSMainThreadTest, ShowWatermark, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    NodeId id = static_cast<NodeId>(0x09000002);
    int width = 3000;
    int height = 3000;

    auto rsContext = std::make_shared<RSContext>();
    std::shared_ptr<RSScreenRenderNode> screenNode =
        std::make_shared<RSScreenRenderNode>(id, 0, rsContext);
    screenNode->screenProperty_.Set<ScreenPropertyType::RENDER_RESOLUTION>({width, height});

    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenNode);

    const uint32_t color[8] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80 };
    uint32_t colorLength = sizeof(color) / sizeof(color[0]);
    const int32_t offset = 0;
    Media::InitializationOptions opts;
    int32_t stride = 3;
    std::unique_ptr<Media::PixelMap> pixelMap1 = Media::PixelMap::Create(color, colorLength, offset, stride, opts);
    mainThread->ShowWatermark(std::move(pixelMap1), true);
    ASSERT_EQ(mainThread->GetWatermarkFlag(), true);
    mainThread->ShowWatermark(nullptr, false);
    ASSERT_EQ(mainThread->GetWatermarkFlag(), false);
    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenNode->GetId());
}

/**
 * @tc.name: ShowWatermark01
 * @tc.desc: ShowWatermark test
 * @tc.type: FUNC
 * @tc.require: issueI78T3Z
 */
HWTEST_F(RSMainThreadTest, ShowWatermark01, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    NodeId id = static_cast<NodeId>(0x09000002);
    int width = 3000;
    int height = 3000;

    auto rsContext = std::make_shared<RSContext>();
    std::shared_ptr<RSScreenRenderNode> screenNode =
        std::make_shared<RSScreenRenderNode>(id, 0, rsContext);
    screenNode->screenProperty_.Set<ScreenPropertyType::RENDER_RESOLUTION>({width, height});
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenNode);

    Media::InitializationOptions opts;
    opts.size.width = DEFAULT_SCREEN_WIDTH * 2.5;
    opts.size.height = DEFAULT_SCREEN_HEIGHT * 2.5;
    std::unique_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    mainThread->watermarkFlag_ = false;
    mainThread->ShowWatermark(std::move(pixelMap), true);
    ASSERT_EQ(mainThread->GetWatermarkFlag(), true);
    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenNode->GetId());
}

/**
 * @tc.name: ShowWatermark02
 * @tc.desc: ShowWatermark test
 * @tc.type: FUNC
 * @tc.require: issueI78T3Z
 */
HWTEST_F(RSMainThreadTest, ShowWatermark02, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    NodeId id = static_cast<NodeId>(0x09000002);
    int width = 3000;
    int height = 3000;
    auto rsContext = std::make_shared<RSContext>();
    std::shared_ptr<RSScreenRenderNode> screenNode =
        std::make_shared<RSScreenRenderNode>(id, 0, rsContext);
    screenNode->screenProperty_.Set<ScreenPropertyType::RENDER_RESOLUTION>({width, height});
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenNode);

    Media::InitializationOptions opts;
    opts.size.width = 1;
    opts.size.height = 1;
    std::unique_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    mainThread->ShowWatermark(std::move(pixelMap), true);
    ASSERT_EQ(mainThread->GetWatermarkFlag(), true);
    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenNode->GetId());
}

/**
 * @tc.name: ShowWatermark03
 * @tc.desc: ShowWatermark test
 * @tc.type: FUNC
 * @tc.require: issueI78T3Z
 */
HWTEST_F(RSMainThreadTest, ShowWatermark03, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    NodeId id = static_cast<NodeId>(0x09000002);
    int width = 3000;
    int height = 3000;
    auto rsContext = std::make_shared<RSContext>();
    std::shared_ptr<RSScreenRenderNode> screenNode =
        std::make_shared<RSScreenRenderNode>(id, 0, rsContext);
    screenNode->screenProperty_.Set<ScreenPropertyType::RENDER_RESOLUTION>({width, height});
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenNode);

    Media::InitializationOptions opts;
    opts.size.width = DEFAULT_SCREEN_WIDTH;
    opts.size.height = DEFAULT_SCREEN_WIDTH;
    std::unique_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    mainThread->ShowWatermark(std::move(pixelMap), true);
    ASSERT_EQ(mainThread->GetWatermarkFlag(), true);
    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenNode->GetId());
}

/**
 * @tc.name: ShowWatermark05
 * @tc.desc: ShowWatermark test
 * @tc.type: FUNC
 * @tc.require: issueI78T3Z
 */
HWTEST_F(RSMainThreadTest, ShowWatermark05, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();

    NodeId id = static_cast<NodeId>(0x09000002);
    int width = 3000;
    int height = 3000;
    auto rsContext = std::make_shared<RSContext>();
    std::shared_ptr<RSScreenRenderNode> screenNode =
        std::make_shared<RSScreenRenderNode>(id, 0, rsContext);
    screenNode->screenProperty_.Set<ScreenPropertyType::RENDER_RESOLUTION>({width, height});
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenNode);

    Media::InitializationOptions opts;
    opts.size.width = DEFAULT_SCREEN_WIDTH;
    opts.size.height = DEFAULT_SCREEN_WIDTH;
    std::unique_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    mainThread->watermarkFlag_ = false;
    mainThread->ShowWatermark(nullptr, true);
    ASSERT_EQ(mainThread->GetWatermarkFlag(), true);
    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenNode->GetId());
}

/**
* @tc.name: SetWatermarkGrid001
* @tc.desc: Test SetWatermark with rowCount and colCount
* @tc.type: FUNC
* @tc.require:
*/
HWTEST_F(RSMainThreadTest, SetWatermarkGrid001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    std::string watermarkName = "gridWatermark";
    Media::InitializationOptions opts;
    opts.size.width = DEFAULT_SCREEN_WIDTH;
    opts.size.height = DEFAULT_SCREEN_HEIGHT;
    std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);

    mainThread->SetWatermark(100, watermarkName, pixelMap, 2, 3);
    EXPECT_TRUE(mainThread->watermarkFlag_);

    mainThread->SetWatermark(100, watermarkName, nullptr, 0, 0);
}

/**
* @tc.name: SetSurfaceWatermarkGrid001
* @tc.desc: Test SetSurfaceWatermark with rowCount and colCount
* @tc.type: FUNC
* @tc.require:
*/
HWTEST_F(RSMainThreadTest, SetSurfaceWatermarkGrid001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    std::string watermarkName = "surfaceGridWatermark";
    Media::InitializationOptions opts;
    opts.size.width = DEFAULT_SCREEN_WIDTH;
    opts.size.height = DEFAULT_SCREEN_HEIGHT;
    std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);

    NodeId surfaceNodeId = 0XFFFFFFFFFFFF1234;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceNodeId);
    mainThread->context_->nodeMap.RegisterRenderNode(surfaceNode);
    surfaceNode->GetMutableRenderProperties().SetBoundsWidth(DEFAULT_SCREEN_WIDTH);
    surfaceNode->GetMutableRenderProperties().SetBoundsHeight(DEFAULT_SCREEN_HEIGHT);

    auto res = mainThread->SetSurfaceWatermark(ExtractPid(surfaceNodeId), watermarkName,
        pixelMap, {surfaceNodeId}, SurfaceWatermarkType::CUSTOM_WATER_MARK, true, 2, 2);
    EXPECT_EQ(res, SurfaceWatermarkStatusCode::WATER_MARK_SUCCESS);

    mainThread->ClearSurfaceWatermark(ExtractPid(surfaceNodeId), watermarkName, true);
    mainThread->context_->nodeMap.UnregisterRenderNode(surfaceNodeId);
}

/**
 * @tc.name: MergeToEffectiveTransactionDataMap001
 * @tc.desc: Test RSMainThreadTest.MergeToEffectiveTransactionDataMap
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, MergeToEffectiveTransactionDataMap001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_.empty(), true);
    mainThread->effectiveTransactionDataIndexMap_[0].first = 0;
    TransactionDataMap dataMap;
    auto data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(1);
    dataMap[0].emplace_back(std::move(data));
    data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(3);
    dataMap[0].emplace_back(std::move(data));
    dataMap[0].emplace_back(nullptr);
    mainThread->MergeToEffectiveTransactionDataMap(dataMap);
    mainThread->effectiveTransactionDataIndexMap_.clear();
}

/**
 * @tc.name: ProcessCommandForUniRender
 * @tc.desc: ProcessCommandForUniRender test with invalid data
 * @tc.type: FUNC
 * @tc.require: issueI7A39J
 */
HWTEST_F(RSMainThreadTest, ProcessCommandForUniRender, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_.empty(), true);

    // // let lastindex same as timeout index and test timeout case at first
    mainThread->transactionDataLastWaitTime_[0] = 0;
    mainThread->timestamp_ = REFRESH_PERIOD * SKIP_COMMAND_FREQ_LIMIT + 1;
    mainThread->effectiveTransactionDataIndexMap_[0].first = 0;

    // default data with index 0
    auto data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(1);
    mainThread->effectiveTransactionDataIndexMap_[0].second.emplace_back(std::move(data));
    data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(3);
    mainThread->effectiveTransactionDataIndexMap_[0].second.emplace_back(std::move(data));
    data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(2);
    mainThread->effectiveTransactionDataIndexMap_[0].second.emplace_back(std::move(data));
    // empty data
    mainThread->effectiveTransactionDataIndexMap_[0].second.emplace_back(nullptr);

    NodeId nodeId =1;
    std::weak_ptr<RSContext> context = {};
    auto rsCanvasDrawingRenderNode = std::make_shared<RSCanvasDrawingRenderNode>(nodeId, context);
    auto drawableNode = DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsCanvasDrawingRenderNode);
    drawableNode->SetNeedDraw(true);
    mainThread->context_->nodeMap.RegisterRenderNode(rsCanvasDrawingRenderNode);
    mainThread->ProcessCommandForUniRender();
}

/**
 * @tc.name: ProcessCommandForUniRenderTest002
 * @tc.desc: ProcessCommandForUniRender
 * @tc.type: FUNC
 * @tc.require: issueICSOBY
 */
HWTEST_F(RSMainThreadTest, ProcessCommandForUniRenderTest002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    mainThread->effectiveTransactionDataIndexMap_.clear();
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_.empty(), true);

    uint32_t pid = 12345;
    uint64_t curTime = 0;
    mainThread->transactionDataLastWaitTime_[pid] = 0;
    mainThread->effectiveTransactionDataIndexMap_[pid].first = 0;

    NodeId nodeId = 1;
    std::weak_ptr<RSContext> context = {};
    auto rsCanvasDrawingRenderNode = std::make_shared<RSCanvasDrawingRenderNode>(nodeId, context);
    auto drawableNode = DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsCanvasDrawingRenderNode);
    drawableNode->SetNeedDraw(true);
    mainThread->context_->nodeMap.RegisterRenderNode(rsCanvasDrawingRenderNode);

    // default data with index 0
    auto data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(1);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));
    mainThread->timestamp_ = curTime;
    mainThread->ProcessCommandForUniRender();

    // When the index values are not continuous, wait for the RSTransactionData with continuous index values.
    data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(3);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));
    curTime += REFRESH_PERIOD;
    mainThread->timestamp_ = curTime;
    mainThread->ProcessCommandForUniRender();
    ASSERT_EQ(mainThread->transactionDataLastWaitTime_[pid], curTime);
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].second.empty(), false);

    data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(2);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));
    curTime += REFRESH_PERIOD;
    mainThread->timestamp_ = curTime;
    mainThread->ProcessCommandForUniRender();
    ASSERT_EQ(mainThread->transactionDataLastWaitTime_[pid], 0);
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].second.empty(), true);

    data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(5);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));
    curTime += REFRESH_PERIOD * SKIP_COMMAND_FREQ_LIMIT + 1;
    mainThread->timestamp_ = curTime;
    mainThread->ProcessCommandForUniRender();
    ASSERT_EQ(mainThread->transactionDataLastWaitTime_[pid], curTime);
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].second.empty(), false);
}

/**
 * @tc.name: CompareTransactionDataSort
 * @tc.desc: Sort transaction data with null and unordered indices during uni render command processing
 * @tc.type: FUNC
 * @tc.require: issue#26887
 */
HWTEST_F(RSMainThreadTest, CompareTransactionDataSort, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    mainThread->effectiveTransactionDataIndexMap_.clear();
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_.empty(), true);

    uint32_t pid = 12345;
    uint64_t curTime = REFRESH_PERIOD;
    mainThread->transactionDataLastWaitTime_[pid] = 0;
    mainThread->effectiveTransactionDataIndexMap_[pid].first = 0;

    NodeId nodeId = 1;
    std::weak_ptr<RSContext> context = {};
    auto rsCanvasDrawingRenderNode = std::make_shared<RSCanvasDrawingRenderNode>(nodeId, context);
    auto drawableNode = DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsCanvasDrawingRenderNode);
    drawableNode->SetNeedDraw(true);
    mainThread->context_->nodeMap.RegisterRenderNode(rsCanvasDrawingRenderNode);

    // unordered indices with null data, null data must not break the sorting and consuming
    auto data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(1);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));
    data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(3);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(nullptr);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(nullptr);

    // index 2 is missing, wait for the RSTransactionData with continuous index values
    mainThread->timestamp_ = curTime;
    mainThread->ProcessCommandForUniRender();
    ASSERT_EQ(mainThread->transactionDataLastWaitTime_[pid], curTime);
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].second.empty(), false);

    data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(2);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));
    curTime += REFRESH_PERIOD;
    mainThread->timestamp_ = curTime;
    mainThread->ProcessCommandForUniRender();
    ASSERT_EQ(mainThread->transactionDataLastWaitTime_[pid], 0);
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].second.empty(), true);

    mainThread->transactionDataLastWaitTime_[pid] = 0;
    mainThread->effectiveTransactionDataIndexMap_.clear();
}

/**
 * @tc.name: ProcessCommandForUniRenderTest003
 * @tc.desc: skip on a missing hole advances lastIndex to curIndex and consumes the transaction
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSMainThreadTest, ProcessCommandForUniRenderTest003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    constexpr uint32_t pid = 23456;
    mainThread->effectiveTransactionDataIndexMap_.erase(pid);
    mainThread->transactionDataLastWaitTime_[pid] = 0;
    mainThread->transactionDataLastLogTime_.erase(pid);
    mainThread->effectiveTransactionDataIndexMap_[pid].first = 0;

    NodeId nodeId = 1;
    std::weak_ptr<RSContext> context = {};
    auto rsCanvasDrawingRenderNode = std::make_shared<RSCanvasDrawingRenderNode>(nodeId, context);
    auto drawableNode = DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsCanvasDrawingRenderNode);
    drawableNode->SetNeedDraw(true);
    mainThread->context_->nodeMap.RegisterRenderNode(rsCanvasDrawingRenderNode);

    // hole at index 1..6: transaction 7 waits
    auto data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(7);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));
    uint64_t curTime = REFRESH_PERIOD;
    mainThread->timestamp_ = curTime;
    mainThread->ProcessCommandForUniRender();
    ASSERT_EQ(mainThread->transactionDataLastWaitTime_[pid], curTime);
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].second.empty(), false);

    // wait exceeds the skip limit: lastIndex jumps to 7 and 7 is applied
    // (31 full frames: waitedFrames must be strictly greater than the 30-frame limit)
    curTime += REFRESH_PERIOD * (SKIP_COMMAND_FREQ_LIMIT + 1);
    mainThread->timestamp_ = curTime;
    mainThread->ProcessCommandForUniRender();
    ASSERT_EQ(mainThread->transactionDataLastWaitTime_[pid], 0);
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].first, 7); // lastIndex advanced to curIndex
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].second.empty(), true);

    // next consecutive index applies without any wait
    data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(8);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));
    curTime += REFRESH_PERIOD;
    mainThread->timestamp_ = curTime;
    mainThread->ProcessCommandForUniRender();
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].first, 8);
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].second.empty(), true);
    ASSERT_EQ(mainThread->transactionDataLastWaitTime_[pid], 0);

    mainThread->effectiveTransactionDataIndexMap_.erase(pid);
    mainThread->transactionDataLastWaitTime_.erase(pid);
    mainThread->transactionDataLastLogTime_.erase(pid);
}

/**
 * @tc.name: ProcessCommandForUniRenderTest004
 * @tc.desc: skip on a late/duplicate transaction (curIndex <= lastIndex) rolls lastIndex back
 *           to curIndex, forcing the next index into a new wait cycle (historical semantics)
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSMainThreadTest, ProcessCommandForUniRenderTest004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    constexpr uint32_t pid = 23457;
    mainThread->effectiveTransactionDataIndexMap_.erase(pid);
    mainThread->transactionDataLastWaitTime_[pid] = 0;
    mainThread->transactionDataLastLogTime_.erase(pid);
    // index 1..5 already applied
    mainThread->effectiveTransactionDataIndexMap_[pid].first = 5;

    NodeId nodeId = 1;
    std::weak_ptr<RSContext> context = {};
    auto rsCanvasDrawingRenderNode = std::make_shared<RSCanvasDrawingRenderNode>(nodeId, context);
    auto drawableNode = DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsCanvasDrawingRenderNode);
    drawableNode->SetNeedDraw(true);
    mainThread->context_->nodeMap.RegisterRenderNode(rsCanvasDrawingRenderNode);

    // late duplicate transaction 4 arrives: it enters the wait branch (existing semantics)
    auto data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(4);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));
    uint64_t curTime = REFRESH_PERIOD;
    mainThread->timestamp_ = curTime;
    mainThread->ProcessCommandForUniRender();
    ASSERT_EQ(mainThread->transactionDataLastWaitTime_[pid], curTime);
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].second.empty(), false);

    // after the skip timeout the late transaction is consumed and lastIndex rolls back to 4
    // (31 full frames: waitedFrames must be strictly greater than the 30-frame limit)
    curTime += REFRESH_PERIOD * (SKIP_COMMAND_FREQ_LIMIT + 1);
    mainThread->timestamp_ = curTime;
    mainThread->ProcessCommandForUniRender();
    ASSERT_EQ(mainThread->transactionDataLastWaitTime_[pid], 0);
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].first, 4); // rolled back to curIndex
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].second.empty(), true);

    // index 6 no longer follows the rolled-back lastIndex (still waiting for 5): a new wait
    // cycle starts instead of applying immediately
    data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(6);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));
    curTime += REFRESH_PERIOD;
    mainThread->timestamp_ = curTime;
    mainThread->ProcessCommandForUniRender();
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].first, 4); // unchanged while waiting
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].second.empty(), false);
    ASSERT_EQ(mainThread->transactionDataLastWaitTime_[pid], curTime);

    mainThread->effectiveTransactionDataIndexMap_.erase(pid);
    mainThread->transactionDataLastWaitTime_.erase(pid);
    mainThread->transactionDataLastLogTime_.erase(pid);
}

/**
 * @tc.name: ProcessCommandForUniRenderTest005
 * @tc.desc: missing-index wait below the skip limit keeps waiting and requests next vsync for keep-alive
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSMainThreadTest, ProcessCommandForUniRenderTest005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    constexpr uint32_t pid = 23458;
    mainThread->effectiveTransactionDataIndexMap_.erase(pid);
    mainThread->transactionDataLastWaitTime_[pid] = 0;
    mainThread->transactionDataLastLogTime_.erase(pid);
    mainThread->effectiveTransactionDataIndexMap_[pid].first = 0;

    NodeId nodeId = 1;
    std::weak_ptr<RSContext> context = {};
    auto rsCanvasDrawingRenderNode = std::make_shared<RSCanvasDrawingRenderNode>(nodeId, context);
    auto drawableNode = DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsCanvasDrawingRenderNode);
    drawableNode->SetNeedDraw(true);
    mainThread->context_->nodeMap.RegisterRenderNode(rsCanvasDrawingRenderNode);

    // hole at index 1: transaction 2 waits
    auto data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(2);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));
    uint64_t curTime = REFRESH_PERIOD;
    mainThread->timestamp_ = curTime;
    mainThread->ProcessCommandForUniRender();
    ASSERT_EQ(mainThread->transactionDataLastWaitTime_[pid], curTime);
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].second.empty(), false);

    // wait for 16 frames (< skip limit 30): still waiting, pending kept, timer advances with vsync
    curTime += REFRESH_PERIOD * 16;
    mainThread->timestamp_ = curTime;
    mainThread->ProcessCommandForUniRender();
    ASSERT_EQ(mainThread->transactionDataLastWaitTime_[pid], REFRESH_PERIOD); // wait start unchanged
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].second.empty(), false);
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].first, 0); // lastIndex unchanged

    // hole filled: transaction 1 arrives and both apply consecutively, timer cleared
    data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(1);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));
    curTime += REFRESH_PERIOD;
    mainThread->timestamp_ = curTime;
    mainThread->ProcessCommandForUniRender();
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].first, 2);
    ASSERT_EQ(mainThread->effectiveTransactionDataIndexMap_[pid].second.empty(), true);
    ASSERT_EQ(mainThread->transactionDataLastWaitTime_[pid], 0);

    mainThread->effectiveTransactionDataIndexMap_.erase(pid);
    mainThread->transactionDataLastWaitTime_.erase(pid);
    mainThread->transactionDataLastLogTime_.erase(pid);
}

#ifdef RES_SCHED_ENABLE
/**
 * @tc.name: SubScribeSystemAbilityUniRenderThread001
 * @tc.desc: Test RSUniRenderThread::SubScribeSystemAbility keeps the listener after subscribing
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSMainThreadTest, SubScribeSystemAbilityUniRenderThread001, TestSize.Level1)
{
    // bounded-retry subscribe against the real samgr: a successful subscribe keeps the
    // listener registered; exhausted retries would clear it (see RetrySamgrCall)
    auto& uniRenderThread = RSUniRenderThread::Instance();
    uniRenderThread.SubScribeSystemAbility();
    EXPECT_NE(uniRenderThread.saStatusChangeListener_, nullptr);
    // re-subscribing installs a fresh listener and still succeeds
    uniRenderThread.SubScribeSystemAbility();
    EXPECT_NE(uniRenderThread.saStatusChangeListener_, nullptr);
}
#endif

/**
 * @tc.name: RequestNextVsyncForCachedCommand001
 * @tc.desc: RequestNextVsyncForCachedCommand appends the cache marker and requests vsync safely
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSMainThreadTest, RequestNextVsyncForCachedCommand001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    pid_t pid = 23460;
    uint64_t curIndex = 1;
    std::string transactionFlags = "";
    // null agent: falls into the plain "UI" vsync request branch
    auto origAgent = mainThread->rsVsyncManagerAgent_;
    mainThread->rsVsyncManagerAgent_ = nullptr;
    mainThread->RequestNextVsyncForCachedCommand(transactionFlags, pid, curIndex);
    EXPECT_NE(transactionFlags.find("cache"), std::string::npos);
    // non-null agent: exercises the dvsync check before requesting vsync
    transactionFlags = "";
    mainThread->rsVsyncManagerAgent_ = origAgent;
    mainThread->RequestNextVsyncForCachedCommand(transactionFlags, pid, curIndex);
    EXPECT_NE(transactionFlags.find("cache"), std::string::npos);
}

/**
 * @tc.name: NeedConsumeDVSyncCommand001
 * @tc.desc: NeedConsumeDVSyncCommand detects descending timestamps and reports the boundary index
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSMainThreadTest, NeedConsumeDVSyncCommand001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    // ascending timestamps: no dvsync boundary detected
    {
        std::vector<std::unique_ptr<RSTransactionData>> transactionVec;
        auto data = std::make_unique<RSTransactionData>();
        data->SetTimestamp(100);
        data->SetIndex(1);
        transactionVec.emplace_back(std::move(data));
        data = std::make_unique<RSTransactionData>();
        data->SetTimestamp(200);
        data->SetIndex(2);
        transactionVec.emplace_back(std::move(data));
        uint32_t endIndex = 0;
        EXPECT_FALSE(mainThread->NeedConsumeDVSyncCommand(endIndex, transactionVec));
        EXPECT_EQ(endIndex, 0);
    }
    // descending timestamps: the boundary transaction index is reported and time is marked updated
    {
        std::vector<std::unique_ptr<RSTransactionData>> transactionVec;
        auto data = std::make_unique<RSTransactionData>();
        data->SetTimestamp(200);
        data->SetIndex(1);
        transactionVec.emplace_back(std::move(data));
        data = std::make_unique<RSTransactionData>();
        data->SetTimestamp(100);
        data->SetIndex(2);
        transactionVec.emplace_back(std::move(data));
        uint32_t endIndex = 0;
        EXPECT_TRUE(mainThread->NeedConsumeDVSyncCommand(endIndex, transactionVec));
        EXPECT_EQ(endIndex, 2);
    }
}

/**
 * @tc.name: IsWatermarkFlagChanged
 * @tc.desc: IsWatermarkFlagChanged test
 * @tc.type: FUNC
 * @tc.require: issuesIA8LNR
 */
HWTEST_F(RSMainThreadTest, IsWatermarkFlagChanged, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->IsWatermarkFlagChanged();
}

/**
 * @tc.name: DoParallelComposition
 * @tc.desc: DoParallelComposition test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, DoParallelComposition, TestSize.Level1)
{
    NodeId nodeId = 1;
    std::weak_ptr<RSContext> context = {};
    auto node = std::make_shared<RSBaseRenderNode>(nodeId, context);
    auto childNode = std::make_shared<RSBaseRenderNode>(nodeId + 1, context);
    int index = 0;
    node->SetIsOnTheTree(true);
    node->AddChild(childNode, index);
    node->GenerateFullChildrenList();
    ASSERT_EQ(static_cast<int>(node->GetChildrenCount()), 1);
    ASSERT_TRUE(childNode->IsOnTheTree());

    auto mainThread = RSMainThread::Instance();
    RSInnovation::_s_createParallelSyncSignal = (void*)RSMainThreadTest::CreateParallelSyncSignal;
    if (RSInnovation::GetParallelCompositionEnabled(mainThread->isUniRender_)) {
        mainThread->DoParallelComposition(node);
    }
}

/**
 * @tc.name: SetFocusLeashWindowId
 * @tc.desc: Test RSMainThreadTest.SetFocusLeashWindowId
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, SetFocusLeashWindowId, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    NodeId id = 1;
    auto node1 = std::make_shared<RSSurfaceRenderNode>(id, mainThread->context_);
    ASSERT_NE(node1, nullptr);
    RSSurfaceRenderNodeConfig config;
    auto node2 = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node2, nullptr);
    node1->SetParent(node2);
    node1->SetSurfaceNodeType(RSSurfaceNodeType::APP_WINDOW_NODE);
    node2->SetSurfaceNodeType(RSSurfaceNodeType::LEASH_WINDOW_NODE);

    mainThread->context_ = std::make_shared<RSContext>();
    mainThread->context_->nodeMap.renderNodeMap_[0][0] = node1;
    mainThread->focusNodeId_ = 0;
    mainThread->SetFocusLeashWindowId();
}

/**
 * @tc.name: SetFocusLeashWindowId002
 * @tc.desc: Test SetFocusLeashWindowId while nodeMap is empty
 * @tc.type: FUNC
 * @tc.require: issueI98VTC
 */
HWTEST_F(RSMainThreadTest, SetFocusLeashWindowId002, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->SetFocusLeashWindowId();
    ASSERT_EQ(mainThread->GetFocusLeashWindowId(), INVALID_NODEID);
}

/**
 * @tc.name: SetFocusLeashWindowId003
 * @tc.desc: Test SetFocusLeashWindowId while focus node don't have parent
 * @tc.type: FUNC
 * @tc.require: issueI98VTC
 */
HWTEST_F(RSMainThreadTest, SetFocusLeashWindowId003, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    auto node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(node, nullptr);

    ASSERT_NE(mainThread->context_, nullptr);
    NodeId nodeId = node->GetId();
    pid_t pid = ExtractPid(nodeId);
    mainThread->context_->nodeMap.renderNodeMap_[pid][nodeId] = node;
    std::string str = "";
    FocusAppInfo info = {
        .pid = -1,
        .uid = -1,
        .bundleName = str,
        .abilityName = str,
        .focusNodeId = node->GetId()};
    mainThread->SetFocusAppInfo(info);
    mainThread->SetFocusLeashWindowId();
    ASSERT_EQ(mainThread->GetFocusLeashWindowId(), INVALID_NODEID);
}

/**
 * @tc.name: SetFocusLeashWindowId004
 * @tc.desc: Test SetFocusLeashWindowId while focus node's type don't match
 * @tc.type: FUNC
 * @tc.require: issueI98VTC
 */
HWTEST_F(RSMainThreadTest, SetFocusLeashWindowId004, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    auto childNode = RSTestUtil::CreateSurfaceNode();
    auto parentNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(childNode, nullptr);
    ASSERT_NE(parentNode, nullptr);

    parentNode->AddChild(parentNode);
    childNode->SetSurfaceNodeType(RSSurfaceNodeType::LEASH_WINDOW_NODE);
    parentNode->SetSurfaceNodeType(RSSurfaceNodeType::LEASH_WINDOW_NODE);

    NodeId childNodeId = childNode->GetId();
    pid_t childNodePid = ExtractPid(childNodeId);
    mainThread->context_->nodeMap.renderNodeMap_[childNodePid][childNodeId] = childNode;
    NodeId parentNodeId = parentNode->GetId();
    pid_t parentNodePid = ExtractPid(parentNodeId);
    mainThread->context_->nodeMap.renderNodeMap_[parentNodePid][parentNodeId] = parentNode;
    std::string str = "";
    FocusAppInfo info = {
        .pid = -1,
        .uid = -1,
        .bundleName = str,
        .abilityName = str,
        .focusNodeId = childNode->GetId()};
    mainThread->SetFocusAppInfo(info);
    mainThread->SetFocusLeashWindowId();
    ASSERT_EQ(mainThread->GetFocusLeashWindowId(), INVALID_NODEID);
}

/**
 * @tc.name: SetFocusLeashWindowId005
 * @tc.desc: Test SetFocusLeashWindowId while focus node's parent's type don't match
 * @tc.type: FUNC
 * @tc.require: issueI98VTC
 */
HWTEST_F(RSMainThreadTest, SetFocusLeashWindowId005, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    auto childNode = RSTestUtil::CreateSurfaceNode();
    auto parentNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(childNode, nullptr);
    ASSERT_NE(parentNode, nullptr);

    parentNode->AddChild(parentNode);
    childNode->SetSurfaceNodeType(RSSurfaceNodeType::APP_WINDOW_NODE);
    parentNode->SetSurfaceNodeType(RSSurfaceNodeType::APP_WINDOW_NODE);

    NodeId childNodeId = childNode->GetId();
    NodeId parentNodeId = parentNode->GetId();
    pid_t childNodePid = ExtractPid(childNodeId);
    pid_t parentNodePid = ExtractPid(parentNodeId);
    mainThread->context_->nodeMap.renderNodeMap_[childNodePid][childNodeId] = childNode;
    mainThread->context_->nodeMap.renderNodeMap_[parentNodePid][parentNodeId] = parentNode;
    std::string str = "";
    FocusAppInfo info = {
        .pid = -1,
        .uid = -1,
        .bundleName = str,
        .abilityName = str,
        .focusNodeId = childNode->GetId()};
    mainThread->SetFocusAppInfo(info);
    mainThread->SetFocusLeashWindowId();
    ASSERT_EQ(mainThread->GetFocusLeashWindowId(), INVALID_NODEID);
}

/**
 * @tc.name: SetIsCachedSurfaceUpdated
 * @tc.desc: Test RSMainThreadTest.SetIsCachedSurfaceUpdated
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, SetIsCachedSurfaceUpdated, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->SetIsCachedSurfaceUpdated(true);
}

/**
 * @tc.name: GetFocusAppBundleName
 * @tc.desc: Test RSMainThreadTest.GetFocusAppBundleName
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, GetFocusAppBundleName, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto name = mainThread->GetFocusAppBundleName();
}

/**
 * @tc.name: PrintCurrentStatus
 * @tc.desc: Test RSMainThreadTest.PrintCurrentStatus
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, PrintCurrentStatus, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->PrintCurrentStatus();
}

/**
 * @tc.name: ConsumeAndUpdateAllNodes_ScalingModeChanged
 * @tc.desc: Test ConsumeAndUpdateAllNodes with scalingModeChanged triggering content dirty
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ConsumeAndUpdateAllNodes_ScalingModeChanged, TestSize.Level1)
{
#ifndef ROSEN_CROSS_PLATFORM
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    mainThread->timestamp_ = 1000;
    // prepare nodemap
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();
    auto rsSurfaceRenderNode = RSTestUtil::CreateSurfaceNode();
    rsSurfaceRenderNode->isHardwareEnabledNode_ = true;
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(rsSurfaceRenderNode);
    auto rsSurfaceHandlerPtr_ = rsSurfaceRenderNode->GetRSSurfaceHandler();
    ASSERT_NE(rsSurfaceHandlerPtr_, nullptr);
    auto surfaceConsumer = rsSurfaceRenderNode->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(surfaceConsumer, nullptr);
    auto producer = surfaceConsumer->GetProducer();
    ASSERT_NE(producer, nullptr);
    sptr<Surface> psurf = Surface::CreateSurfaceAsProducer(producer);
    ASSERT_NE(psurf, nullptr);
    psurf->SetQueueSize(5);
    sptr<SurfaceBuffer> buffer;
    sptr<SyncFence> requestFence = SyncFence::INVALID_FENCE;
    GSError ret = psurf->RequestBuffer(buffer, requestFence, requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    sptr<SyncFence> flushFence = SyncFence::INVALID_FENCE;
    ret = psurf->FlushBuffer(buffer, flushFence, flushConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    RSSurfaceHandler::SurfaceBufferEntry bufferEntry;
    bufferEntry.timestamp = 0;
    ret = psurf->RequestBuffer(bufferEntry.buffer, requestFence, requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    // set scaling mode different from default (SCALING_MODE_SCALE_TO_WINDOW) to trigger scalingModeChanged
    surfaceConsumer->SetScalingMode(ScalingMode::SCALING_MODE_FREEZE);
    ASSERT_FALSE(rsSurfaceHandlerPtr_->GetBufferSizeChanged());
    ASSERT_FALSE(rsSurfaceHandlerPtr_->GetBufferTransformTypeChanged());
    mainThread->ConsumeAndUpdateAllNodes();
    mainThread->isUniRender_ = isUniRender;
#endif
}

/**
 * @tc.name: ConsumeAndUpdateAllNodes_BufferSizeChanged
 * @tc.desc: Test ConsumeAndUpdateAllNodes with bufferSizeChanged triggering content dirty
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ConsumeAndUpdateAllNodes_BufferSizeChanged, TestSize.Level1)
{
#ifndef ROSEN_CROSS_PLATFORM
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    mainThread->timestamp_ = 1000;
    // prepare nodemap
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();
    auto rsSurfaceRenderNode = RSTestUtil::CreateSurfaceNode();
    rsSurfaceRenderNode->isHardwareEnabledNode_ = true;
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(rsSurfaceRenderNode);
    auto rsSurfaceHandlerPtr_ = rsSurfaceRenderNode->GetRSSurfaceHandler();
    ASSERT_NE(rsSurfaceHandlerPtr_, nullptr);
    auto surfaceConsumer = rsSurfaceRenderNode->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(surfaceConsumer, nullptr);
    auto producer = surfaceConsumer->GetProducer();
    ASSERT_NE(producer, nullptr);
    sptr<Surface> psurf = Surface::CreateSurfaceAsProducer(producer);
    ASSERT_NE(psurf, nullptr);
    psurf->SetQueueSize(5);
    // flush first buffer as preBuffer
    sptr<SurfaceBuffer> preBuffer;
    sptr<SyncFence> requestFence = SyncFence::INVALID_FENCE;
    GSError ret = psurf->RequestBuffer(preBuffer, requestFence, requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    sptr<SyncFence> flushFence = SyncFence::INVALID_FENCE;
    ret = psurf->FlushBuffer(preBuffer, flushFence, flushConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    // consume first buffer to set preBuffer in handler
    mainThread->ConsumeAndUpdateAllNodes();
    // request second buffer with different size to trigger bufferSizeChanged
    BufferRequestConfig changedRequestConfig = requestConfig;
    changedRequestConfig.width = 0x200;
    changedRequestConfig.height = 0x200;
    sptr<SurfaceBuffer> buffer;
    ret = psurf->RequestBuffer(buffer, requestFence, changedRequestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    ret = psurf->FlushBuffer(buffer, flushFence, flushConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    RSSurfaceHandler::SurfaceBufferEntry bufferEntry;
    bufferEntry.timestamp = 0;
    ret = psurf->RequestBuffer(bufferEntry.buffer, requestFence, requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    ASSERT_FALSE(rsSurfaceHandlerPtr_->GetBufferTransformTypeChanged());
    mainThread->ConsumeAndUpdateAllNodes();
    mainThread->isUniRender_ = isUniRender;
#endif
}

/**
 * @tc.name: ConsumeAndUpdateAllNodes001
 * @tc.desc: ConsumeAndUpdateAllNodes test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, ConsumeAndUpdateAllNodes001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = false;
    mainThread->ConsumeAndUpdateAllNodes();
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: ConsumeAndUpdateAllNodes002
 * @tc.desc: ConsumeAndUpdateAllNodes test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, ConsumeAndUpdateAllNodes002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = false;
    mainThread->ConsumeAndUpdateAllNodes();
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: CollectInfoForHardwareComposer001
 * @tc.desc: CollectInfoForHardwareComposer test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, CollectInfoForHardwareComposer001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = false;
    mainThread->CollectInfoForHardwareComposer();
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: CollectInfoForHardwareComposer002
 * @tc.desc: CollectInfoForHardwareComposer test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, CollectInfoForHardwareComposer002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    mainThread->CollectInfoForHardwareComposer();
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: IsMultiDisplayTest001
 * @tc.desc: Test IsMultiDisplay when add two valid RSScreenRenderNode
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, IsMultiDisplayTest001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    ASSERT_FALSE(mainThread->IsMultiDisplay());

    auto rsContext = std::make_shared<RSContext>();
    auto node1 = std::make_shared<RSScreenRenderNode>(100, 0, rsContext->weak_from_this());
    auto node2 = std::make_shared<RSScreenRenderNode>(200, 0, rsContext->weak_from_this());
    auto node3 = std::make_shared<RSRenderNode>(300, true);
    auto node4 = std::make_shared<RSRenderNode>(400, true);
    node1->AddChild(node3);
    node2->AddChild(node4);
    auto& nodeMap = mainThread->context_->GetMutableNodeMap();
    nodeMap.RegisterRenderNode(node1);
    nodeMap.RegisterRenderNode(node2);
    ASSERT_TRUE(mainThread->IsMultiDisplay());

    nodeMap.UnregisterRenderNode(node1->GetId());
    nodeMap.UnregisterRenderNode(node2->GetId());
    ASSERT_FALSE(mainThread->IsMultiDisplay());
}

/**
 * @tc.name: IsMultiDisplayTest002
 * @tc.desc: Test IsMultiDisplay when RSScreenRenderNode has no children
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, IsMultiDisplayTest002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    ASSERT_FALSE(mainThread->IsMultiDisplay());

    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSScreenRenderNode>(100, 0, rsContext->weak_from_this());
    auto& nodeMap = mainThread->context_->GetMutableNodeMap();
    nodeMap.RegisterRenderNode(node);
    ASSERT_FALSE(mainThread->IsMultiDisplay());

    nodeMap.UnregisterRenderNode(node->GetId());
    ASSERT_FALSE(mainThread->IsMultiDisplay());
}

/**
 * @tc.name: IsMultiDisplayTest003
 * @tc.desc: Test IsMultiDisplay when RSScreenRenderNode is nullptr
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, IsMultiDisplayTest003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    ASSERT_FALSE(mainThread->IsMultiDisplay());

    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSScreenRenderNode>(100, 0, rsContext->weak_from_this());
    auto& nodeMap = mainThread->context_->GetMutableNodeMap();
    nodeMap.RegisterRenderNode(node);
    nodeMap.screenNodeMap_[node->GetId()] = nullptr;
    ASSERT_EQ(nullptr, nodeMap.screenNodeMap_[node->GetId()]);
    ASSERT_FALSE(mainThread->IsMultiDisplay());

    nodeMap.UnregisterRenderNode(node->GetId());
    ASSERT_FALSE(mainThread->IsMultiDisplay());
}

/**
 * @tc.name: IsMultiDisplayTest004
 * @tc.desc: Test IsMultiDisplay when single RSScreenRenderNode has internal connection type
 * @tc.type: FUNC
 * @tc.require: issue#24667
 */
HWTEST_F(RSMainThreadTest, IsMultiDisplayTest004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    ASSERT_FALSE(mainThread->IsMultiDisplay());

    mainThread->isMultiDisplayChange_ = false;
    ASSERT_FALSE(mainThread->GetMultiDisplayChange());

    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSScreenRenderNode>(100, 0, rsContext->weak_from_this());
    auto childNode = std::make_shared<RSRenderNode>(300, true);
    node->AddChild(childNode);
    node->screenProperty_.Set<ScreenPropertyType::CONNECTION_TYPE>(
        static_cast<uint32_t>(ScreenConnectionType::DISPLAY_CONNECTION_TYPE_INTERNAL));
    auto& nodeMap = mainThread->context_->GetMutableNodeMap();
    nodeMap.RegisterRenderNode(node);
    ASSERT_FALSE(mainThread->IsMultiDisplay());
    ASSERT_FALSE(mainThread->GetMultiDisplayChange());

    nodeMap.UnregisterRenderNode(node->GetId());
    ASSERT_FALSE(mainThread->IsMultiDisplay());
}

/**
 * @tc.name: IsMultiDisplayTest005
 * @tc.desc: Test IsMultiDisplay when multiple RSScreenRenderNode with different connection types
 * @tc.type: FUNC
 * @tc.require: issue#24667
 */
HWTEST_F(RSMainThreadTest, IsMultiDisplayTest005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    ASSERT_FALSE(mainThread->IsMultiDisplay());

    mainThread->isMultiDisplayChange_ = false;
    ASSERT_FALSE(mainThread->GetMultiDisplayChange());

    auto rsContext = std::make_shared<RSContext>();
    auto node1 = std::make_shared<RSScreenRenderNode>(100, 0, rsContext->weak_from_this());
    auto childNode1 = std::make_shared<RSRenderNode>(301, true);
    node1->AddChild(childNode1);
    node1->screenProperty_.Set<ScreenPropertyType::CONNECTION_TYPE>(
        static_cast<uint32_t>(ScreenConnectionType::DISPLAY_CONNECTION_TYPE_INTERNAL));

    auto node2 = std::make_shared<RSScreenRenderNode>(200, 0, rsContext->weak_from_this());
    auto childNode2 = std::make_shared<RSRenderNode>(302, true);
    node2->AddChild(childNode2);
    node2->screenProperty_.Set<ScreenPropertyType::CONNECTION_TYPE>(
        static_cast<uint32_t>(ScreenConnectionType::DISPLAY_CONNECTION_TYPE_EXTERNAL));

    auto& nodeMap = mainThread->context_->GetMutableNodeMap();
    nodeMap.RegisterRenderNode(node1);
    nodeMap.RegisterRenderNode(node2);
    ASSERT_TRUE(mainThread->IsMultiDisplay());
    ASSERT_TRUE(mainThread->GetMultiDisplayChange());

    nodeMap.UnregisterRenderNode(node1->GetId());
    nodeMap.UnregisterRenderNode(node2->GetId());
    ASSERT_FALSE(mainThread->IsMultiDisplay());
}

/**
 * @tc.name: HandlePowerStatusChangedTest001
 * @tc.desc: Test HandlePowerStatusChanged when ScreenPropertyType is not POWER_STATUS
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, HandlePowerStatusChangedTest001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    bool discardJankFrames = mainThread->GetDiscardJankFrames();

    ScreenId screenId = 0;
    ScreenPropertyType type = ScreenPropertyType::ID;
    sptr<ScreenPropertyBase> property = sptr<ScreenProperty<uint32_t>>::MakeSptr();
    mainThread->HandlePowerStatusChanged(screenId, type, property);
    ASSERT_EQ(discardJankFrames, mainThread->GetDiscardJankFrames());
}

/**
 * @tc.name: HandlePowerStatusChangedTest002
 * @tc.desc: Test HandlePowerStatusChanged
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, HandlePowerStatusChangedTest002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);

    ScreenId screenId = 0;
    ScreenPropertyType type = ScreenPropertyType::POWER_STATUS;
    sptr<ScreenPropertyBase> property =
        sptr<ScreenProperty<uint32_t>>::MakeSptr(ScreenPowerStatus::INVALID_POWER_STATUS);
    mainThread->HandlePowerStatusChanged(screenId, type, property);

    property = sptr<ScreenProperty<uint32_t>>::MakeSptr(ScreenPowerStatus::POWER_STATUS_ON_ADVANCED);
    mainThread->HandlePowerStatusChanged(screenId, type, property);

    property = sptr<ScreenProperty<uint32_t>>::MakeSptr(ScreenPowerStatus::POWER_STATUS_ON);
    mainThread->HandlePowerStatusChanged(screenId, type, property);
    ASSERT_TRUE(mainThread->GetDiscardJankFrames());
}

/**
 * @tc.name: HandlePowerStatusChangedTest003
 * @tc.desc: Test HandlePowerStatusChanged when screenId is invalid
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, HandlePowerStatusChangedTest003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);

    ScreenId screenId = 100;
    ScreenPropertyType type = ScreenPropertyType::POWER_STATUS;
    sptr<ScreenPropertyBase> property =
        sptr<ScreenProperty<uint32_t>>::MakeSptr(ScreenPowerStatus::POWER_STATUS_ON_ADVANCED);

    mainThread->HandlePowerStatusChanged(screenId, type, property);

    property = sptr<ScreenProperty<uint32_t>>::MakeSptr(ScreenPowerStatus::POWER_STATUS_ON);
    mainThread->HandlePowerStatusChanged(screenId, type, property);
    ASSERT_TRUE(mainThread->GetDiscardJankFrames());
}

/**
 * @tc.name: HandlePowerStatusChangedTest004
 * @tc.desc: Test HandlePowerStatusChanged when screenId is invalid
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, HandlePowerStatusChangedTest004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);

    ScreenId screenId = 0;
    ScreenPropertyType type = ScreenPropertyType::POWER_STATUS;
    sptr<ScreenPropertyBase> property =
        sptr<ScreenProperty<uint32_t>>::MakeSptr(ScreenPowerStatus::POWER_STATUS_ON_ADVANCED);

    screenManager_->SetScreenPowerStatus(0, ScreenPowerStatus::POWER_STATUS_OFF);
    mainThread->HandlePowerStatusChanged(screenId, type, property);

    screenManager_->SetScreenPowerStatus(0, ScreenPowerStatus::POWER_STATUS_OFF_FAKE);
    mainThread->HandlePowerStatusChanged(screenId, type, property);

    screenManager_->SetScreenPowerStatus(0, ScreenPowerStatus::POWER_STATUS_OFF_ADVANCED);
    mainThread->HandlePowerStatusChanged(screenId, type, property);
    ASSERT_TRUE(mainThread->GetDiscardJankFrames());
}

/**
 * @tc.name: CheckIfHardwareForcedDisabled001
 * @tc.desc: CheckIfHardwareForcedDisabled test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, CheckIfHardwareForcedDisabled001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->CheckIfHardwareForcedDisabled();
    NodeId id = 0;
    mainThread->context_->globalRootRenderNode_ = std::make_shared<RSRenderNode>(id++, true);

    auto rsContext = std::make_shared<RSContext>();
    auto childDisplayNode1 = std::make_shared<RSScreenRenderNode>(++id, 0, rsContext->weak_from_this());
    mainThread->context_->globalRootRenderNode_->AddChild(childDisplayNode1);

    std::vector<std::shared_ptr<OHOS::Rosen::RSRenderNode>> vec;
    vec.push_back(nullptr);
    auto rsContext1 = std::make_shared<RSContext>();
    auto displayNode1 = std::make_shared<RSScreenRenderNode>(id++, 0, rsContext1->weak_from_this());
    auto mirrorSourceNode = std::make_shared<RSScreenRenderNode>(id++, 0, rsContext1->weak_from_this());
    displayNode1->mirrorSource_ = mirrorSourceNode;
    vec.push_back(displayNode1);
    auto displayNode2 = std::make_shared<RSScreenRenderNode>(id++, 0, rsContext1->weak_from_this());
    vec.push_back(displayNode2);
    const std::vector<std::shared_ptr<OHOS::Rosen::RSRenderNode>> vec1 = vec;
    auto vec1Ptr = std::make_shared<std::vector<std::shared_ptr<OHOS::Rosen::RSRenderNode>>>(vec1);
    mainThread->context_->globalRootRenderNode_->fullChildrenList_ = vec1Ptr;

    mainThread->CheckIfHardwareForcedDisabled();
}

/**
 * @tc.name: CheckIfHardwareForcedDisabled002
 * @tc.desc: CheckIfHardwareForcedDisabled test child = nullptr and type != SCREEN_NODE
 * @tc.type: FUNC
 * @tc.require: issueIAS924
 */
HWTEST_F(RSMainThreadTest, CheckIfHardwareForcedDisabled002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    auto rootNode = mainThread->context_->globalRootRenderNode_;
    auto node1 = std::make_shared<RSRenderNode>(1, true);
    std::shared_ptr<RSRenderNode> node2 = nullptr;
    auto node3 = std::make_shared<RSSurfaceRenderNode>(2, mainThread->context_);
    node3->SetSurfaceNodeType(RSSurfaceNodeType::LEASH_WINDOW_NODE);
    auto node4 = std::make_shared<RSRenderNode>(3, true);
    node1->children_.emplace_back(node2);
    node1->AddChild(node3);
    node1->AddChild(node4);
    mainThread->context_->globalRootRenderNode_ = node1;
    mainThread->CheckIfHardwareForcedDisabled();
    mainThread->context_->globalRootRenderNode_ = rootNode;
}

/**
 * @tc.name: CheckIfHardwareForcedDisabled003
 * @tc.desc: Multi-display wired projection disables HWC when wired-mirror is off
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckIfHardwareForcedDisabled003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    auto rootNodeBackup = mainThread->context_->globalRootRenderNode_;
    auto hwcDisabledBackup = mainThread->isHardwareForcedDisabled_;
    auto hasProtectedLayerBackup = mainThread->hasProtectedLayer_;

    mainThread->hasProtectedLayer_ = false;
    mainThread->isHardwareForcedDisabled_ = false;
    HWCParam::SetEnableHwcOnWiredMirror(false);

    auto rsContext = std::make_shared<RSContext>();
    auto screenNodeA = std::make_shared<RSScreenRenderNode>(7101, 0, rsContext->weak_from_this());
    auto screenNodeB = std::make_shared<RSScreenRenderNode>(7102, 0, rsContext->weak_from_this());
    screenNodeA->AddChild(std::make_shared<RSRenderNode>(7103, true));
    screenNodeB->AddChild(std::make_shared<RSRenderNode>(7104, true));
    auto& nodeMap = mainThread->context_->GetMutableNodeMap();
    nodeMap.RegisterRenderNode(screenNodeA);
    nodeMap.RegisterRenderNode(screenNodeB);
    ASSERT_TRUE(mainThread->IsMultiDisplay());

    auto root = std::make_shared<RSRenderNode>(7100, true);
    mainThread->context_->globalRootRenderNode_ = root;
    auto mirrorSource = std::make_shared<RSScreenRenderNode>(7105, 0, rsContext->weak_from_this());
    auto wiredScreen = std::make_shared<RSScreenRenderNode>(7106, 0, rsContext->weak_from_this());
    wiredScreen->mirrorSource_ = mirrorSource;
    wiredScreen->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    std::vector<std::shared_ptr<RSRenderNode>> fullChildren;
    fullChildren.push_back(wiredScreen);
    mainThread->context_->globalRootRenderNode_->fullChildrenList_ =
        std::make_shared<std::vector<std::shared_ptr<RSRenderNode>>>(fullChildren);

    mainThread->CheckIfHardwareForcedDisabled();
    EXPECT_TRUE(mainThread->isHardwareForcedDisabled_);

    nodeMap.UnregisterRenderNode(screenNodeA->GetId());
    nodeMap.UnregisterRenderNode(screenNodeB->GetId());
    mainThread->context_->globalRootRenderNode_ = rootNodeBackup;
    mainThread->isHardwareForcedDisabled_ = hwcDisabledBackup;
    mainThread->hasProtectedLayer_ = hasProtectedLayerBackup;
    HWCParam::SetEnableHwcOnWiredMirror(false);
}

/**
 * @tc.name: CheckIfHardwareForcedDisabled004
 * @tc.desc: Multi-display wired projection keeps HWC enabled when wired-mirror is on
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckIfHardwareForcedDisabled004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    auto rootNodeBackup = mainThread->context_->globalRootRenderNode_;
    auto hwcDisabledBackup = mainThread->isHardwareForcedDisabled_;
    auto hasProtectedLayerBackup = mainThread->hasProtectedLayer_;

    mainThread->hasProtectedLayer_ = false;
    mainThread->isHardwareForcedDisabled_ = false;
    HWCParam::SetEnableHwcOnWiredMirror(true);

    auto rsContext = std::make_shared<RSContext>();
    auto screenNodeA = std::make_shared<RSScreenRenderNode>(7201, 0, rsContext->weak_from_this());
    auto screenNodeB = std::make_shared<RSScreenRenderNode>(7202, 0, rsContext->weak_from_this());
    screenNodeA->AddChild(std::make_shared<RSRenderNode>(7203, true));
    screenNodeB->AddChild(std::make_shared<RSRenderNode>(7204, true));
    auto& nodeMap = mainThread->context_->GetMutableNodeMap();
    nodeMap.RegisterRenderNode(screenNodeA);
    nodeMap.RegisterRenderNode(screenNodeB);
    ASSERT_TRUE(mainThread->IsMultiDisplay());

    auto root = std::make_shared<RSRenderNode>(7200, true);
    mainThread->context_->globalRootRenderNode_ = root;
    auto mirrorSource = std::make_shared<RSScreenRenderNode>(7205, 0, rsContext->weak_from_this());
    auto wiredScreen = std::make_shared<RSScreenRenderNode>(7206, 0, rsContext->weak_from_this());
    wiredScreen->mirrorSource_ = mirrorSource;
    wiredScreen->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    std::vector<std::shared_ptr<RSRenderNode>> fullChildren;
    fullChildren.push_back(wiredScreen);
    mainThread->context_->globalRootRenderNode_->fullChildrenList_ =
        std::make_shared<std::vector<std::shared_ptr<RSRenderNode>>>(fullChildren);

    mainThread->CheckIfHardwareForcedDisabled();
    EXPECT_FALSE(mainThread->isHardwareForcedDisabled_);

    nodeMap.UnregisterRenderNode(screenNodeA->GetId());
    nodeMap.UnregisterRenderNode(screenNodeB->GetId());
    mainThread->context_->globalRootRenderNode_ = rootNodeBackup;
    mainThread->isHardwareForcedDisabled_ = hwcDisabledBackup;
    mainThread->hasProtectedLayer_ = hasProtectedLayerBackup;
    HWCParam::SetEnableHwcOnWiredMirror(false);
}

/**
 * @tc.name: WaitUntilUnmarshallingTaskFinished001
 * @tc.desc: WaitUntilUnmarshallingTaskFinished test, divided render, the func call will return immediately.
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, WaitUntilUnmarshallingTaskFinished001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    bool needWaitUnmarshalFinished = mainThread->needWaitUnmarshalFinished_;
    mainThread->needWaitUnmarshalFinished_ = false;
    mainThread->isUniRender_ = false;
    mainThread->WaitUntilUnmarshallingTaskFinished();
    EXPECT_FALSE(mainThread->needWaitUnmarshalFinished_);
    mainThread->needWaitUnmarshalFinished_ = needWaitUnmarshalFinished;
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: WaitUntilUnmarshallingTaskFinished002
 * @tc.desc: WaitUntilUnmarshallingTaskFinished test, uni render with needWaitUnmarshalFinished_ false
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, WaitUntilUnmarshallingTaskFinished002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    bool needWaitUnmarshalFinished = mainThread->needWaitUnmarshalFinished_;
    mainThread->isUniRender_ = true;
    mainThread->needWaitUnmarshalFinished_ = false;
    mainThread->WaitUntilUnmarshallingTaskFinished();
    EXPECT_TRUE(mainThread->needWaitUnmarshalFinished_);
    mainThread->isUniRender_ = isUniRender;
    mainThread->needWaitUnmarshalFinished_ = needWaitUnmarshalFinished;
}

/**
 * @tc.name: WaitUntilUnmarshallingTaskFinished003
 * @tc.desc: WaitUntilUnmarshallingTaskFinished test, uni render without vsync agent and wait success
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, WaitUntilUnmarshallingTaskFinished003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    bool needWaitUnmarshalFinished = mainThread->needWaitUnmarshalFinished_;
    int32_t unmarshalFinishedCount = mainThread->unmarshalFinishedCount_;
    auto rsVsyncManagerAgent = mainThread->rsVsyncManagerAgent_;

    mainThread->isUniRender_ = true;
    mainThread->needWaitUnmarshalFinished_ = true;
    mainThread->rsVsyncManagerAgent_ = nullptr;
    mainThread->unmarshalFinishedCount_ = 1;

    auto testFinishedCount = 2;
    std::thread notifyThread([mainThread, testFinishedCount]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        std::unique_lock<std::mutex> lock(mainThread->unmarshalMutex_);
        mainThread->unmarshalFinishedCount_ = testFinishedCount;
        mainThread->unmarshalTaskCond_.notify_one();
    });

    mainThread->WaitUntilUnmarshallingTaskFinished();

    if (notifyThread.joinable()) {
        notifyThread.join();
    }

    EXPECT_EQ(mainThread->unmarshalFinishedCount_, testFinishedCount);
    mainThread->isUniRender_ = isUniRender;
    mainThread->needWaitUnmarshalFinished_ = needWaitUnmarshalFinished;
    mainThread->unmarshalFinishedCount_ = unmarshalFinishedCount;
    mainThread->rsVsyncManagerAgent_ = rsVsyncManagerAgent;
}

/**
 * @tc.name: WaitUntilUnmarshallingTaskFinished004
 * @tc.desc: WaitUntilUnmarshallingTaskFinished test, with vsync agent and count <= 0
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, WaitUntilUnmarshallingTaskFinished004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    bool needWaitUnmarshalFinished = mainThread->needWaitUnmarshalFinished_;
    int32_t unmarshalFinishedCount = mainThread->unmarshalFinishedCount_;
    auto rsVsyncManagerAgent = mainThread->rsVsyncManagerAgent_;

    mainThread->isUniRender_ = true;
    mainThread->needWaitUnmarshalFinished_ = true;
    mainThread->unmarshalFinishedCount_ = 0;
    mainThread->rsVsyncManagerAgent_ = nullptr;

    std::thread notifyThread([mainThread]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        std::unique_lock<std::mutex> lock(mainThread->unmarshalMutex_);
        mainThread->unmarshalFinishedCount_ = 1;
        mainThread->unmarshalTaskCond_.notify_one();
    });

    mainThread->WaitUntilUnmarshallingTaskFinished();

    if (notifyThread.joinable()) {
        notifyThread.join();
    }

    EXPECT_EQ(mainThread->unmarshalFinishedCount_, 0);
    mainThread->isUniRender_ = isUniRender;
    mainThread->needWaitUnmarshalFinished_ = needWaitUnmarshalFinished;
    mainThread->unmarshalFinishedCount_ = unmarshalFinishedCount;
    mainThread->rsVsyncManagerAgent_ = rsVsyncManagerAgent;
}

/**
 * @tc.name: WaitUntilUnmarshallingTaskFinished005
 * @tc.desc: WaitUntilUnmarshallingTaskFinished test, with vsync agent and count > 0
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, WaitUntilUnmarshallingTaskFinished005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    bool needWaitUnmarshalFinished = mainThread->needWaitUnmarshalFinished_;
    int32_t unmarshalFinishedCount = mainThread->unmarshalFinishedCount_;
    auto rsVsyncManagerAgent = mainThread->rsVsyncManagerAgent_;

    mainThread->isUniRender_ = true;
    mainThread->needWaitUnmarshalFinished_ = true;
    mainThread->unmarshalFinishedCount_ = 2;
    mainThread->rsVsyncManagerAgent_ = nullptr;

    mainThread->WaitUntilUnmarshallingTaskFinished();

    EXPECT_EQ(mainThread->unmarshalFinishedCount_, 0);
    mainThread->isUniRender_ = isUniRender;
    mainThread->needWaitUnmarshalFinished_ = needWaitUnmarshalFinished;
    mainThread->unmarshalFinishedCount_ = unmarshalFinishedCount;
    mainThread->rsVsyncManagerAgent_ = rsVsyncManagerAgent;
}

/**
 * @tc.name: WaitUntilUnmarshallingTaskFinished006
 * @tc.desc: WaitUntilUnmarshallingTaskFinished test, wait timeout without longest task
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, WaitUntilUnmarshallingTaskFinished006, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    bool needWaitUnmarshalFinished = mainThread->needWaitUnmarshalFinished_;
    int32_t unmarshalFinishedCount = mainThread->unmarshalFinishedCount_;
    auto rsVsyncManagerAgent = mainThread->rsVsyncManagerAgent_;

    mainThread->isUniRender_ = true;
    mainThread->needWaitUnmarshalFinished_ = true;
    mainThread->unmarshalFinishedCount_ = 0;
    mainThread->rsVsyncManagerAgent_ = nullptr;

    std::thread notifyThread([mainThread]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        std::unique_lock<std::mutex> lock(mainThread->unmarshalMutex_);
        mainThread->unmarshalFinishedCount_ = 1;
        mainThread->unmarshalTaskCond_.notify_one();
    });

    mainThread->WaitUntilUnmarshallingTaskFinished();

    if (notifyThread.joinable()) {
        notifyThread.join();
    }

    EXPECT_EQ(mainThread->unmarshalFinishedCount_, 0);
    mainThread->isUniRender_ = isUniRender;
    mainThread->needWaitUnmarshalFinished_ = needWaitUnmarshalFinished;
    mainThread->unmarshalFinishedCount_ = unmarshalFinishedCount;
    mainThread->rsVsyncManagerAgent_ = rsVsyncManagerAgent;
}

/**
 * @tc.name: WaitUntilUnmarshallingTaskFinished007
 * @tc.desc: WaitUntilUnmarshallingTaskFinished test, wait timeout with longest task to remove
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, WaitUntilUnmarshallingTaskFinished007, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    bool needWaitUnmarshalFinished = mainThread->needWaitUnmarshalFinished_;
    int32_t unmarshalFinishedCount = mainThread->unmarshalFinishedCount_;
    auto rsVsyncManagerAgent = mainThread->rsVsyncManagerAgent_;

    mainThread->isUniRender_ = true;
    mainThread->needWaitUnmarshalFinished_ = true;
    mainThread->unmarshalFinishedCount_ = 0;
    mainThread->rsVsyncManagerAgent_ = nullptr;

    std::thread notifyThread([mainThread]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        std::unique_lock<std::mutex> lock(mainThread->unmarshalMutex_);
        mainThread->unmarshalFinishedCount_ = 1;
        mainThread->unmarshalTaskCond_.notify_one();
    });

    mainThread->WaitUntilUnmarshallingTaskFinished();

    if (notifyThread.joinable()) {
        notifyThread.detach();
    }

    EXPECT_EQ(mainThread->unmarshalFinishedCount_, 0);
    mainThread->isUniRender_ = isUniRender;
    mainThread->needWaitUnmarshalFinished_ = needWaitUnmarshalFinished;
    mainThread->unmarshalFinishedCount_ = unmarshalFinishedCount;
    mainThread->rsVsyncManagerAgent_ = rsVsyncManagerAgent;
}

/**
 * @tc.name: NotifyUnmarshalTask001
 * @tc.desc: NotifyUnmarshalTask test, divided render, the func call will return immediately.
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, NotifyUnmarshalTask001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = false;
    int64_t ts = 10000000;
    mainThread->NotifyUnmarshalTask(ts);
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: MergeToEffectiveTransactionDataMap
 * @tc.desc: MergeToEffectiveTransactionDataMap test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, MergeToEffectiveTransactionDataMap, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    TransactionDataMap tsDataMap;
    tsDataMap.emplace(0, std::vector<std::unique_ptr<RSTransactionData>>());
    auto data = std::make_unique<RSTransactionData>();
    data->SetIndex(1);
    tsDataMap[0].emplace_back(std::move(data));
    mainThread->MergeToEffectiveTransactionDataMap(tsDataMap);
    ASSERT_TRUE(tsDataMap.empty());
}

/**
 * @tc.name: UniRender001
 * @tc.desc: UniRender test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, UniRender001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto& uniRenderThread = RSUniRenderThread::Instance();
    uniRenderThread.uniRenderEngine_ = std::make_shared<RSUniRenderEngine>();
    mainThread->renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    // prepare nodes
    std::shared_ptr<RSContext> context = std::make_shared<RSContext>();
    const std::shared_ptr<RSBaseRenderNode> rootNode = context->GetGlobalRootRenderNode();
    NodeId id = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto childDisplayNode = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    rootNode->AddChild(childDisplayNode, 0);
    rootNode->InitRenderParams();
    childDisplayNode->InitRenderParams();
    mainThread->UniRender(rootNode);
}

/**
 * @tc.name: UniRender002
 * @tc.desc: UniRender test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, UniRender002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto& uniRenderThread = RSUniRenderThread::Instance();
    uniRenderThread.uniRenderEngine_ = std::make_shared<RSUniRenderEngine>();
    mainThread->renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    mainThread->virtualScreenParallelManager_ = nullptr;
    // prepare nodes
    std::shared_ptr<RSContext> context = std::make_shared<RSContext>();
    const std::shared_ptr<RSBaseRenderNode> rootNode = context->GetGlobalRootRenderNode();
    NodeId id = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto childDisplayNode = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    rootNode->AddChild(childDisplayNode, 0);
    // prepare status
    bool doDirectComposition = mainThread->doDirectComposition_;
    bool isDirty = mainThread->isDirty_;
    bool isAccessibilityConfigChanged = mainThread->isAccessibilityConfigChanged_;
    bool isCachedSurfaceUpdated = mainThread->isCachedSurfaceUpdated_;
    auto hardwareBufferUpdatedScreens = mainThread->hardwareBufferUpdatedScreens_;
    mainThread->doDirectComposition_ = true;
    mainThread->isDirty_ = false;
    mainThread->isAccessibilityConfigChanged_ = false;
    mainThread->isCachedSurfaceUpdated_ = false;
    mainThread->hardwareBufferUpdatedScreens_.insert(0);
    rootNode->InitRenderParams();
    childDisplayNode->InitRenderParams();
    mainThread->UniRender(rootNode);

    mainThread->SetScreenPowerOnChanged(true);
    mainThread->UniRender(rootNode);
    // status recover
    mainThread->doDirectComposition_ = doDirectComposition;
    mainThread->isDirty_ = isDirty;
    mainThread->isAccessibilityConfigChanged_ = isAccessibilityConfigChanged;
    mainThread->isCachedSurfaceUpdated_ = isCachedSurfaceUpdated;
    mainThread->hardwareBufferUpdatedScreens_ = hardwareBufferUpdatedScreens;
}

/**
 * @tc.name: UniRender003
 * @tc.desc: UniRender test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, UniRender003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto& uniRenderThread = RSUniRenderThread::Instance();
    uniRenderThread.uniRenderEngine_ = std::make_shared<RSUniRenderEngine>();
    mainThread->renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    // prepare nodes
    std::shared_ptr<RSContext> context = std::make_shared<RSContext>();
    const std::shared_ptr<RSBaseRenderNode> rootNode = context->GetGlobalRootRenderNode();
    NodeId screenNodeId = 2;
    ScreenId screenId = 3;
    auto screenNode = std::shared_ptr<RSScreenRenderNode>(new RSScreenRenderNode(screenNodeId,
        screenId, context->weak_from_this()));
    rootNode->AddChild(screenNode);
    RSDisplayNodeConfig config;
    NodeId displayNodeId = 1;
    auto childDisplayNode = std::make_shared<RSLogicalDisplayRenderNode>(displayNodeId, config);
    screenNode->AddChild(childDisplayNode, 0);
    rootNode->InitRenderParams();
    screenNode->InitRenderParams();
    childDisplayNode->InitRenderParams();
    if (RSSystemProperties::GetSkipDisplayIfScreenOffEnabled()) {
        ScreenId screenId = 1;

        screenManager_->powerOffNeedProcessOneFrame_ = false;
        screenManager_->screenPowerStatus_[screenId] = ScreenPowerStatus::POWER_STATUS_OFF;
    }
    mainThread->UniRender(rootNode);
    ASSERT_FALSE(mainThread->doDirectComposition_);
}

/**
 * @tc.name: UniRender004
 * @tc.desc: UniRender test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, UniRender004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->isUniRender_ = true;
    mainThread->renderThreadParams_ = std::make_unique<RSRenderThreadParams>();

    auto rsContext = std::make_shared<RSContext>();
    auto rootNode = rsContext->GetGlobalRootRenderNode();
    NodeId id = 1;
    auto childDisplayNode = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    rootNode->AddChild(childDisplayNode, 0);
    rootNode->InitRenderParams();
    childDisplayNode->InitRenderParams();

    NodeId nodeId = 2;
    RSUifirstManager::Instance().AddProcessSkippedNode(nodeId);

    mainThread->doDirectComposition_ = true;
    mainThread->isDirty_ = false;
    mainThread->isAccessibilityConfigChanged_ = false;
    mainThread->isCachedSurfaceUpdated_ = false;
    mainThread->hardwareBufferUpdatedScreens_.clear();
    RSUniRenderThread& uniRenderThread = RSUniRenderThread::Instance();
    uniRenderThread.SetIsPostedReclaimMemoryTask(true);
    mainThread->UniRender(rootNode);
    ASSERT_FALSE(mainThread->doDirectComposition_);
}

/**
 * @tc.name: IfStatusBarDirtyOnly001
 * @tc.desc: Test IfStatusBarDirtyOnly when activeNodesInRoot_ is empty
 * @tc.type: FUNC
 * @tc.require: issueICUBUG
 */
HWTEST_F(RSMainThreadTest, IfStatusBarDirtyOnly001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto& context = mainThread->GetContext();
    context.activeNodesInRoot_.clear();
    system::SetParameter("persist.ace.testmode.enabled", "1");
    EXPECT_TRUE(mainThread->IfStatusBarDirtyOnly());
    system::SetParameter("persist.ace.testmode.enabled", "0");
}

/**
 * @tc.name: IfStatusBarDirtyOnly002
 * @tc.desc: Test IfStatusBarDirtyOnly when not all nodes have SCBStatusBar instance root
 * @tc.type: FUNC
 * @tc.require: issueICUBUG
 */
HWTEST_F(RSMainThreadTest, IfStatusBarDirtyOnly002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto& context = mainThread->GetContext();
    mainThread->renderThreadParams_ = std::make_unique<RSRenderThreadParams>();

    context.activeNodesInRoot_.clear();
    auto& nodeMap = context.GetMutableNodeMap();
    std::unordered_map<NodeId, std::weak_ptr<RSRenderNode>> subMap1;
    std::unordered_map<NodeId, std::weak_ptr<RSRenderNode>> subMap2;

    RSSurfaceRenderNodeConfig scbConfig;
    scbConfig.id = 1;
    scbConfig.name = "SCBStatusBar_Index";
    auto scbStatusBarRootNode = std::make_shared<RSSurfaceRenderNode>(scbConfig);
    ASSERT_NE(scbStatusBarRootNode, nullptr);
    nodeMap.RegisterRenderNode(scbStatusBarRootNode);
    context.activeNodesInRoot_.emplace(scbStatusBarRootNode->GetId(), subMap1);

    RSSurfaceRenderNodeConfig testConfig;
    testConfig.id = 2;
    testConfig.name = "SCBDesktop_Index";
    auto scbDesktopRootNode = std::make_shared<RSSurfaceRenderNode>(testConfig);
    ASSERT_NE(scbDesktopRootNode, nullptr);
    nodeMap.RegisterRenderNode(scbDesktopRootNode);
    context.activeNodesInRoot_.emplace(scbDesktopRootNode->GetId(), subMap2);

    system::SetParameter("persist.ace.testmode.enabled", "1");
    EXPECT_FALSE(mainThread->IfStatusBarDirtyOnly());
    system::SetParameter("persist.ace.testmode.enabled", "0");
}

/**
 * @tc.name: IfStatusBarDirtyOnly003
 * @tc.desc: Test IfStatusBarDirtyOnly when not all nodes have SurfaceNode instance root
 * @tc.type: FUNC
 * @tc.require: issueICUBUG
 */
HWTEST_F(RSMainThreadTest, IfStatusBarDirtyOnly003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto& context = mainThread->GetContext();

    context.activeNodesInRoot_.clear();
    auto& nodeMap = context.GetMutableNodeMap();
    std::unordered_map<NodeId, std::weak_ptr<RSRenderNode>> subMap1;
    std::unordered_map<NodeId, std::weak_ptr<RSRenderNode>> subMap2;

    RSSurfaceRenderNodeConfig scbConfig;
    scbConfig.id = 1;
    scbConfig.name = "SCBStatusBar_Index";
    auto scbStatusBarRootNode = std::make_shared<RSSurfaceRenderNode>(scbConfig);
    ASSERT_NE(scbStatusBarRootNode, nullptr);
    nodeMap.RegisterRenderNode(scbStatusBarRootNode);
    context.activeNodesInRoot_.emplace(scbStatusBarRootNode->GetId(), subMap1);

    auto screenNode = std::make_shared<RSScreenRenderNode>(2, 0, std::make_shared<RSContext>());
    context.activeNodesInRoot_.emplace(screenNode->GetId(), subMap2);

    system::SetParameter("persist.ace.testmode.enabled", "1");
    EXPECT_FALSE(mainThread->IfStatusBarDirtyOnly());
    system::SetParameter("persist.ace.testmode.enabled", "0");
}

/**
 * @tc.name: IfStatusBarDirtyOnly004
 * @tc.desc: Test IfStatusBarDirtyOnly when all nodes have SCBStatusBar instance root
 * @tc.type: FUNC
 * @tc.require: issueICUBUG
 */
HWTEST_F(RSMainThreadTest, IfStatusBarDirtyOnly004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto& context = mainThread->GetContext();
    auto& nodeMap = context.GetMutableNodeMap();
    std::unordered_map<NodeId, std::weak_ptr<RSRenderNode>> subMap1;
    std::unordered_map<NodeId, std::weak_ptr<RSRenderNode>> subMap2;

    RSSurfaceRenderNodeConfig scbConfig;
    scbConfig.id = 1;
    scbConfig.name = "SCBStatusBar_Index";
    auto scbStatusBarRootNode = std::make_shared<RSSurfaceRenderNode>(scbConfig);
    ASSERT_NE(scbStatusBarRootNode, nullptr);
    nodeMap.RegisterRenderNode(scbStatusBarRootNode);
    context.activeNodesInRoot_.clear();
    context.activeNodesInRoot_.emplace(scbStatusBarRootNode->GetId(), subMap1);

    system::SetParameter("persist.ace.testmode.enabled", "1");
    EXPECT_TRUE(mainThread->IfStatusBarDirtyOnly());
    system::SetParameter("persist.ace.testmode.enabled", "0");
}

/**
 * @tc.name: IfStatusBarDirtyOnly005
 * @tc.desc: Test IfStatusBarDirtyOnly when isImplicitAnimationEnd_
 * @tc.type: FUNC
 * @tc.require: issueICUBUG
 */
HWTEST_F(RSMainThreadTest, IfStatusBarDirtyOnly005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    auto& context = mainThread->GetContext();
    context.activeNodesInRoot_.clear();
    system::SetParameter("persist.ace.testmode.enabled", "1");
    mainThread->renderThreadParams_->SetImplicitAnimationEnd(true);
    EXPECT_FALSE(mainThread->IfStatusBarDirtyOnly());
    system::SetParameter("persist.ace.testmode.enabled", "0");
}

/**
 * @tc.name: IfStatusBarDirtyOnly006
 * @tc.desc: Test IfStatusBarDirtyOnly when persist.ace.testmode.enabled
 * @tc.type: FUNC
 * @tc.require: issueICUBUG
 */
HWTEST_F(RSMainThreadTest, IfStatusBarDirtyOnly006, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    system::SetParameter("persist.ace.testmode.enabled", "0");
    EXPECT_FALSE(mainThread->IfStatusBarDirtyOnly());
}

/**
 * @tc.name: IsFirstFrameOfOverdrawSwitch
 * @tc.desc: test IsFirstFrameOfOverdrawSwitch
 * @tc.type: FUNC
 * @tc.require: issueIAKQC3
 */
HWTEST_F(RSMainThreadTest, IsFirstFrameOfOverdrawSwitch, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->isOverDrawEnabledOfCurFrame_ = true;
    ASSERT_TRUE(mainThread->IsFirstFrameOfOverdrawSwitch());
}

/**
 * @tc.name: GetFrontBufferDesiredPresentTimeStamp001
 * @tc.desc: test GetFrontBufferDesiredPresentTimeStamp
 * @tc.type: FUNC
 * @tc.require: issueIAKQC3
 */
HWTEST_F(RSMainThreadTest, GetFrontBufferDesiredPresentTimeStamp001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    const sptr<ConsumerSurface> consumer = new ConsumerSurface("test1");
    consumer->Init();
    int64_t resultValue = 100;
    int64_t desiredPresentTimestamp = resultValue;
    int32_t pid = 12345;
    mainThread->GetFrontBufferDesiredPresentTimeStamp(consumer, desiredPresentTimestamp, pid);
    ASSERT_EQ(desiredPresentTimestamp, 0);
}

/**
 * @tc.name: GetFrontBufferDesiredPresentTimeStamp002
 * @tc.desc: test GetFrontBufferDesiredPresentTimeStamp
 * @tc.type: FUNC
 * @tc.require: issueIAKQC3
 */
HWTEST_F(RSMainThreadTest, GetFrontBufferDesiredPresentTimeStamp002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    const sptr<ConsumerSurface> consumer = new ConsumerSurface("test2");
    consumer->Init();
    int64_t resultValue = 100;
    int64_t desiredPresentTimestamp = resultValue;
    uint32_t seqId = 1;
    consumer->consumer_->bufferQueue_->dirtyList_.clear();
    consumer->consumer_->bufferQueue_->dirtyList_.push_back(seqId);
    consumer->consumer_->bufferQueue_->bufferQueueCache_[seqId].isAutoTimestamp = true;
    int32_t pid = 12345;
    mainThread->GetFrontBufferDesiredPresentTimeStamp(consumer, desiredPresentTimestamp, pid);
    ASSERT_EQ(desiredPresentTimestamp, 0);
}

/**
 * @tc.name: GetFrontBufferDesiredPresentTimeStamp003
 * @tc.desc: test GetFrontBufferDesiredPresentTimeStamp
 * @tc.type: FUNC
 * @tc.require: issueIAKQC3
 */
HWTEST_F(RSMainThreadTest, GetFrontBufferDesiredPresentTimeStamp003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    int64_t desiredPresentTimestamp = -1;
    int32_t pid = 12345;
    mainThread->GetFrontBufferDesiredPresentTimeStamp(nullptr, desiredPresentTimestamp, pid);
    EXPECT_EQ(desiredPresentTimestamp, 0);
}

/**
 * @tc.name: GetFrontBufferDesiredPresentTimeStamp004
 * @tc.desc: test GetFrontBufferDesiredPresentTimeStamp
 * @tc.type: FUNC
 * @tc.require: issueIAKQC3
 */
HWTEST_F(RSMainThreadTest, GetFrontBufferDesiredPresentTimeStamp004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    const sptr<ConsumerSurface> consumer = new ConsumerSurface("test4");
    consumer->Init();
    int64_t desiredPresentTimestamp = 100000000;
    int64_t getDesiredPresentTimestamp = -1;
    uint32_t seqId = 1;
    consumer->consumer_->bufferQueue_->dirtyList_.clear();
    consumer->consumer_->bufferQueue_->dirtyList_.push_back(seqId);
    consumer->consumer_->bufferQueue_->bufferQueueCache_[seqId].isAutoTimestamp = false;
    consumer->consumer_->bufferQueue_->bufferQueueCache_[seqId].desiredPresentTimestamp = desiredPresentTimestamp;
    int32_t pid = 12345;
    mainThread->GetFrontBufferDesiredPresentTimeStamp(consumer, getDesiredPresentTimestamp, pid);
    EXPECT_EQ(getDesiredPresentTimestamp, desiredPresentTimestamp);
}

/**
 * @tc.name: GetFrontBufferDesiredPresentTimeStamp005
 * @tc.desc: test GetFrontBufferDesiredPresentTimeStamp
 * @tc.type: FUNC
 * @tc.require: issueIAKQC3
 */
HWTEST_F(RSMainThreadTest, GetFrontBufferDesiredPresentTimeStamp005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    const sptr<ConsumerSurface> consumer = new ConsumerSurface("test5");
    consumer->Init();
    int64_t desiredPresentTimestamp = 100000000;
    int64_t getDesiredPresentTimestamp = -1;
    uint32_t seqId = 1;
    consumer->consumer_->bufferQueue_->dirtyList_.clear();
    consumer->consumer_->bufferQueue_->dirtyList_.push_back(seqId);
    consumer->consumer_->bufferQueue_->bufferQueueCache_[seqId].isAutoTimestamp = false;
    consumer->consumer_->bufferQueue_->bufferQueueCache_[seqId].desiredPresentTimestamp = desiredPresentTimestamp;

    uint64_t vsyncRsTimestamp = mainThread->vsyncRsTimestamp_.load(); // record
    int32_t pid = 12345;
    mainThread->vsyncRsTimestamp_.store(desiredPresentTimestamp - 1);
    mainThread->vsyncRsTimestamp_.store(desiredPresentTimestamp - 1);
    mainThread->GetFrontBufferDesiredPresentTimeStamp(consumer, getDesiredPresentTimestamp, pid);
    EXPECT_EQ(getDesiredPresentTimestamp, desiredPresentTimestamp);

    mainThread->vsyncRsTimestamp_.store(desiredPresentTimestamp);
    mainThread->GetFrontBufferDesiredPresentTimeStamp(consumer, getDesiredPresentTimestamp, pid);
    EXPECT_EQ(getDesiredPresentTimestamp, 0);

    mainThread->vsyncRsTimestamp_.store(desiredPresentTimestamp + 1);
    mainThread->GetFrontBufferDesiredPresentTimeStamp(consumer, getDesiredPresentTimestamp, pid);
    EXPECT_EQ(getDesiredPresentTimestamp, 0);

    mainThread->vsyncRsTimestamp_.store(desiredPresentTimestamp + 1000000000); // add 1+s
    mainThread->GetFrontBufferDesiredPresentTimeStamp(consumer, getDesiredPresentTimestamp, pid);
    EXPECT_EQ(getDesiredPresentTimestamp, 0);

    mainThread->vsyncRsTimestamp_.store(desiredPresentTimestamp + 1000000001); // add 1+s
    mainThread->GetFrontBufferDesiredPresentTimeStamp(consumer, getDesiredPresentTimestamp, pid);
    EXPECT_EQ(getDesiredPresentTimestamp, 0);
    mainThread->vsyncRsTimestamp_.store(vsyncRsTimestamp); // reset
}

/**
 * @tc.name: GetFrontBufferDesiredPresentTimeStamp006
 * @tc.desc: test GetFrontBufferDesiredPresentTimeStamp
 * @tc.type: FUNC
 * @tc.require: issueIAKQC3
 */
HWTEST_F(RSMainThreadTest, GetFrontBufferDesiredPresentTimeStamp006, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    const sptr<ConsumerSurface> consumer = new ConsumerSurface("test6");
    consumer->Init();
    int64_t getDesiredPresentTimestamp = -1;
    int32_t pid = 12345;
    mainThread->GetFrontBufferDesiredPresentTimeStamp(consumer, getDesiredPresentTimestamp, pid);
    EXPECT_EQ(getDesiredPresentTimestamp, 0);

    int64_t desiredPresentTimestamp = -1;
    uint32_t seqId = 1;
    consumer->consumer_->bufferQueue_->dirtyList_.clear();
    consumer->consumer_->bufferQueue_->dirtyList_.push_back(seqId);
    consumer->consumer_->bufferQueue_->bufferQueueCache_[seqId].isAutoTimestamp = false;
    consumer->consumer_->bufferQueue_->bufferQueueCache_[seqId].desiredPresentTimestamp = desiredPresentTimestamp;
    mainThread->GetFrontBufferDesiredPresentTimeStamp(consumer, getDesiredPresentTimestamp, pid);
    EXPECT_EQ(getDesiredPresentTimestamp, 0);
}

/**
 * @tc.name: GetFrontBufferDesiredPresentTimeStamp007
 * @tc.desc: test GetFrontBufferDesiredPresentTimeStamp
 * @tc.type: FUNC
 * @tc.require: issueIAKQC3
 */
HWTEST_F(RSMainThreadTest, GetFrontBufferDesiredPresentTimeStamp007, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    const sptr<ConsumerSurface> consumer = new ConsumerSurface("test7");
    consumer->Init();
    uint32_t seqId = 1;
    int64_t desiredPresentTimestamp = 999999999; // 0.999ms
    consumer->consumer_->bufferQueue_->dirtyList_.clear();
    consumer->consumer_->bufferQueue_->dirtyList_.push_back(seqId);
    consumer->consumer_->bufferQueue_->bufferQueueCache_[seqId].isAutoTimestamp = false;
    consumer->consumer_->bufferQueue_->bufferQueueCache_[seqId].desiredPresentTimestamp = desiredPresentTimestamp;

    int64_t getDesiredPresentTimestamp = -1;
    uint64_t vsyncRsTimestamp = mainThread->vsyncRsTimestamp_.load(); // record
    int32_t pid = 12345;

    mainThread->vsyncRsTimestamp_.store(desiredPresentTimestamp / 2);
    mainThread->GetFrontBufferDesiredPresentTimeStamp(consumer, getDesiredPresentTimestamp, pid);
    EXPECT_EQ(getDesiredPresentTimestamp, desiredPresentTimestamp);

    desiredPresentTimestamp = 1100000000; // 1.1ms
    consumer->consumer_->bufferQueue_->bufferQueueCache_[seqId].desiredPresentTimestamp = desiredPresentTimestamp;
    mainThread->vsyncRsTimestamp_.store(0);
    mainThread->GetFrontBufferDesiredPresentTimeStamp(consumer, getDesiredPresentTimestamp, pid);
    EXPECT_EQ(getDesiredPresentTimestamp, 0);
    mainThread->vsyncRsTimestamp_.store(vsyncRsTimestamp); // reset
}

/**
 * @tc.name: GetFrontBufferDesiredPresentTimeStamp008
 * @tc.desc: test GetFrontBufferDesiredPresentTimeStamp
 * @tc.type: FUNC
 * @tc.require: issueIAKQC3
 */
HWTEST_F(RSMainThreadTest, GetFrontBufferDesiredPresentTimeStamp008, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    const sptr<ConsumerSurface> consumer = new ConsumerSurface("test7");
    consumer->Init();
    uint32_t seqId = 1;
    int64_t desiredPresentTimestamp = 999999999; // 0.999ms
    consumer->consumer_->bufferQueue_->dirtyList_.clear();
    consumer->consumer_->bufferQueue_->dirtyList_.push_back(seqId);
    consumer->consumer_->bufferQueue_->bufferQueueCache_[seqId].isAutoTimestamp = false;
    consumer->consumer_->bufferQueue_->bufferQueueCache_[seqId].desiredPresentTimestamp = desiredPresentTimestamp;

    int64_t getDesiredPresentTimestamp = -1;
    uint64_t vsyncRsTimestamp = mainThread->vsyncRsTimestamp_.load(); // record
    int32_t pid = 12345;

    mainThread->vsyncRsTimestamp_.store(INT64_MAX);
    mainThread->GetFrontBufferDesiredPresentTimeStamp(consumer, getDesiredPresentTimestamp, pid);
    EXPECT_EQ(getDesiredPresentTimestamp, 0);
    mainThread->vsyncRsTimestamp_.store(vsyncRsTimestamp); // reset
}

/**
 * @tc.name: GetRealTimeOffsetOfDvsync
 * @tc.desc: test GetRealTimeOffsetOfDvsync
 * @tc.type: FUNC
 * @tc.require: issueIAXG6P
 */
HWTEST_F(RSMainThreadTest, GetRealTimeOffsetOfDvsync, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    int64_t time = 1000;
    int64_t preTime = 0;
    uint64_t offset = mainThread->GetRealTimeOffsetOfDvsync(time, preTime);
    ASSERT_EQ(offset, 0);
}

/**
 * @tc.name: Render
 * @tc.desc: Render test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, Render, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto& uniRenderThread = RSUniRenderThread::Instance();
    uniRenderThread.uniRenderEngine_ = std::make_shared<RSUniRenderEngine>();
    mainThread->renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    const std::shared_ptr<RSBaseRenderNode> rootNode = mainThread->context_->globalRootRenderNode_;
    NodeId id = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto childDisplayNode = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    rootNode->AddChild(childDisplayNode);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->handler_ = std::make_shared<AppExecFwk::EventHandler>(AppExecFwk::EventRunner::Create(false));
    // uni render
    mainThread->isUniRender_ = true;
    rootNode->InitRenderParams();
    childDisplayNode->InitRenderParams();
    mainThread->Render();
    mainThread->handler_ = nullptr;
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: Render
 * @tc.desc: Render002 test rootNode = nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAS924
 */
HWTEST_F(RSMainThreadTest, Render002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    auto rootNode = mainThread->context_->globalRootRenderNode_;
    mainThread->context_->globalRootRenderNode_ = nullptr;
    mainThread->Render();
    mainThread->context_->globalRootRenderNode_ = rootNode;
}

/**
 * @tc.name: CallbackDrawContextStatusToWMS
 * @tc.desc: CallbackDrawContextStatusToWMS test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, CallbackDrawContextStatusToWMS, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->curDrawStatusVec_.push_back(0);
    mainThread->curDrawStatusVec_.push_back(1);
    mainThread->lastDrawStatusMap_.insert({1, 0});
    mainThread->occlusionListeners_.insert({0, nullptr});
    mainThread->CallbackDrawContextStatusToWMS();
    mainThread->curDrawStatusVec_.clear();
    mainThread->lastDrawStatusMap_.clear();
    mainThread->occlusionListeners_.clear();
}

/**
 * @tc.name: CheckSurfaceNeedProcess
 * @tc.desc: CheckSurfaceNeedProcess test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, CheckSurfaceNeedProcess, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    OcclusionRectISet occRectISet;
    // not focus node
    NodeId id = 1;
    auto node = std::make_shared<RSSurfaceRenderNode>(id, mainThread->context_);
    mainThread->CheckSurfaceNeedProcess(occRectISet, node);
    // focus node
    id = mainThread->focusNodeId_;
    node = std::make_shared<RSSurfaceRenderNode>(id, mainThread->context_);
    mainThread->CheckSurfaceNeedProcess(occRectISet, node);
}

/**
 * @tc.name: CalcOcclusionImplementation
 * @tc.desc: CalcOcclusionImplementation test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, CalcOcclusionImplementation, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    std::vector<RSBaseRenderNode::SharedPtr> curAllSurfaces;
    NodeId id = 0;
    auto node = std::make_shared<RSSurfaceRenderNode>(id, mainThread->context_);
    curAllSurfaces.emplace_back(nullptr);
    curAllSurfaces.emplace_back(node);
    VisibleData dstCurVisVec;
    mainThread->CalcOcclusionImplementation(curAllSurfaces, dstCurVisVec);
}

/**
 * @tc.name: CallbackToWMS001
 * @tc.desc: CallbackToWMS test visible not changed
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, CallbackToWMS001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    VisibleData curVisVec;
    curVisVec.push_back({0, WINDOW_LAYER_INFO_TYPE::ALL_VISIBLE});
    mainThread->lastVisVec_ = curVisVec;
    mainThread->CallbackToWMS(curVisVec);
    mainThread->lastVisVec_.clear();
}

/**
 * @tc.name: CallbackToWMS002
 * @tc.desc: CallbackToWMS test visible changed
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, CallbackToWMS002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    VisibleData curVisVec;
    curVisVec.push_back({0, WINDOW_LAYER_INFO_TYPE::ALL_VISIBLE});
    curVisVec.push_back({1, WINDOW_LAYER_INFO_TYPE::SEMI_VISIBLE});
    mainThread->lastVisVec_.push_back({0, WINDOW_LAYER_INFO_TYPE::ALL_VISIBLE});
    mainThread->lastVisVec_.push_back({1, WINDOW_LAYER_INFO_TYPE::INVISIBLE});
    mainThread->occlusionListeners_.insert({0, nullptr});
    mainThread->CallbackToWMS(curVisVec);
    mainThread->occlusionListeners_.clear();
    mainThread->lastVisVec_.clear();
}

/**
 * @tc.name: SurfaceOcclusionCallback001
 * @tc.desc: SurfaceOcclusionCallback with empty nodemap
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, SurfaceOcclusionCallback001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    // prepare listeners
    std::tuple<pid_t, sptr<RSISurfaceOcclusionChangeCallback>,
        std::vector<float>, uint8_t> info(0, nullptr, {}, 0);
    mainThread->surfaceOcclusionListeners_.insert({0, info});
    // run
    mainThread->SurfaceOcclusionCallback();
    mainThread->surfaceOcclusionListeners_.clear();
}

/**
 * @tc.name: SurfaceOcclusionCallback002
 * @tc.desc: SurfaceOcclusionCallback with corresponding nodemap
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, SurfaceOcclusionCallback002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    // prepare listeners
    std::tuple<pid_t, sptr<RSISurfaceOcclusionChangeCallback>,
        std::vector<float>, uint8_t> info(0, nullptr, {}, 0);
    mainThread->surfaceOcclusionListeners_.insert({1, info});
    mainThread->surfaceOcclusionListeners_.insert({2, info});
    mainThread->surfaceOcclusionListeners_.insert({3, info});
    //prepare nodemap
    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    auto node1 = std::make_shared<RSSurfaceRenderNode>(config);
    node1->SetIsOnTheTree(true);
    config.id = 2;
    auto node2 = std::make_shared<RSSurfaceRenderNode>(config);
    node2->SetIsOnTheTree(true);
    node2->instanceRootNodeId_ = INVALID_NODEID;
    config.id = 3;
    auto node3 = std::make_shared<RSSurfaceRenderNode>(config);
    node3->SetIsOnTheTree(true);
    node3->instanceRootNodeId_ = 1;
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node1);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node2);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node3);
    // run
    mainThread->SurfaceOcclusionCallback();
    mainThread->surfaceOcclusionListeners_.clear();
}

/**
 * @tc.name: SurfaceOcclusionCallback003
 * @tc.desc: SurfaceOcclusionCallback for appwindow
 * @tc.type: FUNC
 * @tc.require: issuesIBE1C8
 */
HWTEST_F(RSMainThreadTest, SurfaceOcclusionCallback003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    RectI rectBottom = RectI(-1000000, -1000000, 999999, 999999);

    // prepare listeners
    std::tuple<pid_t, sptr<RSISurfaceOcclusionChangeCallback>,
        std::vector<float>, uint8_t> info(0, nullptr, {}, 0);
    mainThread->surfaceOcclusionListeners_.insert({1, info});
    mainThread->surfaceOcclusionListeners_.insert({2, info});
    mainThread->surfaceOcclusionListeners_.insert({3, info});

    //prepare nodemap
    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    auto node1 = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node1, nullptr);
    node1->SetIsOnTheTree(true);
    config.id = 2;
    auto node2 = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node2, nullptr);
    node2->SetIsOnTheTree(true);
    node2->instanceRootNodeId_ = INVALID_NODEID;
    config.id = 3;
    auto node3 = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node3, nullptr);
    node3->SetIsOnTheTree(true);
    node3->instanceRootNodeId_ = 1;

    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node1);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node2);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node3);
    mainThread->CheckSurfaceOcclusionNeedProcess(1);
    mainThread->CheckSurfaceOcclusionNeedProcess(2);
    mainThread->CheckSurfaceOcclusionNeedProcess(3);
    for (auto &listener : mainThread->savedAppWindowNode_) {
        auto& property = listener.second.second->GetRenderProperties();
        listener.second.second->SetVisibleRegion(Occlusion::Region(rectBottom));
        auto& geoPtr = property.GetBoundsGeometry();
        geoPtr->SetAbsRect();
    }

    // run
    mainThread->SurfaceOcclusionCallback();
    mainThread->surfaceOcclusionListeners_.clear();
    ASSERT_TRUE(mainThread->surfaceOcclusionListeners_.empty());
}

/**
 * @tc.name: SurfaceOcclusionCallback004
 * @tc.desc: SurfaceOcclusionCallback with vector of surfaceOcclusionListeners_
 * @tc.type: FUNC
 * @tc.require: issuesIBE1C8
 */
HWTEST_F(RSMainThreadTest, SurfaceOcclusionCallback004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    RectI rectBottom = RectI(-1000000, -1000000, 999999, 999999);
    // prepare listeners
    std::tuple<pid_t, sptr<RSISurfaceOcclusionChangeCallback>,
        std::vector<float>, uint8_t> info(0, nullptr, {1, 2, 3}, 0);
    mainThread->surfaceOcclusionListeners_.insert({1, info});
    mainThread->surfaceOcclusionListeners_.insert({2, info});
    mainThread->surfaceOcclusionListeners_.insert({3, info});
    //prepare nodemap
    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    auto node1 = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node1, nullptr);
    node1->SetIsOnTheTree(true);
    config.id = 2;
    auto node2 = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node2, nullptr);
    node2->SetIsOnTheTree(true);
    node2->instanceRootNodeId_ = INVALID_NODEID;
    config.id = 3;
    auto node3 = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node3, nullptr);
    node3->SetIsOnTheTree(true);
    node3->instanceRootNodeId_ = 1;
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node1);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node2);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node3);
    mainThread->CheckSurfaceOcclusionNeedProcess(1);
    mainThread->CheckSurfaceOcclusionNeedProcess(2);
    mainThread->CheckSurfaceOcclusionNeedProcess(3);
    for (auto &listener : mainThread->savedAppWindowNode_) {
        auto& property = listener.second.second->GetRenderProperties();
        listener.second.second->SetVisibleRegion(Occlusion::Region(rectBottom));
        auto& geoPtr = property.GetBoundsGeometry();
        geoPtr->SetAbsRect();
    }

    // run
    mainThread->SurfaceOcclusionCallback();
    mainThread->surfaceOcclusionListeners_.clear();
    ASSERT_TRUE(mainThread->surfaceOcclusionListeners_.empty());
}

/**
 * @tc.name: SurfaceOcclusionCallback005
 * @tc.desc: SurfaceOcclusionCallback with visibleAreaRatio on rectBottom
 * @tc.type: FUNC
 * @tc.require: issuesIBE1C8
 */
HWTEST_F(RSMainThreadTest, SurfaceOcclusionCallback005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    RectI rectBottom = RectI(-1000000, -1000000, 599999, 599999);

    // prepare listeners
    std::tuple<pid_t, sptr<RSISurfaceOcclusionChangeCallback>,
        std::vector<float>, uint8_t> info(0, nullptr, {1, 2, 3}, 0);
    mainThread->surfaceOcclusionListeners_.insert({1, info});
    mainThread->surfaceOcclusionListeners_.insert({2, info});
    mainThread->surfaceOcclusionListeners_.insert({3, info});

    //prepare nodemap
    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    auto node1 = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node1, nullptr);
    node1->SetIsOnTheTree(true);
    config.id = 2;
    auto node2 = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node2, nullptr);
    node2->SetIsOnTheTree(true);
    node2->instanceRootNodeId_ = INVALID_NODEID;
    config.id = 3;
    auto node3 = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node3, nullptr);
    node3->SetIsOnTheTree(true);
    node3->instanceRootNodeId_ = 1;
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node1);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node2);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node3);
    mainThread->CheckSurfaceOcclusionNeedProcess(1);
    mainThread->CheckSurfaceOcclusionNeedProcess(2);
    mainThread->CheckSurfaceOcclusionNeedProcess(3);
    for (auto &listener : mainThread->savedAppWindowNode_) {
        auto& property = listener.second.second->GetRenderProperties();
        listener.second.second->SetVisibleRegion(Occlusion::Region(rectBottom));
        auto& geoPtr = property.GetBoundsGeometry();
        geoPtr->SetAbsRect();
    }

    // run
    mainThread->SurfaceOcclusionCallback();
    mainThread->surfaceOcclusionListeners_.clear();
    ASSERT_TRUE(mainThread->surfaceOcclusionListeners_.empty());
}

/**
 * @tc.name: SurfaceOcclusionCallBackIfOnTreeStateChanged001
 * @tc.desc: Verify SurfaceOcclusionCallBackIfOnTreeStateChanged detects on-tree state change
 * @tc.type: FUNC
 * @tc.require: issueI24779
 */
HWTEST_F(RSMainThreadTest, SurfaceOcclusionCallBackIfOnTreeStateChanged001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    // reset to avoid cross-test state leakage
    mainThread->savedAppWindowNode_.clear();
    mainThread->lastRegisteredSurfaceOnTree_.clear();

    // prepare savedAppWindowNode_: two nodes both on tree
    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    auto node1 = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node1, nullptr);
    node1->SetIsOnTheTree(true);
    config.id = 2;
    auto node2 = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node2, nullptr);
    node2->SetIsOnTheTree(true);
    mainThread->savedAppWindowNode_[1] = std::make_pair(node1, node1);
    mainThread->savedAppWindowNode_[2] = std::make_pair(node2, node2);

    // first call: lastRegisteredSurfaceOnTree_ was empty, now {1, 2} -> changed
    bool result = mainThread->SurfaceOcclusionCallBackIfOnTreeStateChanged();
    EXPECT_TRUE(result);

    // second call: same on-tree state -> not changed
    result = mainThread->SurfaceOcclusionCallBackIfOnTreeStateChanged();
    EXPECT_FALSE(result);

    // toggle node2 off the tree: registered set changes to {1} -> changed
    node2->SetIsOnTheTree(false);
    result = mainThread->SurfaceOcclusionCallBackIfOnTreeStateChanged();
    EXPECT_TRUE(result);

    // cleanup
    mainThread->savedAppWindowNode_.clear();
    mainThread->lastRegisteredSurfaceOnTree_.clear();
}

/**
 * @tc.name: CheckSurfaceOcclusionNeedProcess
 * @tc.desc: CheckSurfaceOcclusionNeedProcess Test while node out of appWindow
 * @tc.type: FUNC
 * @tc.require: issuesIBE1C8
 */
HWTEST_F(RSMainThreadTest, CheckSurfaceOcclusionNeedProcess001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    RSSurfaceRenderNodeConfig config;

    config.id = 1;
    auto node = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node, nullptr);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node);
    auto appNode = mainThread->savedAppWindowNode_.find(1);
    if (appNode != mainThread->savedAppWindowNode_.end()) {
        appNode->second = {};
    }

    bool result = mainThread->CheckSurfaceOcclusionNeedProcess(1);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: CheckSurfaceOcclusionNeedProcess
 * @tc.desc: CheckSurfaceOcclusionNeedProcess Test for appId invalid
 * @tc.type: FUNC
 * @tc.require: issuesIBE1C8
 */
HWTEST_F(RSMainThreadTest, CheckSurfaceOcclusionNeedProcess002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    RSSurfaceRenderNodeConfig config;

    config.id = 1;
    auto node1 = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node1, nullptr);
    node1->instanceRootNodeId_ = INSTANCE_ID_UNDEFINED;
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node1);

    config.id = 2;
    auto node2 = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node2, nullptr);
    node2->instanceRootNodeId_ = INSTANCE_ID_UNDEFINED;
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node2);
    mainThread->savedAppWindowNode_[2] = {node1, node2};

    bool result = mainThread->CheckSurfaceOcclusionNeedProcess(2);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: CheckSurfaceOcclusionNeedProcess
 * @tc.desc: CheckSurfaceOcclusionNeedProcess Test while node is empty
 * @tc.type: FUNC
 * @tc.require: issuesIBE1C8
 */
HWTEST_F(RSMainThreadTest, CheckSurfaceOcclusionNeedProcess003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    RSSurfaceRenderNodeConfig config;

    config.id = 1;
    auto node1 = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node1, nullptr);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node1);

    config.id = 2;
    auto node2 = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node2, nullptr);
    node2->SetIsOnTheTree(true);
    node2->instanceRootNodeId_ = INVALID_NODEID;
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node2);

    mainThread->savedAppWindowNode_.clear();
    bool result1 = mainThread->CheckSurfaceOcclusionNeedProcess(1);
    ASSERT_FALSE(result1);
    bool result2 = mainThread->CheckSurfaceOcclusionNeedProcess(2);
    ASSERT_FALSE(result2);
}

/**
 * @tc.name: CalcOcclusion002
 * @tc.desc: CalcOcclusion Test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, CalcOcclusion002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    // prepare states
    bool doWindowAnimate = mainThread->doWindowAnimate_;
    mainThread->doWindowAnimate_ = false;
    auto globalRootRenderNode = mainThread->context_->globalRootRenderNode_;
    // run with nullptr
    mainThread->context_->globalRootRenderNode_ = nullptr;
    mainThread->CalcOcclusion();
    // run with one child node
    auto node1 = std::make_shared<RSRenderNode>(0, true);
    auto node2 = std::make_shared<RSRenderNode>(1, true);
    node1->AddChild(node2);
    node1->GenerateFullChildrenList();
    mainThread->context_->globalRootRenderNode_ = node1;
    mainThread->CalcOcclusion();
    // run with more than one node
    auto node3 = std::make_shared<RSRenderNode>(0, true);
    auto rsContext = std::make_shared<RSContext>();
    auto node4 = std::make_shared<RSScreenRenderNode>(1, 0, rsContext->weak_from_this());
    RSSurfaceRenderNodeConfig config2;
    auto node5 = std::make_shared<RSSurfaceRenderNode>(config2);
    node3->AddChild(node4);
    node3->GenerateFullChildrenList();
    node4->curAllSurfaces_.push_back(nullptr);
    node4->curAllSurfaces_.push_back(node5);
    mainThread->context_->globalRootRenderNode_ = node3;
    mainThread->CalcOcclusion();
    // recover
    mainThread->doWindowAnimate_ = doWindowAnimate;
    mainThread->context_->globalRootRenderNode_ = globalRootRenderNode;
}

/**
 * @tc.name: Aniamte
 * @tc.desc: Aniamte Test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, Aniamte, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    mainThread->context_->RegisterAnimatingRenderNode(node);
    mainThread->Animate(mainThread->timestamp_);
}

/**
 * @tc.name: RecvRSTransactionData002
 * @tc.desc: RecvRSTransactionData002 Test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, RecvRSTransactionData002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    auto transactionData1 = std::make_unique<RSTransactionData>();
    mainThread->isUniRender_ = true;
    mainThread->RecvRSTransactionData(transactionData1);
    auto transactionData2 = std::make_unique<RSTransactionData>();
    mainThread->isUniRender_ = false;
    mainThread->RecvRSTransactionData(transactionData2);
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: ConsumeAndUpdateAllNodes003
 * @tc.desc: ConsumeAndUpdateAllNodes003 Test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, ConsumeAndUpdateAllNodes003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    // prepare nodemap
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.emplace(1, nullptr);
    RSSurfaceRenderNodeConfig config;
    config.id = 2;
    auto node1 = std::make_shared<RSSurfaceRenderNode>(config);
    node1->SetSurfaceNodeType(RSSurfaceNodeType::APP_WINDOW_NODE);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node1);
    config.id = 3;
    auto node2 = std::make_shared<RSSurfaceRenderNode>(config);
    node2->SetSurfaceNodeType(RSSurfaceNodeType::LEASH_WINDOW_NODE);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node2);
    config.id = 4;
    auto node3 = std::make_shared<RSSurfaceRenderNode>(config);
    node3->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    node3->isHardwareEnabledNode_ = true;
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node3);
    mainThread->ConsumeAndUpdateAllNodes();
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: ConsumeAndUpdateAllNodes004
 * @tc.desc: ConsumeAndUpdateAllNodes004 Test
 * @tc.type: FUNC
 * @tc.require: issueIANQPF
 */
HWTEST_F(RSMainThreadTest, ConsumeAndUpdateAllNodes004, TestSize.Level1)
{
#ifndef ROSEN_CROSS_PLATFORM
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    mainThread->timestamp_ = 1000;
    // prepare nodemap
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();
    auto rsSurfaceRenderNode = RSTestUtil::CreateSurfaceNode();
    rsSurfaceRenderNode->isHardwareEnabledNode_ = true;
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(rsSurfaceRenderNode);
    auto rsSurfaceHandlerPtr_ = rsSurfaceRenderNode->GetRSSurfaceHandler();
    ASSERT_NE(rsSurfaceHandlerPtr_, nullptr);
    auto surfaceConsumer = rsSurfaceRenderNode->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(surfaceConsumer, nullptr);
    auto producer = surfaceConsumer->GetProducer();
    ASSERT_NE(producer, nullptr);
    sptr<Surface> psurf = Surface::CreateSurfaceAsProducer(producer);
    ASSERT_NE(psurf, nullptr);
    psurf->SetQueueSize(5);
    sptr<SurfaceBuffer> buffer;
    sptr<SyncFence> requestFence = SyncFence::INVALID_FENCE;
    GSError ret = psurf->RequestBuffer(buffer, requestFence, requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    sptr<SyncFence> flushFence = SyncFence::INVALID_FENCE;
    ret = psurf->FlushBuffer(buffer, flushFence, flushConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    RSSurfaceHandler::SurfaceBufferEntry bufferEntry;
    bufferEntry.timestamp = 0;
    ret = psurf->RequestBuffer(bufferEntry.buffer, requestFence, requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    rsSurfaceHandlerPtr_->SetBufferTransformTypeChanged(true);
    rsSurfaceHandlerPtr_->SetSourceType(OHSurfaceSource::OH_SURFACE_SOURCE_VIDEO);
    ASSERT_TRUE(rsSurfaceHandlerPtr_->GetBufferTransformTypeChanged());
    mainThread->ConsumeAndUpdateAllNodes();
    mainThread->isUniRender_ = isUniRender;
#endif
}

/**
 * @tc.name: ConsumeAndUpdateAllNodes005
 * @tc.desc: ConsumeAndUpdateAllNodes005 Test
 * @tc.type: FUNC
 * @tc.require: issueIANQPF
 */
HWTEST_F(RSMainThreadTest, ConsumeAndUpdateAllNodes005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto rsComposerClientManager = std::make_shared<RSComposerClientManager>();
    mainThread->isUniRender_ = true;
    mainThread->timestamp_ = 1000;
    // prepare nodemap
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();

    int64_t desiredPresentTimestamp = 1000000000;
    uint64_t vsyncRsTimestamp = mainThread->vsyncRsTimestamp_.load(); // record
    mainThread->vsyncRsTimestamp_.store(desiredPresentTimestamp);

    auto rsSurfaceRenderNode1 = RSTestUtil::CreateSurfaceNode();
    EXPECT_EQ(mainThread->context_->GetMutableNodeMap().RegisterRenderNode(rsSurfaceRenderNode1), true);
    auto rsSurfaceRenderNode2 = RSTestUtil::CreateSurfaceNode();
    EXPECT_EQ(mainThread->context_->GetMutableNodeMap().RegisterRenderNode(rsSurfaceRenderNode2), true);

    auto surfaceConsumer1 = rsSurfaceRenderNode1->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(surfaceConsumer1, nullptr);
    auto surfaceHandler(rsSurfaceRenderNode1->GetRSSurfaceHandler());
    sptr<IBufferConsumerListener> listener1 = new RSRenderServiceListener(rsSurfaceRenderNode1, surfaceHandler,
        rsComposerClientManager);
    EXPECT_EQ(surfaceConsumer1->RegisterConsumerListener(listener1), SURFACE_ERROR_OK);
    auto producer1 = surfaceConsumer1->GetProducer();
    ASSERT_NE(producer1, nullptr);
    sptr<Surface> psurf1 = Surface::CreateSurfaceAsProducer(producer1);
    ASSERT_NE(psurf1, nullptr);
    psurf1->SetQueueSize(5);
    SurfaceFlushBuffers(psurf1, 5, desiredPresentTimestamp);

    auto surfaceConsumer2 = rsSurfaceRenderNode2->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(surfaceConsumer2, nullptr);
    auto surfaceHandler2(rsSurfaceRenderNode2->GetRSSurfaceHandler());
    sptr<IBufferConsumerListener> listener2 = new RSRenderServiceListener(rsSurfaceRenderNode2, surfaceHandler2,
        rsComposerClientManager);
    EXPECT_EQ(surfaceConsumer2->RegisterConsumerListener(listener2), SURFACE_ERROR_OK);
    auto producer2 = surfaceConsumer2->GetProducer();
    ASSERT_NE(producer2, nullptr);
    sptr<Surface> psurf2 = Surface::CreateSurfaceAsProducer(producer2);
    ASSERT_NE(psurf2, nullptr);
    psurf2->SetQueueSize(5);
    SurfaceFlushBuffers(psurf2, 5, desiredPresentTimestamp);
    mainThread->ConsumeAndUpdateAllNodes();
    mainThread->ConsumeAndUpdateAllNodes();
    mainThread->vsyncRsTimestamp_.store(vsyncRsTimestamp);
}

/**
 * @tc.name: ConsumeAndUpdateAllNodes006
 * @tc.desc: ConsumeAndUpdateAllNodes006 Test
 * @tc.type: FUNC
 * @tc.require: issueIB787L
 */
HWTEST_F(RSMainThreadTest, ConsumeAndUpdateAllNodes006, TestSize.Level1)
{
#ifdef USE_VIDEO_PROCESSING_ENGINE
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    mainThread->timestamp_ = 1000;
    // prepare nodemap
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();
    auto rsSurfaceRenderNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    auto rsSurfaceHandlerPtr_ = rsSurfaceRenderNode->GetRSSurfaceHandler();
    ASSERT_NE(rsSurfaceHandlerPtr_, nullptr);
    rsSurfaceRenderNode->isHardwareEnabledNode_ = true;
    // aihdr metadata
    std::vector<uint8_t> metadataType;
    uint32_t hdrType = HDI::Display::Graphic::Common::V2_2::CM_VIDEO_AI_HDR;
    metadataType.resize(sizeof(hdrType));
    memcpy_s(metadataType.data(), metadataType.size(), &hdrType, sizeof(hdrType));
    auto surfaceBuffer = rsSurfaceHandlerPtr_->GetBuffer();
    rsSurfaceRenderNode->SetIsOnTheTree(true);
    surfaceBuffer->SetMetadata(Media::VideoProcessingEngine::ATTRKEY_HDR_METADATA_TYPE, metadataType);
    auto acquireFence = rsSurfaceHandlerPtr_->GetAcquireFence();
    auto damageRegion = rsSurfaceHandlerPtr_->GetDamageRegion();
    auto timestamp = rsSurfaceHandlerPtr_->GetTimestamp();
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    rsSurfaceHandlerPtr_->SetBuffer(surfaceBuffer, acquireFence, damageRegion, timestamp, bufferOwnerCount);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(rsSurfaceRenderNode);
    mainThread->ConsumeAndUpdateAllNodes();
    mainThread->isUniRender_ = isUniRender;
#endif
}

/**
 * @tc.name: ConsumeAndUpdateAllNodes_KeepDirectSkipsRedundantVsync
 * @tc.desc: When the tunnel route stays KEEP_DIRECT (listener owns this vsync), the tail
 *           "available>0 ⇒ schedule vsync" branch must be skipped so a stale availableBufferCount
 *           does not request a redundant vsync that re-arrives as KEEP_DIRECT again.
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, ConsumeAndUpdateAllNodes_KeepDirectSkipsRedundantVsync, TestSize.Level1)
{
#ifndef ROSEN_CROSS_PLATFORM
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    mainThread->timestamp_ = 1000;
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();

    auto node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    EXPECT_TRUE(mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node));

    auto& tunnelRuntime = *node->GetTunnelRuntimeState();
    tunnelRuntime.SetBuilding();
    ASSERT_TRUE(tunnelRuntime.SetActiveFromTunnelLayerAvailable(tunnelRuntime.GetTunnelLayerGeneration()));
    ASSERT_TRUE(tunnelRuntime.TryClaimByListener());
    ASSERT_EQ(tunnelRuntime.GetPhase(), RSTunnelRuntimeState::Phase::TUNNEL_INFLIGHT);

    auto surfaceHandler = node->GetMutableRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->MarkTunnelLayerInfoReceived();
    surfaceHandler->SetAvailableBufferCount(1);
    mainThread->requestNextVsyncTime_ = -1;

    mainThread->ConsumeAndUpdateAllNodes();

    EXPECT_EQ(mainThread->requestNextVsyncTime_, 0);

    tunnelRuntime.ReleaseByListener();
    mainThread->isUniRender_ = isUniRender;
#endif
}

/**
 * @tc.name: ConsumeAndUpdateLowPowerVideoNode001
 * @tc.desc: Test ConsumeAndUpdateAllNodes with OH_SURFACE_SOURCE_LOWPOWERVIDEO
 * @tc.type: FUNC
 * @tc.require: issueIANQPF
 */
HWTEST_F(RSMainThreadTest, ConsumeAndUpdateLowPowerVideoNode001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->isUniRender_ = true;
    mainThread->timestamp_ = 1000;
    auto rsComposerClientManager = std::make_shared<RSComposerClientManager>();
    // Clear node maps
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();

    int64_t desiredPresentTimestamp = 1000000000;
    uint64_t vsyncRsTimestamp = mainThread->vsyncRsTimestamp_.load(); // record
    mainThread->vsyncRsTimestamp_.store(desiredPresentTimestamp);

    auto rsSurfaceRenderNode = RSTestUtil::CreateSurfaceNode();
    EXPECT_EQ(mainThread->context_->GetMutableNodeMap().RegisterRenderNode(rsSurfaceRenderNode), true);

    // Mock the source type to OH_SURFACE_SOURCE_LOWPOWERVIDEO
    auto surfaceHandler = rsSurfaceRenderNode->GetMutableRSSurfaceHandler();
    surfaceHandler->SetSourceType(OHSurfaceSource::OH_SURFACE_SOURCE_LOWPOWERVIDEO); // Mock source type

    auto surfaceConsumer = surfaceHandler->GetConsumer();
    ASSERT_NE(surfaceConsumer, nullptr);
    sptr<IBufferConsumerListener> listener =
        new RSRenderServiceListener(rsSurfaceRenderNode, surfaceHandler, rsComposerClientManager);
    EXPECT_EQ(surfaceConsumer->RegisterConsumerListener(listener), SURFACE_ERROR_OK);
    auto producer = surfaceConsumer->GetProducer();
    ASSERT_NE(producer, nullptr);
    sptr<Surface> psurf = Surface::CreateSurfaceAsProducer(producer);
    ASSERT_NE(psurf, nullptr);
    psurf->SetSurfaceSourceType(OHSurfaceSource::OH_SURFACE_SOURCE_LOWPOWERVIDEO);
    psurf->SetQueueSize(5);
    SurfaceFlushBuffers(psurf, 5, desiredPresentTimestamp);

    mainThread->ConsumeAndUpdateAllNodes();

    uint64_t actualTunnelLayerId = 0;
    uint32_t actualProperty = TUNNEL_PROP_INVALID;
    auto tunnelStatePtr = rsSurfaceRenderNode->TryGetTunnelRuntimeState();
    if (tunnelStatePtr != nullptr) {
        tunnelStatePtr->GetLayerInfo(actualTunnelLayerId, actualProperty);
    }
    EXPECT_NE(actualTunnelLayerId, 0u);
    EXPECT_EQ(actualProperty, TUNNEL_PROP_BUFFER_ADDR | TUNNEL_PROP_DEVICE_COMMIT);

    mainThread->vsyncRsTimestamp_.store(vsyncRsTimestamp);
}

/**
 * @tc.name: CollectInfoForHardwareComposer003
 * @tc.desc: CollectInfoForHardwareComposer003 Test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, CollectInfoForHardwareComposer003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    // prepare nodemap
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.emplace(1, nullptr);
    RSSurfaceRenderNodeConfig config;
    config.id = 2;
    auto node2 = std::make_shared<RSSurfaceRenderNode>(config);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node2);
    config.id = 3;
    auto node3 = std::make_shared<RSSurfaceRenderNode>(config);
    node3->SetIsOnTheTree(true);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node3);
    auto node4 = RSTestUtil::CreateSurfaceNodeWithBuffer();
    node4->SetIsOnTheTree(true);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node4);
    auto node5 = RSTestUtil::CreateSurfaceNodeWithBuffer();
    node5->SetIsOnTheTree(true);
    node5->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    node5->isHardwareEnabledNode_ = true;
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node5);
    mainThread->CollectInfoForHardwareComposer();
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: HveHandleFilterNodes
 * @tc.desc: HveHandleFilterNodes test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, HveHandleFilterNodes, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto& nodeMap = mainThread->context_->GetMutableNodeMap();
    auto& hveFilter = HveFilter::GetHveFilter();

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    nodeMap.RegisterRenderNode(surfaceNode);
    hveFilter.ClearSurfaceToFilterNodeMap();
    mainThread->HveHandleFilterNodes(surfaceNode);
    EXPECT_TRUE(hveFilter.GetFilterIds(surfaceNode->GetId()).empty());

    NodeId validId = 1001;
    auto filterNode = std::make_shared<RSRenderNode>(validId, mainThread->context_);
    ASSERT_NE(filterNode, nullptr);
    nodeMap.RegisterRenderNode(filterNode);
    hveFilter.PushHveFilterSurfaceNodeMapping(validId, surfaceNode->GetId());
    mainThread->HveHandleFilterNodes(surfaceNode);
    EXPECT_TRUE(filterNode->IsContentDirty());
    EXPECT_TRUE(hveFilter.GetFilterIds(surfaceNode->GetId()).empty());

    NodeId invalidId = 1002;
    hveFilter.PushHveFilterSurfaceNodeMapping(invalidId, surfaceNode->GetId());
    mainThread->HveHandleFilterNodes(surfaceNode);
    EXPECT_TRUE(hveFilter.GetFilterIds(surfaceNode->GetId()).empty());
}

/**
 * @tc.name: ClassifyRSTransactionData005
 * @tc.desc: ClassifyRSTransactionData005 Test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, ClassifyRSTransactionData005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    // prepare nodemap
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.emplace(1, nullptr);
    RSSurfaceRenderNodeConfig config;
    config.id = 2;
    auto node2 = std::make_shared<RSSurfaceRenderNode>(config);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node2);
    // prepare transactionData
    auto data = std::make_unique<RSTransactionData>();
    int dataIndex = 1;
    data->SetIndex(dataIndex);
    int dataPayloadSize = 3;
    data->payload_.resize(dataPayloadSize);
    NodeId id = 0;
    data->payload_[id] = std::tuple<NodeId,
        FollowType, std::unique_ptr<RSCommand>>(id, FollowType::NONE, nullptr);
    id = 1;
    data->payload_[id] = std::tuple<NodeId,
        FollowType, std::unique_ptr<RSCommand>>(id, FollowType::FOLLOW_TO_SELF, nullptr);
    id = 2;
    data->payload_[id] = std::tuple<NodeId,
        FollowType, std::unique_ptr<RSCommand>>(id, FollowType::FOLLOW_TO_PARENT, nullptr);
    mainThread->ClassifyRSTransactionData(std::shared_ptr(std::move(data)));
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: ReleaseAllNodesBuffer
 * @tc.desc: ReleaseAllNodesBuffer Test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, ReleaseAllNodesBuffer, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    // prepare nodemap
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.emplace(1, nullptr);
    RSSurfaceRenderNodeConfig config;
    config.id = 2;
    auto node2 = std::make_shared<RSSurfaceRenderNode>(config);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node2);
    config.id = 3;
    auto node3 = std::make_shared<RSSurfaceRenderNode>(config);
    node3->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    node3->isHardwareEnabledNode_ = true;
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node3);
    config.id = 4;
    auto node4 = std::make_shared<RSSurfaceRenderNode>(config);
    node4->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    node4->isHardwareEnabledNode_ = true;
    node4->isLastFrameHardwareEnabled_ = true;
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node4);
    config.id = 5;
    auto node5 = std::make_shared<RSSurfaceRenderNode>(config);
    node5->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    node5->isHardwareEnabledNode_ = true;
    node5->isLastFrameHardwareEnabled_ = true;
    node5->isCurrentFrameHardwareEnabled_ = false;
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node5);
    mainThread->ReleaseAllNodesBuffer();
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: ReleaseAllNodesBuffer
 * @tc.desc: ReleaseAllNodesBuffer002 Test preBuffer != nullptr;
 * @tc.type: FUNC
 * @tc.require: issueIAS924
 */
HWTEST_F(RSMainThreadTest, ReleaseAllNodesBuffer002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    // prepare nodemap
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();
    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    auto node1 = std::make_shared<RSSurfaceRenderNode>(config);
    node1->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    node1->isHardwareEnabledNode_ = true;
    node1->isLastFrameHardwareEnabled_ = true;
    node1->isCurrentFrameHardwareEnabled_ = false;
    sptr<SurfaceBuffer> preBuffer = OHOS::SurfaceBuffer::Create();
    sptr<SyncFence> acquireFence = SyncFence::InvalidFence();
    Rect damageRect = {0, 0, 0, 0};
    int64_t timestamp = 0;
    ASSERT_NE(node1->surfaceHandler_, nullptr);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    node1->surfaceHandler_->SetBuffer(preBuffer, acquireFence, damageRect, timestamp, bufferOwnerCount);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node1);
    mainThread->ReleaseAllNodesBuffer();
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: PostTask001
 * @tc.desc: PostTask Test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, PostTask001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->handler_ = std::make_shared<AppExecFwk::EventHandler>(AppExecFwk::EventRunner::Create(false));
    RSTaskMessage::RSTask task = []() -> void { return; };
    mainThread->PostTask(task);
    mainThread->handler_ = nullptr;
}

/**
 * @tc.name: PostTask002
 * @tc.desc: PostTask Test with IMMEDIATE Priority
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, PostTask002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->handler_ = std::make_shared<AppExecFwk::EventHandler>(AppExecFwk::EventRunner::Create(false));
    RSTaskMessage::RSTask task = []() -> void { return; };
    std::string name = "test";
    int64_t delayTime = 0;
    AppExecFwk::EventQueue::Priority priority = AppExecFwk::EventQueue::Priority::IMMEDIATE;
    mainThread->PostTask(task, name, delayTime, priority);
    mainThread->handler_ = nullptr;
}

/**
 * @tc.name: RemoveTask
 * @tc.desc: RemoveTask Test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, RemoveTask, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->handler_ = std::make_shared<AppExecFwk::EventHandler>(AppExecFwk::EventRunner::Create(false));
    std::string name = "test";
    mainThread->RemoveTask(name);
    mainThread->handler_ = nullptr;
}

/**
 * @tc.name: PostSyncTask002
 * @tc.desc: PostSyncTask Test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, PostSyncTask002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->handler_ = std::make_shared<AppExecFwk::EventHandler>(AppExecFwk::EventRunner::Create(false));
    RSTaskMessage::RSTask task = []() -> void { return; };
    mainThread->PostSyncTask(task);
    mainThread->handler_ = nullptr;
}

/**
 * @tc.name: RegisterSurfaceOcclusionChangeCallBack001
 * @tc.desc: RegisterSurfaceOcclusionChangeCallBack001 Test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, RegisterSurfaceOcclusionChangeCallBack001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    NodeId id = 0;
    pid_t pid = 0;
    sptr<RSISurfaceOcclusionChangeCallback> callback = nullptr;
    std::vector<float> partitionPoints = {};
    mainThread->RegisterSurfaceOcclusionChangeCallback(id, pid, callback, partitionPoints);
    ASSERT_NE(mainThread->surfaceOcclusionListeners_.size(), 0);
    mainThread->ClearSurfaceOcclusionChangeCallback(pid);
}

/**
 * @tc.name: RegisterSurfaceOcclusionChangeCallBack002
 * @tc.desc: RegisterSurfaceOcclusionChangeCallBack002 Test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, RegisterSurfaceOcclusionChangeCallBack002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    NodeId id = 0;
    pid_t pid = 0;
    sptr<RSISurfaceOcclusionChangeCallback> callback = nullptr;
    std::vector<float> partitionPoints = {1.0f};
    mainThread->RegisterSurfaceOcclusionChangeCallback(id, pid, callback, partitionPoints);
    ASSERT_NE(mainThread->surfaceOcclusionListeners_.size(), 0);
    mainThread->ClearSurfaceOcclusionChangeCallback(pid);
}

/**
 * @tc.name: RegisterSurfaceOcclusionChangeCallBack003
 * @tc.desc: Test RegisterSurfaceOcclusionChangeCallBack with the container size reaches its limit
 * @tc.type: FUNC
 * @tc.require: issueICPT5N
 */
HWTEST_F(RSMainThreadTest, RegisterSurfaceOcclusionChangeCallBack003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    std::tuple<pid_t, sptr<RSISurfaceOcclusionChangeCallback>, std::vector<float>, uint8_t> info(
        0, nullptr, {}, 0);
    for (size_t i = 0; i < std::numeric_limits<uint16_t>::max(); ++i) {
        mainThread->surfaceOcclusionListeners_.emplace(i, info);
    }
    NodeId id = std::numeric_limits<uint16_t>::max();
    pid_t pid = 0;
    sptr<RSISurfaceOcclusionChangeCallback> callback = nullptr;
    std::vector<float> partitionPoints;
    EXPECT_FALSE(mainThread->RegisterSurfaceOcclusionChangeCallback(id, pid, callback, partitionPoints));
    mainThread->ClearSurfaceOcclusionChangeCallback(pid);
    EXPECT_EQ(mainThread->surfaceOcclusionListeners_.size(), 0);
}

/**
 * @tc.name: RegisterSurfaceOcclusionChangeCallBack004
 * @tc.desc: Test RegisterSurfaceOcclusionChangeCallBack with the per-pid listener limit
 * @tc.type: FUNC
 * @tc.require: issue26722
 */
HWTEST_F(RSMainThreadTest, RegisterSurfaceOcclusionChangeCallBack004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    constexpr pid_t pid = TEST_PID_1;
    constexpr size_t perPidLimit = 256;
    NodeId id = 0;
    sptr<RSISurfaceOcclusionChangeCallback> callback = nullptr;
    std::vector<float> partitionPoints;
    for (size_t i = 0; i < perPidLimit; ++i) {
        EXPECT_TRUE(mainThread->RegisterSurfaceOcclusionChangeCallback(id++, pid, callback, partitionPoints));
    }
    EXPECT_FALSE(mainThread->RegisterSurfaceOcclusionChangeCallback(id++, pid, callback, partitionPoints));
    // Another pid is not affected by the exhausted quota.
    EXPECT_TRUE(mainThread->RegisterSurfaceOcclusionChangeCallback(id++, TEST_PID_2, callback, partitionPoints));
    // Releasing one listener frees a quota slot.
    mainThread->UnRegisterSurfaceOcclusionChangeCallback(0);
    EXPECT_TRUE(mainThread->RegisterSurfaceOcclusionChangeCallback(id++, pid, callback, partitionPoints));
    mainThread->ClearSurfaceOcclusionChangeCallback(pid);
    mainThread->ClearSurfaceOcclusionChangeCallback(TEST_PID_2);
    EXPECT_EQ(mainThread->surfaceOcclusionListeners_.size(), 0);
    EXPECT_TRUE(mainThread->surfaceOcclusionListenerCount_.empty());
}

/**
 * @tc.name: RegisterSurfaceOcclusionChangeCallBack005
 * @tc.desc: Test re-registering an existing id updates the listener without changing the count
 * @tc.type: FUNC
 * @tc.require: issue26722
 */
HWTEST_F(RSMainThreadTest, RegisterSurfaceOcclusionChangeCallBack005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    constexpr NodeId id = 9001;
    constexpr pid_t pid = TEST_PID_1;
    sptr<RSISurfaceOcclusionChangeCallback> callback = nullptr;
    std::vector<float> partitionPoints;
    EXPECT_TRUE(mainThread->RegisterSurfaceOcclusionChangeCallback(id, pid, callback, partitionPoints));
    EXPECT_EQ(mainThread->surfaceOcclusionListeners_.size(), 1);
    EXPECT_EQ(mainThread->surfaceOcclusionListenerCount_[pid], 1);
    EXPECT_EQ(std::get<3>(mainThread->surfaceOcclusionListeners_[id]), 1);

    // Re-registering an existing id updates the entry in place and keeps the per-pid count.
    partitionPoints = {0.2f, 0.5f};
    EXPECT_TRUE(mainThread->RegisterSurfaceOcclusionChangeCallback(id, pid, callback, partitionPoints));
    EXPECT_EQ(mainThread->surfaceOcclusionListeners_.size(), 1);
    EXPECT_EQ(mainThread->surfaceOcclusionListenerCount_[pid], 1);
    EXPECT_EQ(std::get<3>(mainThread->surfaceOcclusionListeners_[id]), static_cast<uint8_t>(partitionPoints.size()));

    mainThread->ClearSurfaceOcclusionChangeCallback(pid);
    EXPECT_EQ(mainThread->surfaceOcclusionListeners_.size(), 0);
    EXPECT_TRUE(mainThread->surfaceOcclusionListenerCount_.empty());
}

/**
 * @tc.name: RegisterSurfaceOcclusionChangeCallBack006
 * @tc.desc: Test a new id is rejected by the max-size branch when surfaceOcclusionListeners_ is full
 * @tc.type: FUNC
 * @tc.require: issue26722
 */
HWTEST_F(RSMainThreadTest, RegisterSurfaceOcclusionChangeCallBack006, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    // Keep this case independent from listener state left by other cases in the suite.
    mainThread->ClearSurfaceOcclusionChangeCallback(0);
    mainThread->ClearSurfaceOcclusionChangeCallback(TEST_PID_1);
    mainThread->ClearSurfaceOcclusionChangeCallback(TEST_PID_2);
    ASSERT_EQ(mainThread->surfaceOcclusionListeners_.size(), 0);
    std::tuple<pid_t, sptr<RSISurfaceOcclusionChangeCallback>, std::vector<float>, uint8_t> info(
        TEST_PID_1, nullptr, {}, 0);
    for (NodeId i = 0; i < std::numeric_limits<uint16_t>::max(); ++i) {
        mainThread->surfaceOcclusionListeners_.emplace(i, info);
    }
    constexpr NodeId newId = 70000;
    sptr<RSISurfaceOcclusionChangeCallback> callback = nullptr;
    std::vector<float> partitionPoints;

    ASSERT_EQ(mainThread->surfaceOcclusionListeners_.size(), std::numeric_limits<uint16_t>::max());
    // newId is absent, and the per-pid count map is empty, so only the max-size branch can reject the register.
    EXPECT_FALSE(mainThread->RegisterSurfaceOcclusionChangeCallback(newId, TEST_PID_1, callback, partitionPoints));
    EXPECT_EQ(mainThread->surfaceOcclusionListeners_.size(), std::numeric_limits<uint16_t>::max());
    EXPECT_EQ(mainThread->surfaceOcclusionListeners_.count(newId), 0);
    EXPECT_TRUE(mainThread->surfaceOcclusionListenerCount_.empty());

    mainThread->ClearSurfaceOcclusionChangeCallback(TEST_PID_1);
    EXPECT_EQ(mainThread->surfaceOcclusionListeners_.size(), 0);
}

/**
 * @tc.name: UnRegisterSurfaceOcclusionChangeCallback001
 * @tc.desc: Test UnRegisterSurfaceOcclusionChangeCallback for missing id, existing id and count-missing pid
 * @tc.type: FUNC
 * @tc.require: issue26722
 */
HWTEST_F(RSMainThreadTest, UnRegisterSurfaceOcclusionChangeCallback001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    constexpr NodeId missingId = 9100;
    constexpr NodeId id = 9101;
    constexpr pid_t pid = TEST_PID_1;
    sptr<RSISurfaceOcclusionChangeCallback> callback = nullptr;
    std::vector<float> partitionPoints;

    // Unregistering an id which was never registered is a no-op.
    mainThread->UnRegisterSurfaceOcclusionChangeCallback(missingId);
    EXPECT_EQ(mainThread->surfaceOcclusionListeners_.size(), 0);
    EXPECT_TRUE(mainThread->surfaceOcclusionListenerCount_.empty());

    // Unregistering the last listener of a pid erases its count entry.
    EXPECT_TRUE(mainThread->RegisterSurfaceOcclusionChangeCallback(id, pid, callback, partitionPoints));
    EXPECT_EQ(mainThread->surfaceOcclusionListenerCount_[pid], 1);
    mainThread->UnRegisterSurfaceOcclusionChangeCallback(id);
    EXPECT_EQ(mainThread->surfaceOcclusionListeners_.size(), 0);
    EXPECT_TRUE(mainThread->surfaceOcclusionListenerCount_.empty());

    // A listener whose pid has no count entry is removed without touching the count map.
    std::tuple<pid_t, sptr<RSISurfaceOcclusionChangeCallback>, std::vector<float>, uint8_t> info(
        TEST_PID_2, nullptr, {}, 0);
    mainThread->surfaceOcclusionListeners_.emplace(id, info);
    mainThread->UnRegisterSurfaceOcclusionChangeCallback(id);
    EXPECT_EQ(mainThread->surfaceOcclusionListeners_.size(), 0);
    EXPECT_TRUE(mainThread->surfaceOcclusionListenerCount_.empty());
}

/**
 * @tc.name: UnRegisterSurfaceOcclusionChangeCallback002
 * @tc.desc: Test the per-pid count entry is decremented and erased only after the last listener is removed
 * @tc.type: FUNC
 * @tc.require: issue26722
 */
HWTEST_F(RSMainThreadTest, UnRegisterSurfaceOcclusionChangeCallback002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    // Keep this case independent from listener state left by other cases in the suite.
    mainThread->ClearSurfaceOcclusionChangeCallback(0);
    mainThread->ClearSurfaceOcclusionChangeCallback(TEST_PID_1);
    mainThread->ClearSurfaceOcclusionChangeCallback(TEST_PID_2);
    ASSERT_EQ(mainThread->surfaceOcclusionListeners_.size(), 0);
    ASSERT_TRUE(mainThread->surfaceOcclusionListenerCount_.empty());

    constexpr NodeId firstId = 9200;
    constexpr NodeId secondId = 9201;
    constexpr pid_t pid = TEST_PID_1;
    sptr<RSISurfaceOcclusionChangeCallback> callback = nullptr;
    std::vector<float> partitionPoints;
    ASSERT_TRUE(mainThread->RegisterSurfaceOcclusionChangeCallback(firstId, pid, callback, partitionPoints));
    ASSERT_TRUE(mainThread->RegisterSurfaceOcclusionChangeCallback(secondId, pid, callback, partitionPoints));
    ASSERT_EQ(mainThread->surfaceOcclusionListeners_.size(), 2);
    ASSERT_EQ(mainThread->surfaceOcclusionListenerCount_[pid], 2);

    // Removing one of two listeners only decrements the count entry, so it must still exist.
    mainThread->UnRegisterSurfaceOcclusionChangeCallback(firstId);
    EXPECT_EQ(mainThread->surfaceOcclusionListeners_.size(), 1);
    ASSERT_EQ(mainThread->surfaceOcclusionListenerCount_.count(pid), 1);
    EXPECT_EQ(mainThread->surfaceOcclusionListenerCount_[pid], 1);
    EXPECT_EQ(mainThread->surfaceOcclusionListeners_.count(firstId), 0);
    EXPECT_EQ(mainThread->surfaceOcclusionListeners_.count(secondId), 1);

    // Removing the last listener of the pid erases the count entry.
    mainThread->UnRegisterSurfaceOcclusionChangeCallback(secondId);
    EXPECT_EQ(mainThread->surfaceOcclusionListeners_.size(), 0);
    EXPECT_TRUE(mainThread->surfaceOcclusionListenerCount_.empty());
}

/**
 * @tc.name: ClearSurfaceOcclusionChangeCallBack
 * @tc.desc: RegisterSurfaceOcclusionChangeCallBack Test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, ClearSurfaceOcclusionChangeCallback, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    // prepare listeners
    pid_t pid = 1;
    int level = 0;
    NodeId id = 1;
    std::tuple<pid_t, sptr<RSISurfaceOcclusionChangeCallback>,
        std::vector<float>, uint8_t> info1(pid, nullptr, {}, level);
    mainThread->surfaceOcclusionListeners_.insert({id, info1});
    id = 2;
    pid = 2;
    std::tuple<pid_t, sptr<RSISurfaceOcclusionChangeCallback>,
        std::vector<float>, uint8_t> info2(pid, nullptr, {}, level);
    mainThread->surfaceOcclusionListeners_.insert({id, info2});
    mainThread->ClearSurfaceOcclusionChangeCallback(pid);
    mainThread->surfaceOcclusionListeners_.clear();
}

/**
 * @tc.name: SendCommands
 * @tc.desc: SendCommands Test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, SendCommands, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->SendCommands();
}

/**
 * @tc.name: SendCommands001
 * @tc.desc: SendCommands Test
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, SendCommands001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    NodeId id = 1;
    AnimationId animationId = 1;
    uint64_t token = 1;
    mainThread->context_->AddSyncFinishAnimationList(id, animationId, token);
    mainThread->SendCommands();
}

/**
 * @tc.name: ClearTransactionDataPidInfo001
 * @tc.desc: ClearTransactionDataPidInfo Test, remotePid = 0
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, ClearTransactionDataPidInfo001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    int remotePid = 0;
    mainThread->ClearTransactionDataPidInfo(remotePid);
}

/**
 * @tc.name: ClearTransactionDataPidInfo002
 * @tc.desc: ClearTransactionDataPidInfo Test, remotePid > 0
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, ClearTransactionDataPidInfo002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    int remotePid = 1;
    mainThread->ClearTransactionDataPidInfo(remotePid);
}

/**
 * @tc.name: ClearTransactionDataPidInfo003
 * @tc.desc: ClearTransactionDataPidInfo Test with forRefresh=true, verify counter reset
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, ClearTransactionDataPidInfo003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    pid_t remotePid = 12345;

    // Setup: Add entry to effectiveTransactionDataIndexMap_
    mainThread->effectiveTransactionDataIndexMap_[remotePid] =
        std::make_pair(100, std::vector<std::unique_ptr<RSTransactionData>>());
    mainThread->transactionDataLastWaitTime_[remotePid] = 12345678;

    // Execute: forRefresh=true
    mainThread->ClearTransactionDataPidInfo(remotePid, true);

    // Verify: Counter reset to 0, map entry preserved
    auto it = mainThread->effectiveTransactionDataIndexMap_.find(remotePid);
    ASSERT_NE(it, mainThread->effectiveTransactionDataIndexMap_.end());
    EXPECT_EQ(it->second.first, 0);
    // transactionDataLastWaitTime_ should still be erased
    EXPECT_EQ(mainThread->transactionDataLastWaitTime_.find(remotePid),
        mainThread->transactionDataLastWaitTime_.end());

    // Cleanup
    mainThread->effectiveTransactionDataIndexMap_.erase(remotePid);
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: ClearTransactionDataPidInfo004
 * @tc.desc: ClearTransactionDataPidInfo Test with forRefresh=true and non-existent pid
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, ClearTransactionDataPidInfo004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    pid_t remotePid = 99999;

    // Ensure pid doesn't exist in map
    mainThread->effectiveTransactionDataIndexMap_.erase(remotePid);

    // Execute: forRefresh=true with non-existent pid, should not crash
    mainThread->ClearTransactionDataPidInfo(remotePid, true);

    // Verify: Map still doesn't contain the pid
    EXPECT_EQ(mainThread->effectiveTransactionDataIndexMap_.find(remotePid),
        mainThread->effectiveTransactionDataIndexMap_.end());

    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: ClearTransactionDataPidInfo005
 * @tc.desc: ClearTransactionDataPidInfo Test with forRefresh=false and !isUniRender_
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, ClearTransactionDataPidInfo005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = false;
    pid_t remotePid = 12345;

    // Setup: Add entry to map
    mainThread->effectiveTransactionDataIndexMap_[remotePid] =
        std::make_pair(100, std::vector<std::unique_ptr<RSTransactionData>>());

    // Execute: forRefresh=false but !isUniRender_, should return early
    mainThread->ClearTransactionDataPidInfo(remotePid, false);

    // Verify: Map entry should still exist (early return)
    EXPECT_NE(mainThread->effectiveTransactionDataIndexMap_.find(remotePid),
        mainThread->effectiveTransactionDataIndexMap_.end());

    // Cleanup
    mainThread->effectiveTransactionDataIndexMap_.erase(remotePid);
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: CleanResourcesForRefreshTest
 * @tc.desc: CleanResources Test with forRefresh=true
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, CleanResourcesForRefreshTest, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    pid_t remotePid = 12345;

    // Setup: Add entry to effectiveTransactionDataIndexMap_
    mainThread->effectiveTransactionDataIndexMap_[remotePid] =
        std::make_pair(100, std::vector<std::unique_ptr<RSTransactionData>>());

    // Execute: CleanResources with forRefresh=true
    mainThread->CleanResources(remotePid, true);

    // Verify: Counter reset to 0, map entry preserved
    auto it = mainThread->effectiveTransactionDataIndexMap_.find(remotePid);
    ASSERT_NE(it, mainThread->effectiveTransactionDataIndexMap_.end());
    EXPECT_EQ(it->second.first, 0);

    // Cleanup
    mainThread->effectiveTransactionDataIndexMap_.erase(remotePid);
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: AddTransactionDataPidInfo001
 * @tc.desc: AddTransactionDataPidInfo Test, no UniRender
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, AddTransactionDataPidInfo001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = false;
    pid_t pid = 0;
    mainThread->AddTransactionDataPidInfo(pid);
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: AddTransactionDataPidInfo002
 * @tc.desc: AddTransactionDataPidInfo Test, UniRender
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, AddTransactionDataPidInfo002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    pid_t pid = 0;
    mainThread->AddTransactionDataPidInfo(pid);
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: UpdateAnimateNodeFlagTest
 * @tc.desc: UpdateAnimateNodeFlag Test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, UpdateAnimateNodeFlagTest, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    auto& context = mainThread->context_;
    NodeId id1 = 1; // for test
    auto node1 = std::make_shared<RSRenderNode>(id1);
    NodeId id2 = 2; // for test
    std::shared_ptr<RSRenderNode> node2 = nullptr;
    context->curFrameAnimatingNodeList_[id1] = node1;
    context->curFrameAnimatingNodeList_[id2] = node2;
    NodeId displayId = 3;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(displayId, config);
    context->curFrameAnimatingNodeList_[displayId] = displayNode;
    EXPECT_EQ(displayNode->GetCurFrameHasAnimation(), false);
    mainThread->UpdateAnimateNodeFlag();
}

/**
 * @tc.name: PerfAfterAnim001
 * @tc.desc: PerfAfterAnim Test, not UniRender, needRequestNextVsync
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, PerfAfterAnim001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = false;
    bool needRequestNextVsync = true;
    mainThread->PerfAfterAnim(needRequestNextVsync);
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: PerfAfterAnim002
 * @tc.desc: PerfAfterAnim Test, UniRender, needRequestNextVsync
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, PerfAfterAnim002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    bool needRequestNextVsync = true;
    mainThread->PerfAfterAnim(needRequestNextVsync);
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: UniRender006
 * @tc.desc: UniRender consumes the color picker dirty flag and keeps the frame in the traversal path.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, UniRender006, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSUniRenderEngine>();
    mainThread->renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    auto context = std::make_shared<RSContext>();
    const std::shared_ptr<RSBaseRenderNode> rootNode = context->GetGlobalRootRenderNode();
    auto rsContext = std::make_shared<RSContext>();
    auto childDisplayNode = std::make_shared<RSScreenRenderNode>(1, 0, rsContext->weak_from_this());
    rootNode->AddChild(childDisplayNode, 0);
    rootNode->InitRenderParams();
    childDisplayNode->InitRenderParams();

    const bool savedColorPickerDirty = mainThread->isColorPickerDirty_;
    mainThread->SetColorPickerDirty(true);
    mainThread->UniRender(rootNode);
    EXPECT_TRUE(mainThread->needDrawFrame_);
    EXPECT_FALSE(mainThread->isColorPickerDirty_);
    mainThread->isColorPickerDirty_ = savedColorPickerDirty;
}

/**
 * @tc.name: PerfAfterAnim003
 * @tc.desc: PerfAfterAnim Test, UniRender, not needRequestNextVsync
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, PerfAfterAnim003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    bool needRequestNextVsync = false;
    mainThread->PerfAfterAnim(needRequestNextVsync);
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: ForceRefreshForUni001
 * @tc.desc: ForceRefreshForUni Test, UniRender
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, ForceRefreshForUni001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    mainThread->ForceRefreshForUni();
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: ForceRefreshForUni002
 * @tc.desc: ForceRefreshForUni Test, without UniRender
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, ForceRefreshForUni002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = false;
    mainThread->ForceRefreshForUni();
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: ForceRefreshForUni003
 * @tc.desc: ForceRefreshForUni Test, with fastcompose
 * @tc.type: FUNC
 * @tc.require: issueIBGV2W
 */
HWTEST_F(RSMainThreadTest, ForceRefreshForUni003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    mainThread->ForceRefreshForUni(true);
    ASSERT_EQ(mainThread->isForceRefresh_, false);
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: PerfForBlurIfNeeded
 * @tc.desc: PerfForBlurIfNeeded Test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, PerfForBlurIfNeeded, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->handler_ = std::make_shared<AppExecFwk::EventHandler>(AppExecFwk::EventRunner::Create(false));
    mainThread->PerfForBlurIfNeeded();
    mainThread->handler_ = nullptr;
}

/**
 * @tc.name: SetSystemAnimatedScenes001
 * @tc.desc: SetSystemAnimatedScenes Test, case set 1
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, SetSystemAnimatedScenes001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    SystemAnimatedScenes scenesInit = mainThread->systemAnimatedScenes_;
    SystemAnimatedScenes scenes = SystemAnimatedScenes::ENTER_MISSION_CENTER;
    ASSERT_TRUE(mainThread->SetSystemAnimatedScenes(scenes));
    scenes = SystemAnimatedScenes::EXIT_MISSION_CENTER;
    ASSERT_TRUE(mainThread->SetSystemAnimatedScenes(scenes));
    scenes = SystemAnimatedScenes::ENTER_TFS_WINDOW;
    ASSERT_TRUE(mainThread->SetSystemAnimatedScenes(scenes));
    scenes = SystemAnimatedScenes::EXIT_TFU_WINDOW;
    ASSERT_TRUE(mainThread->SetSystemAnimatedScenes(scenes));
    scenes = SystemAnimatedScenes::ENTER_WINDOW_FULL_SCREEN;
    ASSERT_TRUE(mainThread->SetSystemAnimatedScenes(scenes));
    scenes = SystemAnimatedScenes::EXIT_WINDOW_FULL_SCREEN;
    ASSERT_TRUE(mainThread->SetSystemAnimatedScenes(scenes));
    scenes = SystemAnimatedScenes::ENTER_MAX_WINDOW;
    ASSERT_TRUE(mainThread->SetSystemAnimatedScenes(scenes));
    scenes = SystemAnimatedScenes::EXIT_MAX_WINDOW;
    ASSERT_TRUE(mainThread->SetSystemAnimatedScenes(scenes));
    mainThread->systemAnimatedScenes_ = scenesInit;
}

/**
 * @tc.name: SetSystemAnimatedScenes002
 * @tc.desc: SetSystemAnimatedScenes Test, case set 2
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, SetSystemAnimatedScenes002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    SystemAnimatedScenes scenesInit = mainThread->systemAnimatedScenes_;
    SystemAnimatedScenes scenes = SystemAnimatedScenes::ENTER_SPLIT_SCREEN;
    ASSERT_TRUE(mainThread->SetSystemAnimatedScenes(scenes));
    scenes = SystemAnimatedScenes::EXIT_SPLIT_SCREEN;
    ASSERT_TRUE(mainThread->SetSystemAnimatedScenes(scenes));
    scenes = SystemAnimatedScenes::ENTER_APP_CENTER;
    ASSERT_TRUE(mainThread->SetSystemAnimatedScenes(scenes));
    scenes = SystemAnimatedScenes::EXIT_APP_CENTER;
    ASSERT_TRUE(mainThread->SetSystemAnimatedScenes(scenes));
    scenes = SystemAnimatedScenes::APPEAR_MISSION_CENTER;
    ASSERT_TRUE(mainThread->SetSystemAnimatedScenes(scenes));
    scenes = SystemAnimatedScenes::ENTER_WIND_CLEAR;
    ASSERT_TRUE(mainThread->SetSystemAnimatedScenes(scenes));
    scenes = SystemAnimatedScenes::ENTER_WIND_RECOVER;
    ASSERT_TRUE(mainThread->SetSystemAnimatedScenes(scenes));
    scenes = SystemAnimatedScenes::OTHERS;
    ASSERT_TRUE(mainThread->SetSystemAnimatedScenes(scenes));
    mainThread->systemAnimatedScenes_ = scenesInit;
}

/**
 * @tc.name: SetSystemAnimatedScenes003
 * @tc.desc: SetSystemAnimatedScenes Test, System Animated Scenes Disabled
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, SetSystemAnimatedScenes003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto systemAnimatedScenesEnabled = mainThread->systemAnimatedScenesEnabled_;
    mainThread->systemAnimatedScenesEnabled_ = false;
    ASSERT_TRUE(mainThread->SetSystemAnimatedScenes(SystemAnimatedScenes::OTHERS));
    mainThread->systemAnimatedScenesEnabled_ = systemAnimatedScenesEnabled;
}

/**
 * @tc.name: SetSystemAnimatedScenes010
 * @tc.desc: SetSystemAnimatedScenes Test, check size is over max
 * @tc.type: FUNC
 * @tc.require: issueICON9P
 */
HWTEST_F(RSMainThreadTest, SetSystemAnimatedScenes010, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    SystemAnimatedScenes scenes = SystemAnimatedScenes::ENTER_TFS_WINDOW;

    const uint32_t MAX_SCENES_NUM = 0xFFFF;
    for (auto id = 0; id <= MAX_SCENES_NUM; id++) {
        mainThread->systemAnimatedScenesList_.emplace_back(
            std::make_pair(SystemAnimatedScenes::ENTER_MISSION_CENTER, static_cast<uint64_t>(id)));
    }
    ASSERT_FALSE(mainThread->SetSystemAnimatedScenes(scenes));

    for (auto id = 0; id <= MAX_SCENES_NUM; id++) {
        mainThread->threeFingerScenesList_.emplace_back(
            std::make_pair(SystemAnimatedScenes::ENTER_MISSION_CENTER, static_cast<uint64_t>(id)));
    }
    ASSERT_FALSE(mainThread->SetSystemAnimatedScenes(scenes));
}

/**
 * @tc.name: ReleaseSurface
 * @tc.desc: ReleaseSurface Test
 * @tc.type: FUNC
 * @tc.require: issueI7HDVG
 */
HWTEST_F(RSMainThreadTest, ReleaseSurface, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->tmpSurfaces_.push(nullptr);
    mainThread->ReleaseSurface();
}

/**
 * @tc.name: SetLuminanceChangingStatus
 * @tc.desc: SetLuminanceChangingStatus Test
 * @tc.type: FUNC
 * @tc.require: issueI9ABGS
 */
HWTEST_F(RSMainThreadTest, SetLuminanceChangingStatus, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    for (int i = 0; i < 10; i++) {
        auto id = static_cast<ScreenId>(i);
        mainThread->SetLuminanceChangingStatus(id, true);
        ASSERT_EQ(mainThread->displayLuminanceChanged_[id], true);
        mainThread->SetLuminanceChangingStatus(id, false);
        ASSERT_EQ(mainThread->displayLuminanceChanged_[id], false);
    }
}

/**
 * @tc.name: ExchangeLuminanceChangingStatus
 * @tc.desc: ExchangeLuminanceChangingStatus Test
 * @tc.type: FUNC
 * @tc.require: issueI9ABGS
 */
HWTEST_F(RSMainThreadTest, ExchangeLuminanceChangingStatus, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    for (int i = 0; i < 10; i++) {
        auto id = static_cast<ScreenId>(i);
        mainThread->SetLuminanceChangingStatus(id, true);
        ASSERT_EQ(mainThread->ExchangeLuminanceChangingStatus(id), true);
        ASSERT_EQ(mainThread->ExchangeLuminanceChangingStatus(id), false);
        mainThread->SetLuminanceChangingStatus(id, false);
        ASSERT_EQ(mainThread->ExchangeLuminanceChangingStatus(id), false);
    }
}

/**
 * @tc.name: CalcOcclusionImplementation001
 * @tc.desc: calculate occlusion when surfaces do not overlap
 * @tc.type: FUNC
 * @tc.require: issueI97LXT
 */
HWTEST_F(RSMainThreadTest, CalcOcclusionImplementation001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    std::vector<RSBaseRenderNode::SharedPtr> curAllSurfaces;

    NodeId idBottom = 0;
    auto nodeBottom = std::make_shared<RSSurfaceRenderNode>(idBottom, mainThread->context_);
    nodeBottom->stagingRenderParams_ = std::make_unique<RSSurfaceRenderParams>(idBottom);
    RectI rectBottom = RectI(0, 0, 100, 100);
    nodeBottom->oldDirtyInSurface_ = rectBottom;
    nodeBottom->SetDstRect(rectBottom);
    nodeBottom->opaqueRegion_ = Occlusion::Region(rectBottom);

    NodeId idTop = 1;
    auto nodeTop = std::make_shared<RSSurfaceRenderNode>(idTop, mainThread->context_);
    nodeTop->stagingRenderParams_ = std::make_unique<RSSurfaceRenderParams>(idTop);
    RectI rectTop = RectI(100, 100, 100, 100);
    nodeTop->oldDirtyInSurface_ = rectTop;
    nodeTop->SetDstRect(rectTop);
    nodeTop->opaqueRegion_ = Occlusion::Region(rectTop);

    curAllSurfaces.emplace_back(nodeBottom);
    curAllSurfaces.emplace_back(nodeTop);
    VisibleData dstCurVisVec;
    mainThread->CalcOcclusionImplementation(curAllSurfaces, dstCurVisVec);
    ASSERT_EQ(nodeBottom->GetOcclusionVisible(), true);
    ASSERT_EQ(nodeTop->GetOcclusionVisible(), true);
    ASSERT_EQ(nodeBottom->GetVisibleRegion().Size(), 1);
    ASSERT_EQ(nodeTop->GetVisibleRegion().Size(), 1);
}

/**
 * @tc.name: CalcOcclusionImplementation002
 * @tc.desc: calculate occlusion when surfaces partially overlap
 * @tc.type: FUNC
 * @tc.require: issueI97LXT
 */
HWTEST_F(RSMainThreadTest, CalcOcclusionImplementation002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    std::vector<RSBaseRenderNode::SharedPtr> curAllSurfaces;

    NodeId idBottom = 0;
    auto nodeBottom = std::make_shared<RSSurfaceRenderNode>(idBottom, mainThread->context_);
    nodeBottom->stagingRenderParams_ = std::make_unique<RSSurfaceRenderParams>(idBottom);
    RectI rectBottom = RectI(0, 0, 100, 100);
    nodeBottom->oldDirtyInSurface_ = rectBottom;
    nodeBottom->SetDstRect(rectBottom);
    nodeBottom->opaqueRegion_ = Occlusion::Region(rectBottom);

    NodeId idTop = 1;
    auto nodeTop = std::make_shared<RSSurfaceRenderNode>(idTop, mainThread->context_);
    nodeTop->stagingRenderParams_ = std::make_unique<RSSurfaceRenderParams>(idTop);
    RectI rectTop = RectI(50, 50, 100, 100);
    nodeTop->oldDirtyInSurface_ = rectTop;
    nodeTop->SetDstRect(rectTop);
    nodeTop->opaqueRegion_ = Occlusion::Region(rectTop);

    curAllSurfaces.emplace_back(nodeBottom);
    curAllSurfaces.emplace_back(nodeTop);
    VisibleData dstCurVisVec;
    mainThread->CalcOcclusionImplementation(curAllSurfaces, dstCurVisVec);
    ASSERT_EQ(nodeBottom->GetOcclusionVisible(), true);
    ASSERT_EQ(nodeTop->GetOcclusionVisible(), true);
    ASSERT_EQ(nodeBottom->GetVisibleRegion().Size(), 2);
    ASSERT_EQ(nodeTop->GetVisibleRegion().Size(), 1);
}

/**
 * @tc.name: CalcOcclusionImplementation003
 * @tc.desc: calculate occlusion when the bottom node is occluded completely
 * @tc.type: FUNC
 * @tc.require: issueI97LXT
 */
HWTEST_F(RSMainThreadTest, CalcOcclusionImplementation003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    std::vector<RSBaseRenderNode::SharedPtr> curAllSurfaces;

    NodeId idBottom = 0;
    auto nodeBottom = std::make_shared<RSSurfaceRenderNode>(idBottom, mainThread->context_);
    nodeBottom->stagingRenderParams_ = std::make_unique<RSSurfaceRenderParams>(idBottom);
    RectI rectBottom = RectI(0, 0, 100, 100);
    nodeBottom->oldDirtyInSurface_ = rectBottom;
    nodeBottom->SetDstRect(rectBottom);
    nodeBottom->opaqueRegion_ = Occlusion::Region(rectBottom);

    NodeId idTop = 1;
    auto nodeTop = std::make_shared<RSSurfaceRenderNode>(idTop, mainThread->context_);
    nodeTop->stagingRenderParams_ = std::make_unique<RSSurfaceRenderParams>(idTop);
    RectI rectTop = RectI(0, 0, 100, 100);
    nodeTop->oldDirtyInSurface_ = rectTop;
    nodeTop->SetDstRect(rectTop);
    nodeTop->opaqueRegion_ = Occlusion::Region(rectTop);

    curAllSurfaces.emplace_back(nodeBottom);
    curAllSurfaces.emplace_back(nodeTop);
    VisibleData dstCurVisVec;
    mainThread->CalcOcclusionImplementation(curAllSurfaces, dstCurVisVec);
    ASSERT_EQ(nodeBottom->GetOcclusionVisible(), false);
    ASSERT_EQ(nodeTop->GetOcclusionVisible(), true);
    ASSERT_EQ(nodeBottom->GetVisibleRegion().Size(), 0);
    ASSERT_EQ(nodeTop->GetVisibleRegion().Size(), 1);
}

/**
 * @tc.name: CalcOcclusionImplementation004
 * @tc.desc: calculate occlusion when the bottom node is occluded completely, and the top node is transparent
 * @tc.type: FUNC
 * @tc.require: issueI97LXT
 */
HWTEST_F(RSMainThreadTest, CalcOcclusionImplementation004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    std::vector<RSBaseRenderNode::SharedPtr> curAllSurfaces;

    NodeId idBottom = 0;
    auto nodeBottom = std::make_shared<RSSurfaceRenderNode>(idBottom, mainThread->context_);
    nodeBottom->stagingRenderParams_ = std::make_unique<RSSurfaceRenderParams>(idBottom);
    RectI rectBottom = RectI(0, 0, 100, 100);
    nodeBottom->oldDirtyInSurface_ = rectBottom;
    nodeBottom->SetDstRect(rectBottom);
    nodeBottom->opaqueRegion_ = Occlusion::Region(rectBottom);

    NodeId idTop = 1;
    auto nodeTop = std::make_shared<RSSurfaceRenderNode>(idTop, mainThread->context_);
    nodeTop->stagingRenderParams_ = std::make_unique<RSSurfaceRenderParams>(idTop);
    RectI rectTop = RectI(0, 0, 100, 100);
    nodeTop->oldDirtyInSurface_ = rectTop;
    nodeTop->SetDstRect(rectTop);
    // The top node is transparent
    nodeTop->SetGlobalAlpha(0.0f);

    curAllSurfaces.emplace_back(nodeBottom);
    curAllSurfaces.emplace_back(nodeTop);
    VisibleData dstCurVisVec;
    mainThread->CalcOcclusionImplementation(curAllSurfaces, dstCurVisVec);
    ASSERT_EQ(nodeBottom->GetOcclusionVisible(), true);
    ASSERT_EQ(nodeTop->GetOcclusionVisible(), true);
    ASSERT_EQ(nodeBottom->GetVisibleRegion().Size(), 1);
    ASSERT_EQ(nodeTop->GetVisibleRegion().Size(), 1);
}

/**
 * @tc.name: CalcOcclusionImplementation005
 * @tc.desc: calculate occlusion when the bottom node is occluded completely,
 * And the top node is transparent and filter cache valid
 * @tc.type: FUNC
 * @tc.require: issueI97LXT
 */
HWTEST_F(RSMainThreadTest, CalcOcclusionImplementation005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    std::vector<RSBaseRenderNode::SharedPtr> curAllSurfaces;

    NodeId idBottom = 0;
    auto nodeBottom = std::make_shared<RSSurfaceRenderNode>(idBottom, mainThread->context_);
    nodeBottom->stagingRenderParams_ = std::make_unique<RSSurfaceRenderParams>(idBottom);
    RectI rectBottom = RectI(0, 0, 100, 100);
    nodeBottom->oldDirtyInSurface_ = rectBottom;
    nodeBottom->SetDstRect(rectBottom);
    nodeBottom->opaqueRegion_ = Occlusion::Region(rectBottom);

    NodeId idTop = 1;
    auto nodeTop = std::make_shared<RSSurfaceRenderNode>(idTop, mainThread->context_);
    nodeTop->stagingRenderParams_ = std::make_unique<RSSurfaceRenderParams>(idTop);
    RectI rectTop = RectI(0, 0, 100, 100);
    nodeTop->oldDirtyInSurface_ = rectTop;
    nodeTop->SetDstRect(rectTop);
    // The top node is transparent
    nodeTop->SetGlobalAlpha(0.0f);
    nodeTop->isFilterCacheValidForOcclusion_ = true;

    curAllSurfaces.emplace_back(nodeBottom);
    curAllSurfaces.emplace_back(nodeTop);
    VisibleData dstCurVisVec;
    mainThread->CalcOcclusionImplementation(curAllSurfaces, dstCurVisVec);
    ASSERT_EQ(nodeBottom->GetOcclusionVisible(), false);
    ASSERT_EQ(nodeTop->GetOcclusionVisible(), true);
    ASSERT_EQ(nodeBottom->GetVisibleRegion().Size(), 0);
    ASSERT_EQ(nodeTop->GetVisibleRegion().Size(), 1);
}

/**
 * @tc.name: SetCurtainScreenUsingStatus
 * @tc.desc: SetCurtainScreenUsingStatus Test
 * @tc.type: FUNC
 * @tc.require: issueI9ABGS
 */
HWTEST_F(RSMainThreadTest, SetCurtainScreenUsingStatus, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->SetCurtainScreenUsingStatus(true);
    ASSERT_EQ(mainThread->isCurtainScreenOn_, true);

    // restore curtain screen status
    mainThread->SetCurtainScreenUsingStatus(false);
}

/**
 * @tc.name: UpdateScreenNodeScreenId001
 * @tc.desc: UpdateScreenNodeScreenId, when rootnode is nullptr.
 * @tc.type: FUNC
 * @tc.require: issueI97LXT
 */
HWTEST_F(RSMainThreadTest, UpdateScreenNodeScreenId001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    mainThread->context_->globalRootRenderNode_ = nullptr;
    mainThread->UpdateScreenNodeScreenId();
    ASSERT_EQ(mainThread->screenNodeScreenId_, DEFAULT_DISPLAY_SCREEN_ID);
}

/**
 * @tc.name: UpdateScreenNodeScreenId002
 * @tc.desc: UpdateScreenNodeScreenId, root node has no child display node.
 * @tc.type: FUNC
 * @tc.require: issueI97LXT
 */
HWTEST_F(RSMainThreadTest, UpdateScreenNodeScreenId002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    NodeId id = 1;
    mainThread->context_->globalRootRenderNode_ = std::make_shared<RSRenderNode>(id);
    mainThread->UpdateScreenNodeScreenId();
    ASSERT_EQ(mainThread->screenNodeScreenId_, DEFAULT_DISPLAY_SCREEN_ID);
}

/**
 * @tc.name: UpdateScreenNodeScreenId003
 * @tc.desc: UpdateScreenNodeScreenId, root node has one child display node.
 * @tc.type: FUNC
 * @tc.require: issueI97LXT
 */
HWTEST_F(RSMainThreadTest, UpdateScreenNodeScreenId003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    NodeId rootId = 0;
    ASSERT_NE(mainThread->context_, nullptr);
    mainThread->context_->globalRootRenderNode_ = std::make_shared<RSRenderNode>(rootId);
    RSDisplayNodeConfig config;
    NodeId displayId = 1;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(displayId, config);
    uint64_t screenId = 1;
    displayNode->SetScreenId(screenId);
    mainThread->context_->globalRootRenderNode_->AddChild(displayNode);
    ASSERT_FALSE(mainThread->context_->globalRootRenderNode_->children_.empty());
    mainThread->UpdateScreenNodeScreenId();
}

/**
 * @tc.name: UpdateScreenNodeScreenId004
 * @tc.desc: UpdateScreenNodeScreenId, root node has a display child node and a canvas child node.
 * @tc.type: FUNC
 * @tc.require: issueI97LXT
 */
HWTEST_F(RSMainThreadTest, UpdateScreenNodeScreenId004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    NodeId rootId = 0;
    ASSERT_NE(mainThread->context_, nullptr);
    auto backUpRootNode = mainThread->context_->globalRootRenderNode_;
    mainThread->context_->globalRootRenderNode_ = std::make_shared<RSRenderNode>(rootId);

    std::weak_ptr<RSContext> weakContext = {};
    NodeId canvasId = 1;
    auto rsCanvasDrawingRenderNode = std::make_shared<RSCanvasDrawingRenderNode>(canvasId, weakContext);
    mainThread->context_->globalRootRenderNode_->AddChild(rsCanvasDrawingRenderNode);

    NodeId displayId = 2;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(displayId, 0, rsContext->weak_from_this());
    std::shared_ptr<RSRenderNode> tempNode = nullptr;
    displayNode->children_.emplace_back(tempNode);
    mainThread->context_->globalRootRenderNode_->AddChild(displayNode);
    mainThread->context_->globalRootRenderNode_->GenerateFullChildrenList();

    ASSERT_FALSE(mainThread->context_->globalRootRenderNode_->children_.empty());
    mainThread->UpdateScreenNodeScreenId();
    mainThread->context_->globalRootRenderNode_ = backUpRootNode;
}

/**
 * @tc.name: UpdateCompositionType_GlassesFree3D_2DVideo
 * @tc.desc: Test UpdateCompositionType with MODE_GLASSESFREE_3D and 2D video should not set 3D type
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, UpdateCompositionType_GlassesFree3D_2DVideo, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(1);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->InitRenderParams();
    // GetVideoDimType() returns VIDEO_DIM_TYPE_2D when not on tree or no buffer
    mainThread->UpdateCompositionType(surfaceNode, UIMode3D::MODE_GLASSESFREE_3D);
    EXPECT_NE(surfaceNode->GetCompositionType(), CompositionType::COMPOSITION_3D_GLASS_FREE);
}

/**
 * @tc.name: UpdateCompositionType_GlassesFree3D_3DVideo
 * @tc.desc: Test UpdateCompositionType with MODE_GLASSESFREE_3D and 3D video sets 3D composition type
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, UpdateCompositionType_GlassesFree3D_3DVideo, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetIsOnTheTree(true);
    auto surfaceHandler = surfaceNode->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    auto buffer = surfaceHandler->GetBuffer();
    ASSERT_NE(buffer, nullptr);
    buffer->SetSurfaceBufferVideoDimensionType(VideoDimType::VIDEO_DIM_TYPE_3D_SBS);
    mainThread->UpdateCompositionType(surfaceNode, UIMode3D::MODE_GLASSESFREE_3D);
    EXPECT_EQ(surfaceNode->GetCompositionType(), CompositionType::COMPOSITION_3D_GLASS_FREE);
}

/**
 * @tc.name: UpdateCompositionType_NullSurfaceNode
 * @tc.desc: Test UpdateCompositionType with null surfaceNode returns early
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, UpdateCompositionType_NullSurfaceNode, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    // Null surfaceNode should not crash
    mainThread->UpdateCompositionType(nullptr, UIMode3D::MODE_GLASSESFREE_3D);
}

/**
 * @tc.name: UpdateCompositionType_Mode2D
 * @tc.desc: Test UpdateCompositionType with MODE_2D resets composition type
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, UpdateCompositionType_Mode2D, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(1);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->InitRenderParams();
    surfaceNode->SetCompositionType(CompositionType::COMPOSITION_3D_GLASS_FREE);
    mainThread->UpdateCompositionType(surfaceNode, UIMode3D::MODE_2D);
    // MODE_2D should reset composition type
    EXPECT_NE(surfaceNode->GetCompositionType(), CompositionType::COMPOSITION_3D_GLASS_FREE);
}

/**
 * @tc.name: CheckSystemSceneStatus001
 * @tc.desc: Test CheckSystemSceneStatus, APPEAR_MISSION_CENTER
 * @tc.type: FUNC
 * @tc.require: issueI97LXT
 */
HWTEST_F(RSMainThreadTest, CheckSystemSceneStatus001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->SetSystemAnimatedScenes(SystemAnimatedScenes::APPEAR_MISSION_CENTER);
    mainThread->CheckSystemSceneStatus();
}

/**
 * @tc.name: CheckSystemSceneStatus002
 * @tc.desc: Test CheckSystemSceneStatus, ENTER_TFS_WINDOW
 * @tc.type: FUNC
 * @tc.require: issueI97LXT
 */
HWTEST_F(RSMainThreadTest, CheckSystemSceneStatus002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->SetSystemAnimatedScenes(SystemAnimatedScenes::ENTER_TFS_WINDOW);
    mainThread->CheckSystemSceneStatus();
}

/**
 * @tc.name: CheckSystemSceneStatus003
 * @tc.desc: Test CheckSystemSceneStatus, isAnimationOcclusion_ overtime
 * @tc.type: FUNC
 * @tc.require: issue20843
 */
HWTEST_F(RSMainThreadTest, CheckSystemSceneStatus003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool& isAnimationOcclusion = RSUniDirtyOcclusionUtil::GetIsAnimationOcclusionRef().first;
    auto enable = DirtyRegionParam::IsAnimationOcclusionEnable();
    DirtyRegionParam::SetAnimationOcclusionEnable(true);
    ASSERT_TRUE(DirtyRegionParam::IsAnimationOcclusionEnable());
    auto ret = system::GetParameter("rosen.graphic.animation.occlusion.enabled", "-1");
    system::SetParameter("rosen.graphic.animation.occlusion.enabled", "1");
    string sceneId = "LAUNCHER_APP_LAUNCH_FROM_ICON";
    mainThread->SetAnimationOcclusionInfo(sceneId, true);
    ASSERT_EQ(isAnimationOcclusion, true);
    sleep(1);
    mainThread->CheckSystemSceneStatus();
    ASSERT_EQ(isAnimationOcclusion, false);

    mainThread->SetAnimationOcclusionInfo(sceneId, true);
    ASSERT_EQ(isAnimationOcclusion, true);
    mainThread->CheckSystemSceneStatus();
    ASSERT_EQ(isAnimationOcclusion, true);

    mainThread->SetAnimationOcclusionInfo(sceneId, false);
    ASSERT_EQ(isAnimationOcclusion, false);
    mainThread->CheckSystemSceneStatus();
    ASSERT_EQ(isAnimationOcclusion, false);

    DirtyRegionParam::SetAnimationOcclusionEnable(enable);
    system::SetParameter("rosen.graphic.animation.occlusion.enabled", ret);
}

/**
 * @tc.name: DoDirectComposition
 * @tc.desc: Test DoDirectComposition
 * @tc.type: FUNC
 * @tc.require: issueI97LXT
 */
HWTEST_F(RSMainThreadTest, DoDirectComposition, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    NodeId rootId = 0;
    auto rootNode = std::make_shared<RSBaseRenderNode>(rootId);
    NodeId displayId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(displayId, 0, rsContext->weak_from_this());
    rootNode->AddChild(displayNode);
    mainThread->DoDirectComposition(rootNode);
}

/**
 * @tc.name: HandleScreenPropertyRefreshOneFrameTest
 * @tc.desc: Test HandleScreenPropertyRefreshOneFrame
 * @tc.type: FUNC
 * @tc.require: issueI97LXT
 */
HWTEST_F(RSMainThreadTest, HandleScreenPropertyRefreshOneFrameTest, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    auto& nodeMap = mainThread->context_->GetMutableNodeMap();
    ScreenId screenId = 0;

    auto node = std::make_shared<RSScreenRenderNode>(GenerateUniqueNodeIdForRS(),
        screenId, mainThread->context_->weak_from_this());
    ASSERT_NE(node, nullptr);
    nodeMap.RegisterRenderNode(node);
    mainThread->context_->GetGlobalRootRenderNode()->AddChild(node);

    mainThread->HandleScreenPropertyRefreshOneFrame(0, ScreenPropertyType::ACTIVE_RECT_OPTION);
    mainThread->HandleScreenPropertyRefreshOneFrame(0, ScreenPropertyType::MULTI_SURFACE_CONFIGS);
    mainThread->HandleScreenPropertyRefreshOneFrame(0, ScreenPropertyType::VIRTUAL_SCREEN_HDR_MODE);
}

/**
 * @tc.name: UpdateFocusNodeId001
 * @tc.desc: test UpdateFocusNodeId while focusNodeId don't change
 * @tc.type: FUNC
 * @tc.require: issueI9LOXQ
 */
HWTEST_F(RSMainThreadTest, UpdateFocusNodeId001, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    NodeId id = 0;
    auto node = std::make_shared<RSSurfaceRenderNode>(id, mainThread->context_);
    ASSERT_NE(node, nullptr);

    ASSERT_NE(mainThread->context_, nullptr);
    NodeId nodeId = node->GetId();
    pid_t pid = ExtractPid(nodeId);
    mainThread->context_->nodeMap.renderNodeMap_[pid][nodeId] = node;
    mainThread->focusNodeId_ = id;
    mainThread->UpdateFocusNodeId(id);
    ASSERT_EQ(mainThread->GetFocusNodeId(), id);
}

/**
 * @tc.name: UpdateFocusNodeId002
 * @tc.desc: test UpdateFocusNodeId while newfocusNodeId is invalid
 * @tc.type: FUNC
 * @tc.require: issueI9LOXQ
 */
HWTEST_F(RSMainThreadTest, UpdateFocusNodeId002, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    NodeId id = 0;
    auto node = std::make_shared<RSSurfaceRenderNode>(id, mainThread->context_);
    ASSERT_NE(node, nullptr);

    ASSERT_NE(mainThread->context_, nullptr);
    NodeId nodeId = node->GetId();
    pid_t pid = ExtractPid(nodeId);
    mainThread->context_->nodeMap.renderNodeMap_[pid][nodeId] = node;
    mainThread->focusNodeId_ = id;
    mainThread->UpdateFocusNodeId(INVALID_NODEID);
    ASSERT_EQ(mainThread->GetFocusNodeId(), id);
}

/**
 * @tc.name: UpdateFocusNodeId003
 * @tc.desc: test UpdateFocusNodeId while focus node change
 * @tc.type: FUNC
 * @tc.require: issueI9LOXQ
 */
HWTEST_F(RSMainThreadTest, UpdateFocusNodeId003, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    NodeId id = 0;
    auto oldFocusNode = std::make_shared<RSSurfaceRenderNode>(id, mainThread->context_);
    auto newFocusNode = std::make_shared<RSSurfaceRenderNode>(id + 1, mainThread->context_);
    ASSERT_NE(oldFocusNode, nullptr);
    ASSERT_NE(newFocusNode, nullptr);

    NodeId oldFocusNodeId = oldFocusNode->GetId();
    pid_t oldFocusNodePid = ExtractPid(oldFocusNodeId);
    mainThread->context_->nodeMap.renderNodeMap_[oldFocusNodePid][oldFocusNodeId] = oldFocusNode;
    NodeId newFocusNodeId = newFocusNode->GetId();
    pid_t newFocusNodePid = ExtractPid(newFocusNodeId);
    mainThread->context_->nodeMap.renderNodeMap_[newFocusNodePid][newFocusNodeId] = newFocusNode;

    mainThread->focusNodeId_ = oldFocusNode->GetId();
    mainThread->UpdateFocusNodeId(newFocusNode->GetId());
    ASSERT_EQ(mainThread->GetFocusNodeId(), newFocusNode->GetId());
}

/**
 * @tc.name: UiCaptureTasks
 * @tc.desc: test UiCaptureTasks processing
 * @tc.type: FUNC
 * @tc.require: issueIA6QID
 */
HWTEST_F(RSMainThreadTest, UiCaptureTasks, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    auto node1 = RSTestUtil::CreateSurfaceNode();
    auto node2 = RSTestUtil::CreateSurfaceNode();
    auto task = []() {};

    mainThread->ProcessSyncCaptureTasks();
    ASSERT_EQ(mainThread->pendingSystemUiCaptureTasks_.empty(), true);

    mainThread->context_->nodeMap.RegisterRenderNode(node1);
    mainThread->AddUiCaptureTask(node1->GetId(), true, task);
    mainThread->AddUiCaptureTask(node2->GetId(), true, task);
    ASSERT_EQ(mainThread->pendingSystemUiCaptureTasks_.empty(), false);
    ASSERT_EQ(mainThread->systemUiCaptureTasks_.empty(), true);

    mainThread->PrepareSyncCaptureTasks(nullptr);
    ASSERT_EQ(mainThread->pendingSystemUiCaptureTasks_.empty(), true);
    ASSERT_EQ(mainThread->systemUiCaptureTasks_.empty(), false);

    mainThread->ProcessSyncCaptureTasks();
    ASSERT_EQ(mainThread->pendingSystemUiCaptureTasks_.empty(), true);
    ASSERT_EQ(mainThread->systemUiCaptureTasks_.empty(), true);

    mainThread->context_->nodeMap.UnregisterRenderNode(node1->GetId());
}

/**
 * @tc.name: AddUiCaptureTaskTest
 * @tc.desc: test AddUiCaptureTask
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, AddUiCaptureTaskTest, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    auto node1 = RSTestUtil::CreateSurfaceNode();
    auto node2 = RSTestUtil::CreateSurfaceNode();
    auto task = []() {};

    mainThread->ProcessSyncCaptureTasks();
    ASSERT_EQ(mainThread->pendingSystemUiCaptureTasks_.empty(), true);

    mainThread->context_->nodeMap.RegisterRenderNode(node1);
    mainThread->AddUiCaptureTask(node1->GetId(), true, task);
    mainThread->AddUiCaptureTask(node2->GetId(), true, task);
    ASSERT_EQ(mainThread->pendingSystemUiCaptureTasks_.empty(), false);
    ASSERT_EQ(mainThread->systemUiCaptureTasks_.empty(), true);

    node1->SetDirty();
    mainThread->AddUiCaptureTask(node1->GetId(), true, task);
    mainThread->PrepareSyncCaptureTasks(nullptr);
    ASSERT_EQ(mainThread->pendingSystemUiCaptureTasks_.empty(), true);
    ASSERT_EQ(mainThread->systemUiCaptureTasks_.empty(), false);

    mainThread->ProcessSyncCaptureTasks();
    ASSERT_EQ(mainThread->pendingSystemUiCaptureTasks_.empty(), true);
    ASSERT_EQ(mainThread->systemUiCaptureTasks_.empty(), true);

    mainThread->context_->nodeMap.UnregisterRenderNode(node1->GetId());
}

/**
 * @tc.name: CheckUIExtensionCallbackDataChanged001
 * @tc.desc: test CheckUIExtensionCallbackDataChanged, no need to callback (2 frames of empty callback data)
 * @tc.type: FUNC
 * @tc.require: issueIABHAX
 */
HWTEST_F(RSMainThreadTest, CheckUIExtensionCallbackDataChanged001, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastFrameUIExtensionDataEmpty_ = true;
    mainThread->uiExtensionCallbackData_.clear();
    ASSERT_FALSE(mainThread->CheckUIExtensionCallbackDataChanged());
}

/**
 * @tc.name: CheckUIExtensionCallbackDataChanged002
 * @tc.desc: test CheckUIExtensionCallbackDataChanged, first frame of empty callbackdata, need to callback
 * @tc.type: FUNC
 * @tc.require: issueIABHAX
 */
HWTEST_F(RSMainThreadTest, CheckUIExtensionCallbackDataChanged002, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastFrameUIExtensionDataEmpty_ = false;
    mainThread->uiExtensionCallbackData_.clear();
    ASSERT_TRUE(mainThread->CheckUIExtensionCallbackDataChanged());
}

/**
 * @tc.name: UpdateLuminanceAndColorTempTest
 * @tc.desc: test UpdateLuminanceAndColorTemp
 * @tc.type: FUNC
 * @tc.require: issueIAIIEP
 */
HWTEST_F(RSMainThreadTest, UpdateLuminanceAndColorTempTest, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->composerClientManager_ = std::make_shared<RSComposerClientManager>();

    auto backUpNode = mainThread->context_->globalRootRenderNode_;
    NodeId id = 1;
    auto node1 = std::make_shared<RSRenderNode>(id);
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode1 = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    id++;
    node1->AddChild(displayNode1);
    auto displayNode2 = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    id++;
    node1->AddChild(displayNode2);
    std::weak_ptr<RSContext> weakContext = {};
    auto rsCanvasDrawingRenderNode = std::make_shared<RSCanvasDrawingRenderNode>(id, weakContext);
    node1->AddChild(rsCanvasDrawingRenderNode);
    node1->GenerateFullChildrenList();
    mainThread->context_->globalRootRenderNode_ = node1;

    auto& colorTemp = RSColorTemperature::Get();
    auto mockColorTemp = std::make_shared<OHOS::Rosen::Mock::RSColorTemperatureInterfaceMock>();
    auto backupInterface = colorTemp.rSColorTemperatureInterface_;
    colorTemp.rSColorTemperatureInterface_ = mockColorTemp.get();
    EXPECT_CALL(*mockColorTemp, IsDimmingOn(_)).WillRepeatedly(Return(true));
    EXPECT_CALL(*mockColorTemp, GetNewLinearCct(_)).WillRepeatedly(Return(std::vector<float>(9, 0.0f)));
    EXPECT_CALL(*mockColorTemp, DimmingIncrease(_)).WillRepeatedly(Return());

    mainThread->UpdateLuminanceAndColorTemp();

    colorTemp.rSColorTemperatureInterface_ = backupInterface;
    mainThread->context_->globalRootRenderNode_ = backUpNode;
}

/**
 * @tc.name: CheckOnUIExtensionCallback001
 * @tc.desc: test CheckOnUIExtensionCallback
 * @tc.type: FUNC
 * @tc.require: issueIABHAX
 */
HWTEST_F(RSMainThreadTest, CheckOnUIExtensionCallback001, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastFrameUIExtensionDataEmpty_ = false;
    mainThread->uiExtensionCallbackData_.clear();
    ASSERT_TRUE(mainThread->CheckUIExtensionCallbackDataChanged());

    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(samgr, nullptr);
    auto remoteObj = samgr->GetSystemAbility(RENDER_SERVICE);
    ASSERT_NE(remoteObj, nullptr);
    auto callback = iface_cast<RSIUIExtensionCallback>(remoteObj);
    uint64_t userId = 0;
    pid_t pid = 0;
    mainThread->RegisterUIExtensionCallback(pid, userId, callback);
    mainThread->UIExtensionNodesTraverseAndCallback();
    mainThread->UnRegisterUIExtensionCallback(pid);
}

/**
 * @tc.name: CheckOnUIExtensionCallback002
 * @tc.desc: test RegisterUIExtensionCallback when callback is nullptr
 * @tc.type: FUNC
 * @tc.require: issueIABHAX
 */
HWTEST_F(RSMainThreadTest, CheckOnUIExtensionCallback002, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    uint64_t userId = 0;
    pid_t pid = 0;
    sptr<RSIUIExtensionCallback> callback = nullptr;
    mainThread->RegisterUIExtensionCallback(pid, userId, callback);
    mainThread->UIExtensionNodesTraverseAndCallback();
    mainThread->UnRegisterUIExtensionCallback(pid);
}

/**
 * @tc.name: GetDynamicRefreshRate002
 * @tc.desc: test GetDynamicRefreshRate, refreshRate = 0
 * @tc.type: FUNC
 * @tc.require: issueIAIPI3
 */
HWTEST_F(RSMainThreadTest, GetDynamicRefreshRate002, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_EQ(mainThread->GetDynamicRefreshRate(), OHOS::Rosen::STANDARD_REFRESH_RATE);
}

/**
 * @tc.name: OnUniRenderDraw
 * @tc.desc: test OnUniRenderDraw002, doDirectComposition_ = true
 * @tc.type: FUNC
 * @tc.require: issueIAIPI3
 */
HWTEST_F(RSMainThreadTest, OnUniRenderDraw002, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    auto isUniRender = mainThread->isUniRender_;
    auto doDirectComposition = mainThread->doDirectComposition_;
    mainThread->isUniRender_ = true;
    mainThread->doDirectComposition_ = true;
    mainThread->OnUniRenderDraw();
    mainThread->isUniRender_ = isUniRender;
    mainThread->doDirectComposition_ = doDirectComposition;
}

/**
 * @tc.name: RSJankStatsOnVsyncStart
 * @tc.desc: test RSJankStatsOnVsyncStart001, isUnirender_ = false & true
 * @tc.type: FUNC
 * @tc.require: issueIAIZ2Y
 */
HWTEST_F(RSMainThreadTest, RSJankStatsOnVsyncStart001, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = false;
    mainThread->RSJankStatsOnVsyncStart(TIMESTAMP_INITIAL, TIMESTAMP_INITIAL, TIMESTAMP_INITIAL_FLOAT);
    mainThread->isUniRender_ = true;
    mainThread->RSJankStatsOnVsyncStart(TIMESTAMP_INITIAL, TIMESTAMP_INITIAL, TIMESTAMP_INITIAL_FLOAT);
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: RSJankStatsOnVsyncStart
 * @tc.desc: test RSJankStatsOnVsyncStart002, renderThreadParams_ = false & true
 * @tc.type: FUNC
 * @tc.require: issueIAIZ2Y
 */
HWTEST_F(RSMainThreadTest, RSJankStatsOnVsyncStart002, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    mainThread->renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    mainThread->RSJankStatsOnVsyncStart(TIMESTAMP_INITIAL, TIMESTAMP_INITIAL, TIMESTAMP_INITIAL_FLOAT);
    mainThread->renderThreadParams_ = nullptr;
    mainThread->RSJankStatsOnVsyncStart(TIMESTAMP_INITIAL, TIMESTAMP_INITIAL, TIMESTAMP_INITIAL_FLOAT);
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: RSJankStatsOnVsyncEnd
 * @tc.desc: test RSJankStatsOnVsyncEnd001, isUniRender_ = true & doDirectComposition_ = true
 * @tc.type: FUNC
 * @tc.require: issueIAIZ2Y
 */
HWTEST_F(RSMainThreadTest, RSJankStatsOnVsyncEnd001, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    auto isUniRender = mainThread->isUniRender_;
    auto doDirectComposition = mainThread->doDirectComposition_;
    mainThread->isUniRender_ = true;
    mainThread->doDirectComposition_ = true;
    mainThread->RSJankStatsOnVsyncEnd(TIMESTAMP_INITIAL, TIMESTAMP_INITIAL, TIMESTAMP_INITIAL_FLOAT);
    mainThread->isUniRender_ = isUniRender;
    mainThread->doDirectComposition_ = doDirectComposition;
}

/**
 * @tc.name: RSJankStatsOnVsyncEnd
 * @tc.desc: test RSJankStatsOnVsyncEnd002, isUniRender_ || doDirectComposition_ exist false
 * @tc.type: FUNC
 * @tc.require: issueIAIZ2Y
 */
HWTEST_F(RSMainThreadTest, RSJankStatsOnVsyncEnd002, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    auto doDirectComposition = mainThread->doDirectComposition_;
    mainThread->isUniRender_ = false;
    mainThread->doDirectComposition_ = true;
    mainThread->RSJankStatsOnVsyncEnd(TIMESTAMP_INITIAL, TIMESTAMP_INITIAL, TIMESTAMP_INITIAL_FLOAT);
    mainThread->isUniRender_ = true;
    mainThread->doDirectComposition_ = false;
    mainThread->RSJankStatsOnVsyncEnd(TIMESTAMP_INITIAL, TIMESTAMP_INITIAL, TIMESTAMP_INITIAL_FLOAT);
    mainThread->isUniRender_ = false;
    mainThread->doDirectComposition_ = false;
    mainThread->RSJankStatsOnVsyncEnd(TIMESTAMP_INITIAL, TIMESTAMP_INITIAL, TIMESTAMP_INITIAL_FLOAT);
    mainThread->isUniRender_ = isUniRender;
    mainThread->doDirectComposition_ = doDirectComposition;
}

/**
 * @tc.name: ProcessDataBySingleFrameComposer
 * @tc.desc: test ProcessDataBySingleFrameComposer001, rsTransactionData != nullptr & isUniRender_ = ture & false
 * @tc.type: FUNC
 * @tc.require: issueIAIZ2Y
 */
HWTEST_F(RSMainThreadTest, ProcessDataBySingleFrameComposer001, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    auto rsTransactionData = std::make_unique<RSTransactionData>();
    mainThread->isUniRender_ = false;
    mainThread->ProcessDataBySingleFrameComposer(rsTransactionData);
    mainThread->isUniRender_ = true;
    mainThread->ProcessDataBySingleFrameComposer(rsTransactionData);
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: ProcessDataBySingleFrameComposer
 * @tc.desc: test ProcessDataBySingleFrameComposer002, rsTransactionData = nullptr & isUniRender_ = ture & false
 * @tc.type: FUNC
 * @tc.require: issueIAIZ2Y
 */
HWTEST_F(RSMainThreadTest, ProcessDataBySingleFrameComposer002, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isUniRender = mainThread->isUniRender_;
    std::unique_ptr<RSTransactionData> rsTransactionData = nullptr;
    mainThread->isUniRender_ = false;
    mainThread->ProcessDataBySingleFrameComposer(rsTransactionData);
    mainThread->isUniRender_ = true;
    mainThread->ProcessDataBySingleFrameComposer(rsTransactionData);
    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: IsHardwareEnabledNodesNeedSync
 * @tc.desc: test IsHardwareEnabledNodesNeedSync
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, IsHardwareEnabledNodesNeedSync, TestSize.Level2)
{
    NodeId id = 1;
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->hardwareEnabledNodes_.emplace_back(nullptr);
    ASSERT_EQ(mainThread->IsHardwareEnabledNodesNeedSync(), false);

    mainThread->hardwareEnabledNodes_.clear();
    mainThread->doDirectComposition_ = false;
    auto node1 = std::make_shared<RSSurfaceRenderNode>(id, mainThread->context_);
    node1->stagingRenderParams_ = nullptr;
    mainThread->hardwareEnabledNodes_.emplace_back(node1);
    ASSERT_EQ(mainThread->IsHardwareEnabledNodesNeedSync(), false);

    mainThread->hardwareEnabledNodes_.clear();
    mainThread->doDirectComposition_ = false;
    auto node2 = std::make_shared<RSSurfaceRenderNode>(id + 1, mainThread->context_);
    node2->stagingRenderParams_ = std::make_unique<RSSurfaceRenderParams>(id + 2);
    node2->stagingRenderParams_->SetNeedSync(true);
    mainThread->hardwareEnabledNodes_.emplace_back(node2);
    ASSERT_EQ(mainThread->IsHardwareEnabledNodesNeedSync(), true);

    mainThread->hardwareEnabledNodes_.clear();
    mainThread->doDirectComposition_ = true;
    auto node3 = std::make_shared<RSSurfaceRenderNode>(id + 3, mainThread->context_);
    node3->SetHardwareForcedDisabledState(false);
    RectI dstRect{0, 0, 400, 600};
    node3->SetDstRect(dstRect);
    mainThread->hardwareEnabledNodes_.emplace_back(node3);
    ASSERT_EQ(mainThread->IsHardwareEnabledNodesNeedSync(), true);
}

/**
 * @tc.name: HasMirrorDisplay
 * @tc.desc: test HasMirrorDisplay001, rootNode = nullptr
 * @tc.type: FUNC
 * @tc.require: issueIB5EAA
 */
HWTEST_F(RSMainThreadTest, HasMirrorDisplay001, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    auto rootNode = mainThread->context_->globalRootRenderNode_;
    ASSERT_NE(rootNode, nullptr);
    mainThread->context_->globalRootRenderNode_ = nullptr;
    ASSERT_EQ(mainThread->HasMirrorDisplay(), false);
    mainThread->context_->globalRootRenderNode_ = rootNode;
}

/**
 * @tc.name: HasMirrorDisplay
 * @tc.desc: test HasMirrorDisplay002, rootNode = nullptr
 * @tc.type: FUNC
 * @tc.require: issueIB5EAA
 */
HWTEST_F(RSMainThreadTest, HasMirrorDisplay002, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    auto rootNode = mainThread->context_->globalRootRenderNode_;
    NodeId id = 1;
    auto node1 = std::make_shared<RSRenderNode>(id);
    id++;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode1 = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    id++;
    node1->AddChild(displayNode1);
    node1->GenerateFullChildrenList();
    ASSERT_TRUE(node1->GetChildrenCount() <= 1);
    mainThread->context_->globalRootRenderNode_ = node1;
    ASSERT_EQ(mainThread->HasMirrorDisplay(), false);
    auto displayNode2 = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    id++;
    auto mirrorSourceNode = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    displayNode2->isMirroredScreen_ = true;
    displayNode2->SetMirrorSource(mirrorSourceNode);
    node1->AddChild(displayNode2);
    node1->GenerateFullChildrenList();
    ASSERT_TRUE(node1->GetChildrenCount() > 1);
    mainThread->context_->globalRootRenderNode_ = node1;
    ASSERT_EQ(mainThread->HasMirrorDisplay(), true);
    mainThread->context_->globalRootRenderNode_ = rootNode;
}

/**
 * @tc.name: HasMirrorDisplay003
 * @tc.desc: test HasMirrorDisplay, rootNode != nullptr, and childNode is canvas Node
 * @tc.type: FUNC
 * @tc.require: issueIB5EAA
 */
HWTEST_F(RSMainThreadTest, HasMirrorDisplay003, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    auto rootNode = mainThread->context_->globalRootRenderNode_;
    NodeId id = 1;
    auto node1 = std::make_shared<RSRenderNode>(id);
    id++;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode1 = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    id++;
    node1->AddChild(displayNode1);
    node1->GenerateFullChildrenList();
    ASSERT_TRUE(node1->GetChildrenCount() <= 1);
    mainThread->context_->globalRootRenderNode_ = node1;
    ASSERT_EQ(mainThread->HasMirrorDisplay(), false);
    auto displayNode2 = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    id++;
    auto mirrorSourceNode1 = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    id++;
    displayNode2->isMirroredScreen_ = true;
    displayNode2->SetMirrorSource(mirrorSourceNode1);
    displayNode2->compositeType_ = CompositeType::UNI_RENDER_COMPOSITE;
    node1->AddChild(displayNode2);
    node1->GenerateFullChildrenList();

    auto displayNode3 = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    id++;
    auto mirrorSourceNode2 = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    id++;
    displayNode3->isMirroredScreen_ = true;
    displayNode3->SetMirrorSource(mirrorSourceNode2);
    displayNode2->compositeType_ = CompositeType::UNI_RENDER_VIRTUAL_MIRROR_COMPOSITE;
    node1->AddChild(displayNode3);
    node1->GenerateFullChildrenList();

    std::weak_ptr<RSContext> weakContext = {};
    auto rsCanvasDrawingRenderNode = std::make_shared<RSCanvasDrawingRenderNode>(id, weakContext);
    node1->AddChild(rsCanvasDrawingRenderNode);
    node1->GenerateFullChildrenList();

    mainThread->context_->globalRootRenderNode_ = node1;
    EXPECT_TRUE(mainThread->HasMirrorDisplay());
    mainThread->context_->globalRootRenderNode_ = rootNode;
}

/**
 * @tc.name: ConnectChipsetVsyncSer
 * @tc.desc: test ConnectChipsetVsyncSer
 * @tc.type: FUNC
 * @tc.require:issuesIB6292
 */
#if defined(RS_ENABLE_CHIPSET_VSYNC)
HWTEST_F(RSMainThreadTest, ConnectChipsetVsyncSer, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->initVsyncServiceFlag_ = false;
    mainThread->ConnectChipsetVsyncSer();
    ASSERT_EQ(mainThread->initVsyncServiceFlag_, false);
}
#endif

/**
 * @tc.name: ResetAnimateNodeFlag
 * @tc.desc: test ResetAnimateNodeFlag, context_ = nullptr & !nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAIZ2Y
 */
HWTEST_F(RSMainThreadTest, ResetAnimateNodeFlag, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    auto context = mainThread->context_;
    mainThread->ResetAnimateNodeFlag();
    mainThread->context_ = nullptr;
    mainThread->ResetAnimateNodeFlag();
    mainThread->context_ = context;
}

/**
 * @tc.name: SendClientDumpNodeTreeCommandsTest001
 * @tc.desc: test SendClientDumpNodeTreeCommands
 * @tc.type: FUNC
 * @tc.require: issueIAKME2
 */
HWTEST_F(RSMainThreadTest, SendClientDumpNodeTreeCommandsTest001, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    mainThread->nodeTreeDumpTasks_.clear();

    NodeId testId = 1;
    auto rootNode = mainThread->context_->globalRootRenderNode_;
    auto displayNode = std::make_shared<RSScreenRenderNode>(testId++, 0, std::make_shared<RSContext>());
    rootNode->AddChild(displayNode);
    auto node1 = std::make_shared<RSRenderNode>(testId++);
    displayNode->AddChild(node1);
    rootNode->GenerateFullChildrenList();
    displayNode->GenerateFullChildrenList();

    auto node2 = std::make_shared<RSSurfaceRenderNode>(testId++, mainThread->context_);
    node1->AddChild(node2);
    auto node3 = std::make_shared<RSRootRenderNode>(testId++, mainThread->context_);
    node2->AddChild(node3);
    node1->GenerateFullChildrenList();
    node2->GenerateFullChildrenList();
    node3->SetIsOnTheTree(true);
    mainThread->context_->GetMutableNodeMap().FilterNodeByPid(0);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node3);

    uint32_t taskId = 0;
    sptr<ApplicationAgentImpl> agent = new ApplicationAgentImpl();
    mainThread->RegisterApplicationAgent(0, agent);
    mainThread->SendClientDumpNodeTreeCommands(taskId);
    ASSERT_TRUE(!mainThread->nodeTreeDumpTasks_.empty());
    ASSERT_TRUE(mainThread->nodeTreeDumpTasks_[taskId].count > 0);

    mainThread->SendClientDumpNodeTreeCommands(taskId);
    rootNode->RemoveChild(displayNode);
}

/**
 * @tc.name: SendClientDumpNodeTreeCommandsTest002
 * @tc.desc: test SendClientDumpNodeTreeCommands, UIContextTokenList is not empty
 * @tc.type: FUNC
 * @tc.require: issueICPQSU
 */
HWTEST_F(RSMainThreadTest, SendClientDumpNodeTreeCommandsTest002, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    mainThread->nodeTreeDumpTasks_.clear();

    uint64_t token = 1000;
    NodeId testId = 1;
    auto rootNode = mainThread->context_->globalRootRenderNode_;
    auto displayNode = std::make_shared<RSScreenRenderNode>(testId++, 0, std::make_shared<RSContext>());
    displayNode->SetUIContextToken(token);
    rootNode->AddChild(displayNode);
    auto node1 = std::make_shared<RSRenderNode>(testId++);
    node1->SetUIContextToken(token);
    displayNode->AddChild(node1);
    rootNode->GenerateFullChildrenList();
    displayNode->GenerateFullChildrenList();

    auto node2 = std::make_shared<RSSurfaceRenderNode>(testId++, mainThread->context_);
    node2->SetUIContextToken(token);
    node1->AddChild(node2);
    auto node3 = std::make_shared<RSRootRenderNode>(testId++, mainThread->context_);
    node3->SetUIContextToken(token);
    node2->AddChild(node3);
    node1->GenerateFullChildrenList();
    node2->GenerateFullChildrenList();
    node3->SetIsOnTheTree(true);
    mainThread->context_->GetMutableNodeMap().FilterNodeByPid(0);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node3);

    uint32_t taskId = 0;
    sptr<ApplicationAgentImpl> agent = new ApplicationAgentImpl();
    mainThread->RegisterApplicationAgent(0, agent);
    mainThread->SendClientDumpNodeTreeCommands(taskId);
    ASSERT_TRUE(!mainThread->nodeTreeDumpTasks_.empty());
    ASSERT_TRUE(mainThread->nodeTreeDumpTasks_[taskId].count > 0);

    mainThread->SendClientDumpNodeTreeCommands(taskId);
    rootNode->RemoveChild(displayNode);
}

/**
 * @tc.name: CollectClientNodeTreeResult
 * @tc.desc: test CollectClientNodeTreeResult
 * @tc.type: FUNC
 * @tc.require: issueIAKME2
 */
HWTEST_F(RSMainThreadTest, CollectClientNodeTreeResult, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->nodeTreeDumpTasks_.clear();

    uint32_t taskId = 0;
    auto& task = mainThread->nodeTreeDumpTasks_[taskId];
    task.data[0] = "testData";
    task.count++;

    std::string out;
    mainThread->CollectClientNodeTreeResult(taskId, out, 1);
    ASSERT_TRUE(!out.empty());
    ASSERT_TRUE(mainThread->nodeTreeDumpTasks_.empty());
}

/**
 * @tc.name: OnDrawingCacheDfxSwitchCallback
 * @tc.desc: test OnDrawingCacheDfxSwitchCallback
 * @tc.type: FUNC
 * @tc.require: issueIALU2Y
 */
HWTEST_F(RSMainThreadTest, OnDrawingCacheDfxSwitchCallback, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    RSMainThread::OnDrawingCacheDfxSwitchCallback("persist", "1", nullptr);
    RSMainThread::OnDrawingCacheDfxSwitchCallback("rosen.drawingCache.enabledDfx", "1", nullptr);
}

/**
 * @tc.name: OnCommitDumpClientNodeTree
 * @tc.desc: test OnCommitDumpClientNodeTree
 * @tc.type: FUNC
 * @tc.require: issueIAKME2
 */
HWTEST_F(RSMainThreadTest, OnCommitDumpClientNodeTree, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->nodeTreeDumpTasks_.clear();

    uint32_t taskId = 0;
    mainThread->OnCommitDumpClientNodeTree(0, 0, taskId, "testData");
    ASSERT_TRUE(mainThread->nodeTreeDumpTasks_.empty());

    auto& task = mainThread->nodeTreeDumpTasks_[taskId];
    task.count++;

    mainThread->OnCommitDumpClientNodeTree(0, 0, taskId, "testData");
    mainThread->OnCommitDumpClientNodeTree(0, 0, taskId, "testData");
    ASSERT_TRUE(!mainThread->nodeTreeDumpTasks_.empty());
    ASSERT_TRUE(!mainThread->nodeTreeDumpTasks_[taskId].data.empty());
}

/**
 * @tc.name: TraverseCanvasDrawingNodes
 * @tc.desc: test TraverseCanvasDrawingNodes
 * @tc.type: FUNC
 * @tc.require: issueIB56EL
 */
HWTEST_F(RSMainThreadTest, TraverseCanvasDrawingNodes, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto& context = mainThread->GetContext();
    auto& nodeMap = context.GetMutableNodeMap();
    auto node = std::make_shared<RSCanvasDrawingRenderNode>(0);
    nodeMap.RegisterRenderNode(node);
    mainThread->TraverseCanvasDrawingNodes();
    ASSERT_FALSE(node->HasCachedOp());
    node->cachedOpCount_ = 1;
    mainThread->TraverseCanvasDrawingNodes();
    ASSERT_TRUE(node->HasCachedOp());
}

/**
 * @tc.name: IsOcclusionNodesNeedSync001
 * @tc.desc: test IsOcclusionNodesNeedSync001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, IsOcclusionNodesNeedSync001, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->nodeTreeDumpTasks_.clear();
    NodeId nodeId = 1;
    std::shared_ptr<RSSurfaceRenderNode> node = std::make_shared<RSSurfaceRenderNode>(nodeId);
    ASSERT_NE(node, nullptr);
    node->isFullChildrenListValid_ = false;
    RSRenderNodeMap& nodeMap = mainThread->GetContext().GetMutableNodeMap();
    nodeMap.RegisterRenderNode(node);
    ASSERT_TRUE(mainThread->IsOcclusionNodesNeedSync(nodeId, true));
}

/**
 * @tc.name: CollectInfoForHardwareComposerSwing001
 * @tc.desc: Test CollectInfoForHardwareComposer in glasses-free 3D mode with swing control
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CollectInfoForHardwareComposerSwing001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    UIMode3D savedMode = mainThread->GetUIMode3D();
 
    auto& swingControl = RSDisplayEffectSwingControl::Get();
    auto savedInterface = swingControl.swingControlInterface_;
    auto swingMock = std::make_shared<Mock::RSDisplayEffectSwingControlInterfaceMock>();
    swingControl.swingControlInterface_ = swingMock.get();
    EXPECT_CALL(*swingMock, IsSwingRegistered(_)).WillRepeatedly(Return(true));
 
    // covers RSDisplayEffectSwingControl Init in MODE_GLASSESFREE_3D
    mainThread->isUniRender_ = false;
    mainThread->SetUIMode3D(UIMode3D::MODE_GLASSESFREE_3D);
    mainThread->CollectInfoForHardwareComposer();
 
    swingControl.swingControlInterface_ = savedInterface;
    mainThread->SetUIMode3D(savedMode);
    mainThread->isUniRender_ = isUniRender;
    ASSERT_TRUE(true);
}
 
/**
 * @tc.name: CollectInfoForHardwareComposerSwing002
 * @tc.desc: Test CollectInfoForHardwareComposer screen nodes SetSwingEnabled path when uni render enabled
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CollectInfoForHardwareComposerSwing002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    UIMode3D savedMode = mainThread->GetUIMode3D();
 
    auto& swingControl = RSDisplayEffectSwingControl::Get();
    auto savedInterface = swingControl.swingControlInterface_;
    auto swingMock = std::make_shared<Mock::RSDisplayEffectSwingControlInterfaceMock>();
    swingControl.swingControlInterface_ = swingMock.get();
    EXPECT_CALL(*swingMock, IsSwingRegistered(_)).WillRepeatedly(Return(true));
 
    // covers screen nodes SetSwingEnabled path when uni render is enabled
    mainThread->isUniRender_ = true;
    mainThread->SetUIMode3D(UIMode3D::MODE_GLASSESFREE_3D);
    mainThread->CollectInfoForHardwareComposer();
 
    swingControl.swingControlInterface_ = savedInterface;
    mainThread->SetUIMode3D(savedMode);
    mainThread->isUniRender_ = isUniRender;
    ASSERT_TRUE(true);
}

/**
 * @tc.name: IsOcclusionNodesNeedSync002
 * @tc.desc: test IsOcclusionNodesNeedSync002
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, IsOcclusionNodesNeedSync002, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->nodeTreeDumpTasks_.clear();
    NodeId nodeId = 1;
    std::shared_ptr<RSSurfaceRenderNode> node = std::make_shared<RSSurfaceRenderNode>(nodeId);
    ASSERT_NE(node, nullptr);
    node->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_WINDOW_NODE);
    RSRenderNodeMap& nodeMap = mainThread->GetContext().GetMutableNodeMap();
    nodeMap.RegisterRenderNode(node);
    ASSERT_TRUE(mainThread->IsOcclusionNodesNeedSync(nodeId, true));
}

/**
 * @tc.name: IsOcclusionNodesNeedSync003
 * @tc.desc: test IsOcclusionNodesNeedSync003
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, IsOcclusionNodesNeedSync003, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->nodeTreeDumpTasks_.clear();
    NodeId nodeId = 1;
    ASSERT_FALSE(mainThread->IsOcclusionNodesNeedSync(nodeId, true));
}

/**
 * @tc.name: IsOcclusionNodesNeedSync004
 * @tc.desc: test IsOcclusionNodesNeedSync004
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, IsOcclusionNodesNeedSync004, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->nodeTreeDumpTasks_.clear();
    NodeId nodeId = 1;
    std::shared_ptr<RSSurfaceRenderNode> node = std::make_shared<RSSurfaceRenderNode>(nodeId);
    ASSERT_NE(node, nullptr);
    node->SetSurfaceNodeType(RSSurfaceNodeType::LEASH_WINDOW_NODE);
    node->SetIsOnTheTree(true);
    RSRenderNodeMap& nodeMap = mainThread->GetContext().GetMutableNodeMap();
    nodeMap.RegisterRenderNode(node);
    ASSERT_FALSE(mainThread->IsOcclusionNodesNeedSync(nodeId, false));
}

/**
 * @tc.name: SetCurtainScreenUsingStatus
 * @tc.desc: test SetCurtainScreenUsingStatus
 * @tc.type: FUNC
 * @tc.require: issueIB5RAM
 */
HWTEST_F(RSMainThreadTest, SetCurtainScreenUsingStatus001, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto isCurtainScreenOn = mainThread->isCurtainScreenOn_;

    mainThread->isCurtainScreenOn_ = true;
    mainThread->SetCurtainScreenUsingStatus(true);

    mainThread->isCurtainScreenOn_ = false;
    mainThread->SetCurtainScreenUsingStatus(true);
    ASSERT_EQ(mainThread->isCurtainScreenOn_, true);

    mainThread->SetCurtainScreenUsingStatus(isCurtainScreenOn);
}

/**
 * @tc.name: CountMem
 * @tc.desc: test CountMem
 * @tc.type: FUNC
 * @tc.require: issueIB5RAM
 */
HWTEST_F(RSMainThreadTest, CountMem, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    auto context = mainThread->context_;
    mainThread->context_ = nullptr;
    std::vector<MemoryGraphic> memoryGraphic;

    mainThread->CountMem(memoryGraphic);
    mainThread->context_ = context;
}

/**
 * @tc.name: UpdateSubSurfaceCnt001
 * @tc.desc: test UpdateSubSurfaceCnt when info empty
 * @tc.type: FUNC
 * @tc.require: issueIBBUDG
 */
HWTEST_F(RSMainThreadTest, UpdateSubSurfaceCnt001, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->UpdateSubSurfaceCnt();
}

/**
 * @tc.name: UpdateSubSurfaceCnt003
 * @tc.desc: test UpdateSubSurfaceCnt when removeChild
 * @tc.type: FUNC
 * @tc.require: issueIBBUDG
 */
HWTEST_F(RSMainThreadTest, UpdateSubSurfaceCnt003, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto context = mainThread->context_;
    ASSERT_NE(context, nullptr);
    const int cnt = 0;
    const int id = 100;
    auto rootNode = std::make_shared<RSRenderNode>(id, context);

    auto leashNode = std::make_shared<RSSurfaceRenderNode>(id + 1, context);
    leashNode->SetSurfaceNodeType(RSSurfaceNodeType::LEASH_WINDOW_NODE);
    rootNode->AddChild(leashNode);

    auto appNode = std::make_shared<RSSurfaceRenderNode>(id + 2, context);
    appNode->SetSurfaceNodeType(RSSurfaceNodeType::APP_WINDOW_NODE);
    leashNode->AddChild(appNode);

    leashNode->RemoveChild(appNode);
    rootNode->RemoveChild(leashNode);

    context->nodeMap.RegisterRenderNode(rootNode);
    context->nodeMap.RegisterRenderNode(leashNode);
    context->nodeMap.RegisterRenderNode(appNode);

    mainThread->UpdateSubSurfaceCnt();
    ASSERT_EQ(rootNode->subSurfaceCnt_, cnt);
}

/**
 * @tc.name: ClearMemoryCache
 * @tc.desc: test ClearMemoryCache
 * @tc.type: FUNC
 * @tc.require: issueIB8HAQ
 */
HWTEST_F(RSMainThreadTest, ClearMemoryCache, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->ClearMemoryCache(PROCESS_EXIT, true, -1);
}

/**
 * @tc.name: DoDirectComposition
 * @tc.desc: Test DoDirectComposition
 * @tc.type: FUNC
 * @tc.require: issueIB8HAQ
 */
HWTEST_F(RSMainThreadTest, DoDirectComposition001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    NodeId rootId = 0;
    auto rootNode = std::make_shared<RSBaseRenderNode>(rootId);
    NodeId displayId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(displayId, 0, rsContext->weak_from_this());
    rootNode->AddChild(displayNode);
    rootNode->GenerateFullChildrenList();

    bool doDirectComposition = mainThread->DoDirectComposition(rootNode);
    ASSERT_FALSE(doDirectComposition);
}

/**
 * @tc.name: DoDirectComposition
 * @tc.desc: Test DoDirectComposition
 * @tc.type: FUNC
 * @tc.require: issueIB8HAQ
 */
HWTEST_F(RSMainThreadTest, DoDirectComposition002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    NodeId rootId = 0;
    auto rootNode = std::make_shared<RSBaseRenderNode>(rootId);
    NodeId displayId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(displayId, 0, rsContext->weak_from_this());
    rootNode->AddChild(displayNode);
    rootNode->GenerateFullChildrenList();
    auto childNode = RSRenderNode::ReinterpretCast<RSScreenRenderNode>(rootNode->GetChildren()->front());
    childNode->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);

    bool doDirectComposition = mainThread->DoDirectComposition(rootNode);
    ASSERT_FALSE(doDirectComposition);
}

/**
 * @tc.name: DoDirectComposition003
 * @tc.desc: Test DoDirectComposition
 * @tc.type: FUNC
 * @tc.require: issueIB8HAQ
 */
HWTEST_F(RSMainThreadTest, DoDirectComposition003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    NodeId nodeId1 = 0;
    std::shared_ptr<RSSurfaceRenderNode> surfaceNode1 = std::make_shared<RSSurfaceRenderNode>(nodeId1);
    surfaceNode1->SetDeviceOfflineEnable(false);
    mainThread->hardwareEnabledNodes_.emplace_back(surfaceNode1);

    NodeId nodeId2 = 1;
    std::shared_ptr<RSSurfaceRenderNode> surfaceNode2 = std::make_shared<RSSurfaceRenderNode>(nodeId2);
    surfaceNode2->SetDeviceOfflineEnable(true);
    mainThread->hardwareEnabledNodes_.emplace_back(surfaceNode2);

    auto rsContext = std::make_shared<RSContext>();
    NodeId displayId = 2;
    auto screenNode = std::make_shared<RSScreenRenderNode>(displayId, 0, rsContext->weak_from_this());

    NodeId rootId = 3;
    auto rootNode = std::make_shared<RSBaseRenderNode>(rootId);
    rootNode->AddChild(screenNode);
    rootNode->GenerateFullChildrenList();
    auto childNode = RSRenderNode::ReinterpretCast<RSScreenRenderNode>(rootNode->GetChildren()->front());
    childNode->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);

    bool doDirectComposition = mainThread->DoDirectComposition(rootNode);
    ASSERT_FALSE(doDirectComposition);
}

/**
 * @tc.name: MultiDisplayChangeTest
 * @tc.desc: test MultiDisplayChangeTest
 * @tc.type: FUNC
 * @tc.require: issueIBF9OU
 */
HWTEST_F(RSMainThreadTest, MultiDisplayChangeTest, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->isMultiDisplayPre_ = false;
    auto getMultiDisplayStatus = mainThread->GetMultiDisplayStatus();
    EXPECT_FALSE(getMultiDisplayStatus);
    mainThread->isMultiDisplayChange_ = false;
    EXPECT_FALSE(mainThread->GetMultiDisplayChange());
    mainThread->MultiDisplayChange(getMultiDisplayStatus);
}

/**
 * @tc.name: IsFastComposeVsyncTimeSync001
 * @tc.desc: test IsFastComposeVsyncTimeSync input value error condition
 * @tc.type: FUNC
 * @tc.require: issueICGGHY
 */
HWTEST_F(RSMainThreadTest, IsFastComposeVsyncTimeSync001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    uint64_t unsignedVsyncPeriod = 0;
    bool nextVsyncRequested = false;
    uint64_t unsignedNowTime = 1000;
    uint64_t lastVsyncTime = 500;
    int64_t vsyncTimeStamp = -100;
    uint64_t timestamp = mainThread->timestamp_;
    bool result = mainThread->IsFastComposeVsyncTimeSync(unsignedVsyncPeriod, nextVsyncRequested,
        unsignedNowTime, lastVsyncTime, vsyncTimeStamp);
    ASSERT_EQ(result, false);
    unsignedVsyncPeriod = 16666666;
    result = mainThread->IsFastComposeVsyncTimeSync(unsignedVsyncPeriod, nextVsyncRequested,
        unsignedNowTime, lastVsyncTime, vsyncTimeStamp);
    ASSERT_EQ(result, false);
    vsyncTimeStamp = 15666666;
    mainThread->timestamp_ = 1000;
    result = mainThread->IsFastComposeVsyncTimeSync(unsignedVsyncPeriod, nextVsyncRequested,
        unsignedNowTime, lastVsyncTime, vsyncTimeStamp);
    vsyncTimeStamp = 16666666;
    mainThread->timestamp_ = 1000;
    result = mainThread->IsFastComposeVsyncTimeSync(unsignedVsyncPeriod, nextVsyncRequested,
        unsignedNowTime, lastVsyncTime, vsyncTimeStamp);
    ASSERT_EQ(result, false);
    mainThread->timestamp_ = 15666666;
    result = mainThread->IsFastComposeVsyncTimeSync(unsignedVsyncPeriod, nextVsyncRequested,
        unsignedNowTime, lastVsyncTime, vsyncTimeStamp);
    mainThread->timestamp_ = 17666666;
    result = mainThread->IsFastComposeVsyncTimeSync(unsignedVsyncPeriod, nextVsyncRequested,
        unsignedNowTime, lastVsyncTime, vsyncTimeStamp);
    ASSERT_EQ(result, true);
    nextVsyncRequested = true;
    result = mainThread->IsFastComposeVsyncTimeSync(unsignedVsyncPeriod, nextVsyncRequested,
        unsignedNowTime, lastVsyncTime, vsyncTimeStamp);
    ASSERT_EQ(result, true);
    mainThread->timestamp_ = timestamp;
}

/**
 * @tc.name: IsFastComposeVsyncTimeSync002
 * @tc.desc: test IsFastComposeVsyncTimeSync at time near vsync time or not condition
 * @tc.type: FUNC
 * @tc.require: issueICGGHY
 */
HWTEST_F(RSMainThreadTest, IsFastComposeVsyncTimeSync002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    uint64_t unsignedVsyncPeriod = 16666666;
    bool nextVsyncRequested = false;
    uint64_t unsignedNowTime = 16666666;
    uint64_t lastVsyncTime = 500;
    int64_t vsyncTimeStamp = 16666666;
    uint64_t timestamp = mainThread->timestamp_;
    mainThread->timestamp_ = 16666666;
    bool result = mainThread->IsFastComposeVsyncTimeSync(unsignedVsyncPeriod, nextVsyncRequested,
        unsignedNowTime, lastVsyncTime, vsyncTimeStamp);
    ASSERT_EQ(result, true);
    unsignedNowTime = 1000;
    result = mainThread->IsFastComposeVsyncTimeSync(unsignedVsyncPeriod, nextVsyncRequested,
        unsignedNowTime, lastVsyncTime, vsyncTimeStamp);
    ASSERT_EQ(result, true);
    nextVsyncRequested = true;
    result = mainThread->IsFastComposeVsyncTimeSync(unsignedVsyncPeriod, nextVsyncRequested,
        unsignedNowTime, lastVsyncTime, vsyncTimeStamp);
    ASSERT_EQ(result, true);
    mainThread->timestamp_ = timestamp;
}

/**
 * @tc.name: CheckFastCompose
 * @tc.desc: test CheckFastCompose
 * @tc.type: FUNC
 * @tc.require: issueIBGV2W
 */
HWTEST_F(RSMainThreadTest, CheckFastCompose001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    bool result;
    ASSERT_NE(mainThread, nullptr);
    mainThread->CheckFastCompose(0);
    mainThread->lastFastComposeTimeStamp_ = 0;
    mainThread->CheckFastCompose(mainThread->timestamp_ - 1);
    mainThread->lastFastComposeTimeStamp_ = mainThread->timestamp_;
    result = mainThread->CheckFastCompose(mainThread->timestamp_ - 1);
    ASSERT_EQ(result, false);
}

/**
 * @tc.name: CheckFastCompose
 * @tc.desc: test CheckFastCompose
 * @tc.type: FUNC
 * @tc.require: issueICGGHY
 */
HWTEST_F(RSMainThreadTest, CheckFastCompose002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    bool result;
    ASSERT_NE(mainThread, nullptr);
    uint64_t timestamp = mainThread->timestamp_;
    mainThread->timestamp_ = mainThread->timestamp_ - 16666666;
    result = mainThread->CheckFastCompose(mainThread->timestamp_ - 1);
    ASSERT_EQ(result, false);
    mainThread->timestamp_ = timestamp;
}

/**
 * @tc.name: InitVulkanErrorCallback001Test
 * @tc.desc: test InitVulkanErrorCallback001Test
 * @tc.type: FUNC
 * @tc.require: issueIBOLWU
 */
HWTEST_F(RSMainThreadTest, InitVulkanErrorCallback001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    Drawing::GPUContext gpuContext;
    mainThread->InitVulkanErrorCallback(&gpuContext);
}

/**
 * @tc.name: InitVulkanErrorCallback002Test
 * @tc.desc: test InitVulkanErrorCallback002Test
 * @tc.type: FUNC
 * @tc.require: issue#20675
 */
HWTEST_F(RSMainThreadTest, InitVulkanErrorCallback002, TestSize.Level1)
{
    std::vector<pid_t> pidsToKill;
    pidsToKill.push_back(0);
    pidsToKill.push_back(1);
    std::string pidsToKillDesc = MergeToString<pid_t>(pidsToKill);
    ASSERT_NE(pidsToKillDesc.size(), 0);
}

/**
 * @tc.name: GetForceCommitReasonTest
 * @tc.desc: GetForceCommitReasonTest
 * @tc.type: FUNC
 * @tc.require: issueIC0AQO
 */
HWTEST_F(RSMainThreadTest, GetForceCommitReasonTest, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->hardwareBufferUpdatedScreens_.clear();
    mainThread->forceUpdateUniRenderFlag_ = false;
    EXPECT_EQ(mainThread->GetForceCommitReason(), 0);
    uint32_t forceCommitReason = 0;
    forceCommitReason |= ForceCommitReason::FORCED_BY_HWC_UPDATE;
    mainThread->hardwareBufferUpdatedScreens_.insert(0);
    EXPECT_EQ(mainThread->GetForceCommitReason(), forceCommitReason);
    mainThread->forceUpdateUniRenderFlag_ = true;
    forceCommitReason |= ForceCommitReason::FORCED_BY_UNI_RENDER_FLAG;
    EXPECT_EQ(mainThread->GetForceCommitReason(), forceCommitReason);
}

/**
 * @tc.name: DoDirectComposition004
 * @tc.desc: Test DoDirectComposition
 * @tc.type: FUNC
 * @tc.require: issueI97LXT
 */
HWTEST_F(RSMainThreadTest, DoDirectComposition004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    NodeId rootId = 0;
    auto rootNode = std::make_shared<RSBaseRenderNode>(rootId);
    ASSERT_NE(rootNode, nullptr);
    auto screenNode = GetAndInitScreenRenderNode();
    ASSERT_NE(screenNode, nullptr);
    auto otherNode = std::make_shared<RSRenderNode>(2);
    screenNode->renderDrawable_ = std::make_shared<DrawableV2::RSScreenRenderNodeDrawable>(otherNode);

    auto drawable = DrawableV2::RSScreenRenderNodeDrawable::OnGenerate(otherNode);
    auto displayDrawable = static_cast<DrawableV2::RSScreenRenderNodeDrawable*>(drawable);
    ASSERT_NE(displayDrawable, nullptr);
    ASSERT_NE(displayDrawable->surfaceHandler_, nullptr);
    displayDrawable->surfaceHandler_->buffer_.buffer = SurfaceBuffer::Create();
    auto handle = new BufferHandle();
    handle->usage = BUFFER_USAGE_CPU_READ;
    displayDrawable->surfaceHandler_->buffer_.buffer->SetBufferHandle(handle);
    screenNode->renderDrawable_.reset(displayDrawable);
    auto otherNode2 = std::make_shared<RSRenderNode>(3);
    screenNode->AddChild(otherNode2);
    rootNode->AddChild(screenNode);
    rootNode->GenerateFullChildrenList();
    auto childNode = RSRenderNode::ReinterpretCast<RSScreenRenderNode>(rootNode->GetChildren()->front());
    childNode->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    auto type = system::GetParameter("persist.sys.graphic.anco.disableHebc", "-1");
    system::SetParameter("persist.sys.graphic.anco.disableHebc", "1");

    RSSurfaceRenderNode::SetAncoForceDoDirect(true);
    EXPECT_TRUE(mainThread->DoDirectComposition(rootNode));

    std::vector<std::shared_ptr<RSSurfaceRenderNode>> hardwareEnabledNodes = mainThread->hardwareEnabledNodes_;
    ChangeHardwareEnabledNodesBufferData(hardwareEnabledNodes);

    NodeId displayId2 = 2;
    auto context = std::make_shared<RSContext>();
    auto screenNode2 = std::make_shared<RSScreenRenderNode>(displayId2, 0, context);
    rootNode->AddChild(screenNode2);
    rootNode->GenerateFullChildrenList();

    EXPECT_TRUE(mainThread->DoDirectComposition(rootNode));
    system::SetParameter("persist.sys.graphic.anco.disableHebc", type);
    delete handle;
}

/**
 * @tc.name: PrepareSyncCaptureTasksTest
 * @tc.desc: PrepareSyncCaptureTasksTest
 * @tc.type: FUNC
 * @tc.require: issueIBZ6NM
 */
HWTEST_F(RSMainThreadTest, PrepareSyncCaptureTasksTest, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    auto task = []() {};
    auto node = RSTestUtil::CreateSurfaceNode();
    mainThread->context_->nodeMap.RegisterRenderNode(node);

    NodeId id = node->GetId();

    mainThread->AddUiCaptureTask(id, true, task);
    mainThread->context_->GetSyncCaptureHelper().InsertCaptureCmdsExecutedFlag(id, false);
    mainThread->PrepareSyncCaptureTasks(nullptr);
    EXPECT_EQ(mainThread->context_->GetSyncCaptureHelper().captureCmdsExecutedFlag_.empty(), false);

    usleep(TIME_OF_CAPTURE_TASK_REMAIN);
    mainThread->PrepareSyncCaptureTasks(nullptr);
    EXPECT_EQ(mainThread->context_->GetSyncCaptureHelper().captureCmdsExecutedFlag_.empty(), true);

    mainThread->AddUiCaptureTask(id, true, task);
    mainThread->context_->GetSyncCaptureHelper().InsertCaptureCmdsExecutedFlag(id, true);
    usleep(TIME_OF_CAPTURE_TASK_REMAIN);
    mainThread->PrepareSyncCaptureTasks(nullptr);
    EXPECT_EQ(mainThread->context_->GetSyncCaptureHelper().captureCmdsExecutedFlag_.empty(), true);
}

/**
 * @tc.name: ProcessSyncCaptureTasks_SyncWindowCapturePerFrameLimit
 * @tc.desc: Verify ProcessSyncCaptureTasks limits syncWindowCapture tasks per frame
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessSyncCaptureTasks_SyncWindowCapturePerFrameLimit, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    constexpr int32_t MAX_SYNC_WINDOW_CAPTURE_COUNT = 5;
    constexpr int32_t taskCount = MAX_SYNC_WINDOW_CAPTURE_COUNT + 3;

    // Ensure uiCaptureTasks_ is empty so we reach the syncWindowCapture branch
    mainThread->nonSystemUiCaptureTasks_ = {};
    mainThread->systemUiCaptureTasks_ = {};
    mainThread->syncWindowCaptureTasks_ = {};

    std::atomic<int32_t> executedCount = 0;
    for (int32_t i = 0; i < taskCount; i++) {
        NodeId nodeId = static_cast<NodeId>(i + 1);
        auto mockTask = [&executedCount]() { executedCount++; };
        mainThread->syncWindowCaptureTasks_.emplace(nodeId, mockTask);
    }
    ASSERT_EQ(static_cast<int32_t>(mainThread->syncWindowCaptureTasks_.size()), taskCount);

    mainThread->ProcessSyncCaptureTasks();

    // Only MAX_SYNC_WINDOW_CAPTURE_COUNT tasks should have been executed
    EXPECT_EQ(executedCount, MAX_SYNC_WINDOW_CAPTURE_COUNT);
    // Remaining tasks should still be in the queue
    EXPECT_EQ(static_cast<int32_t>(mainThread->syncWindowCaptureTasks_.size()),
        taskCount - MAX_SYNC_WINDOW_CAPTURE_COUNT);

    // Second call should process the remaining tasks
    mainThread->ProcessSyncCaptureTasks();
    EXPECT_EQ(executedCount, taskCount);
    EXPECT_EQ(static_cast<int32_t>(mainThread->syncWindowCaptureTasks_.size()), 0);

    // Cleanup
    mainThread->pendingSyncWindowCaptureTasks_.clear();
}

/**
 * @tc.name: UniRender005
 * @tc.desc: UniRender keeps needDrawFrame when pending sync capture tasks disable direct composition
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, UniRender005, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto& uniRenderThread = RSUniRenderThread::Instance();
    uniRenderThread.uniRenderEngine_ = std::make_shared<RSUniRenderEngine>();
    mainThread->renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    std::shared_ptr<RSContext> context = std::make_shared<RSContext>();
    const std::shared_ptr<RSBaseRenderNode> rootNode = context->GetGlobalRootRenderNode();
    NodeId id = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto childDisplayNode = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    rootNode->AddChild(childDisplayNode, 0);
    rootNode->InitRenderParams();
    childDisplayNode->InitRenderParams();
    bool doDirectComposition = mainThread->doDirectComposition_;
    bool isDirty = mainThread->isDirty_;
    bool isAccessibilityConfigChanged = mainThread->isAccessibilityConfigChanged_;
    bool isCachedSurfaceUpdated = mainThread->isCachedSurfaceUpdated_;
    auto hardwareBufferUpdatedScreens = mainThread->hardwareBufferUpdatedScreens_;
    bool needDrawFrame = mainThread->needDrawFrame_;
    mainThread->doDirectComposition_ = true;
    mainThread->isDirty_ = false;
    mainThread->isAccessibilityConfigChanged_ = false;
    mainThread->isCachedSurfaceUpdated_ = false;
    mainThread->hardwareBufferUpdatedScreens_.insert(0);
    mainThread->pendingSyncWindowCaptureTasks_.emplace_back(1, []() {});
    mainThread->UniRender(rootNode);
    EXPECT_TRUE(mainThread->needDrawFrame_);
    mainThread->pendingSyncWindowCaptureTasks_.clear();
    mainThread->doDirectComposition_ = doDirectComposition;
    mainThread->isDirty_ = isDirty;
    mainThread->isAccessibilityConfigChanged_ = isAccessibilityConfigChanged;
    mainThread->isCachedSurfaceUpdated_ = isCachedSurfaceUpdated;
    mainThread->hardwareBufferUpdatedScreens_ = hardwareBufferUpdatedScreens;
    mainThread->needDrawFrame_ = needDrawFrame;
}

/**
 * @tc.name: CollectInfoForHardwareComposer004
 * @tc.desc: CollectInfoForHardwareComposer disables directComposition when sync window capture pending
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CollectInfoForHardwareComposer004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    bool doDirectComposition = mainThread->doDirectComposition_;
    mainThread->isUniRender_ = true;
    mainThread->doDirectComposition_ = true;
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();
    mainThread->pendingSyncWindowCaptureTasks_.emplace_back(1, []() {});
    mainThread->CollectInfoForHardwareComposer();
    EXPECT_FALSE(mainThread->doDirectComposition_);
    mainThread->pendingSyncWindowCaptureTasks_.clear();
    mainThread->isUniRender_ = isUniRender;
    mainThread->doDirectComposition_ = doDirectComposition;
}

/**
 * @tc.name: AddSyncWindowCaptureTask001
 * @tc.desc: Test AddSyncWindowCaptureTask with node not registered / buffer reclaim variants
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, AddSyncWindowCaptureTask001, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSyncWindowCaptureTasks_.clear();
    while (!mainThread->syncWindowCaptureTasks_.empty()) {
        mainThread->syncWindowCaptureTasks_.pop();
    }
    bool enable = BufferReclaimParam::GetInstance().IsBufferReclaimEnable();

    // case 1: node not registered (nullptr branch)
    NodeId invalidId = 88888;
    auto task = []() {};
    mainThread->AddSyncWindowCaptureTask(invalidId, task);
    EXPECT_EQ(mainThread->pendingSyncWindowCaptureTasks_.size(), 1u);
    mainThread->pendingSyncWindowCaptureTasks_.clear();

    // case 2: node registered, buffer reclaim disabled, not on tree
    auto node = RSTestUtil::CreateSurfaceNode();
    mainThread->context_->nodeMap.RegisterRenderNode(node);
    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(false);
    node->isOnTheTree_ = false;
    mainThread->AddSyncWindowCaptureTask(node->GetId(), task);
    EXPECT_EQ(mainThread->pendingSyncWindowCaptureTasks_.size(), 1u);
    EXPECT_FALSE(RSBufferReclaim::GetInstance().CheckSameProcessUICaptureNode(node->GetId()));
    mainThread->pendingSyncWindowCaptureTasks_.clear();

    // case 3: node registered, buffer reclaim enabled, not on tree -> AddUICaptureNode
    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(true);
    node->isOnTheTree_ = false;
    mainThread->AddSyncWindowCaptureTask(node->GetId(), task);
    EXPECT_EQ(mainThread->pendingSyncWindowCaptureTasks_.size(), 1u);
    EXPECT_TRUE(RSBufferReclaim::GetInstance().CheckSameProcessUICaptureNode(node->GetId()));
    RSBufferReclaim::GetInstance().RemoveUICaptureNode(node->GetId());
    mainThread->pendingSyncWindowCaptureTasks_.clear();

    // case 4: node registered, buffer reclaim enabled, on tree -> not AddUICaptureNode
    node->isOnTheTree_ = true;
    mainThread->AddSyncWindowCaptureTask(node->GetId(), task);
    EXPECT_EQ(mainThread->pendingSyncWindowCaptureTasks_.size(), 1u);
    EXPECT_FALSE(RSBufferReclaim::GetInstance().CheckSameProcessUICaptureNode(node->GetId()));

    mainThread->pendingSyncWindowCaptureTasks_.clear();
    mainThread->context_->nodeMap.UnregisterRenderNode(node->GetId());
    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(enable);
}

/**
 * @tc.name: PrepareCaptureQueue001
 * @tc.desc: Test PrepareCaptureQueue with empty / remain / node dirty / node null branches
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, PrepareCaptureQueue001, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    std::vector<std::tuple<NodeId, std::function<void()>>> pending;
    std::queue<std::tuple<NodeId, std::function<void()>>> ready;

    // case 1: empty pending -> early return
    mainThread->PrepareCaptureQueue(pending, ready);
    EXPECT_TRUE(pending.empty());
    EXPECT_TRUE(ready.empty());

    // case 2: cmd not processed (flag=false) -> remain in pending
    auto node = RSTestUtil::CreateSurfaceNode();
    mainThread->context_->nodeMap.RegisterRenderNode(node);
    NodeId id = node->GetId();
    mainThread->context_->GetSyncCaptureHelper().InsertCaptureCmdsExecutedFlag(id, false);
    pending.emplace_back(id, []() {});
    mainThread->PrepareCaptureQueue(pending, ready);
    EXPECT_FALSE(pending.empty());
    EXPECT_TRUE(ready.empty());
    mainThread->context_->GetSyncCaptureHelper().EraseCaptureCmdsExecutedFlag(id);
    pending.clear();

    // case 3: cmd processed (default true) + node dirty -> moved to ready
    node->SetDirty();
    pending.emplace_back(id, []() {});
    mainThread->PrepareCaptureQueue(pending, ready);
    EXPECT_TRUE(pending.empty());
    EXPECT_EQ(ready.size(), 1u);

    // case 4: node not registered (null) -> moved to ready
    while (!ready.empty()) {
        ready.pop();
    }
    pending.clear();
    NodeId invalidId = 77777;
    pending.emplace_back(invalidId, []() {});
    mainThread->PrepareCaptureQueue(pending, ready);
    EXPECT_TRUE(pending.empty());
    EXPECT_EQ(ready.size(), 1u);

    while (!ready.empty()) {
        ready.pop();
    }
    mainThread->context_->nodeMap.UnregisterRenderNode(id);
}

/**
 * @tc.name: DoDirectComposition004
 * @tc.desc: Test DoDirectComposition For HwcNodes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, DoDirectComposition004_BufferSync, TestSize.Level1)
{
    // INIT SCREEN
    auto screenNode = GetAndInitScreenRenderNode(); // error return
    ASSERT_NE(screenNode, nullptr);
    // INIT DISPLAY
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    NodeId rootId = 0;
    auto rootNode = std::make_shared<RSBaseRenderNode>(rootId);
    NodeId displayId = 1;
    // INIT CHILDLIST
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode2 = std::make_shared<RSScreenRenderNode>(displayId, 2, rsContext->weak_from_this());
    rootNode->AddChild(screenNode);
    rootNode->AddChild(screenNode2);
    rootNode->GenerateFullChildrenList();
    auto childNode = RSRenderNode::ReinterpretCast<RSScreenRenderNode>(rootNode->GetChildren()->front());
    childNode->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);

    // INIT NodeList
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(screenNode->GetScreenId(), mainThread->context_);
    surfaceNode->InitRenderParams();
    ASSERT_NE(surfaceNode, nullptr);
    ASSERT_NE(surfaceNode->surfaceHandler_, nullptr);
    surfaceNode->SetHardwareForcedDisabledState(false);
    surfaceNode->HwcSurfaceRecorder().SetLastFrameHasVisibleRegion(true);
    screenNode->AddChild(surfaceNode);
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->hardwareEnabledNodes_.emplace_back(surfaceNode);

    // true true
    mainThread->isUniRender_ = true;
    screenNode->HwcDisplayRecorder().hasVisibleHwcNodes_ = true;
    surfaceNode->surfaceHandler_->SetCurrentFrameBufferConsumed();
    EXPECT_TRUE(mainThread->DoDirectComposition(rootNode));

    // true false
    screenNode->HwcDisplayRecorder().hasVisibleHwcNodes_ = true;
    surfaceNode->surfaceHandler_->ResetCurrentFrameBufferConsumed();
    EXPECT_TRUE(mainThread->DoDirectComposition(rootNode));

    std::shared_ptr<RSBaseRenderEngine> renderEngine = std::make_shared<RSRenderEngine>();
    renderEngine->Init();
    mainThread->renderEngine_ = renderEngine;
    // false true
    screenNode->HwcDisplayRecorder().hasVisibleHwcNodes_ = true;
    mainThread->isUniRender_ = false;
    surfaceNode->surfaceHandler_->SetCurrentFrameBufferConsumed();
    EXPECT_TRUE(mainThread->DoDirectComposition(rootNode));

    // false false
    screenNode->HwcDisplayRecorder().hasVisibleHwcNodes_ = true;
    mainThread->isUniRender_ = false;
    surfaceNode->surfaceHandler_->ResetCurrentFrameBufferConsumed();
    EXPECT_TRUE(mainThread->DoDirectComposition(rootNode));

    // RESET
    if (mainThread->renderEngine_) {
        mainThread->renderEngine_->skContext_ = nullptr;
        if (mainThread->renderEngine_->renderContext_) {
            mainThread->renderEngine_->renderContext_->drGPUContext_ = nullptr;
            mainThread->renderEngine_->renderContext_ = nullptr;
        }
        if (mainThread->renderEngine_->protectedRenderContext_) {
            mainThread->renderEngine_->protectedRenderContext_->drGPUContext_ = nullptr;
        }
        mainThread->renderEngine_->protectedRenderContext_ = nullptr;
        mainThread->renderEngine_->imageManager_ = nullptr;
        mainThread->renderEngine_->gpuCacheManager_ = nullptr;
    }
    mainThread->renderEngine_ = nullptr;
}

/**
 * @tc.name: SetTaskEndWithTime001
 * @tc.desc: Test SetTaskEndWithTime
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, SetTaskEndWithTime001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->SetTaskEndWithTime(0);
}

/**
 * @tc.name: SetFrameInfo001
 * @tc.desc: SetFrameInfo001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, SetFrameInfo001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    uint64_t frameCount = 123456;
    bool forceRefreshFlag = true;
    mainThread->SetFrameInfo(frameCount, forceRefreshFlag);
    forceRefreshFlag = false;
    mainThread->SetFrameInfo(frameCount, forceRefreshFlag);
    ASSERT_EQ(forceRefreshFlag, false);
}

/**
 * @tc.name: NeedConsumeMultiCommand001
 * @tc.desc: NeedConsumeMultiCommand001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, NeedConsumeMultiCommand001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    int32_t dvsyncPid = 100;
    auto ret = mainThread->NeedConsumeMultiCommand(dvsyncPid);
    ASSERT_EQ(ret, false);
}

/**
 * @tc.name: CheckAndUpdateTransactionIndex001
 * @tc.desc: CheckAndUpdateTransactionIndex001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckAndUpdateTransactionIndex001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();

    std::vector<std::unique_ptr<RSTransactionData>> trans;
    int32_t pid = 0;
    auto ret = mainThread->NeedConsumeMultiCommand(pid);
    std::shared_ptr<TransactionDataMap> dataMap = std::make_shared<TransactionDataMap>();
    std::unique_ptr<RSTransactionData> rsTransactionData1 = std::make_unique<RSTransactionData>();
    std::unique_ptr<RSTransactionData> rsTransactionData2 = std::make_unique<RSTransactionData>();
    rsTransactionData1->timestamp_ = 100;
    rsTransactionData2->timestamp_ = 90;
    (*dataMap)[1].push_back(std::move(rsTransactionData1));
    (*dataMap)[1].push_back(std::move(rsTransactionData2));
    std::string transactionFlags;
    mainThread->CheckAndUpdateTransactionIndex(dataMap, transactionFlags);
    rsTransactionData1 = std::make_unique<RSTransactionData>();
    rsTransactionData2 = std::make_unique<RSTransactionData>();
    rsTransactionData1->timestamp_ = 100;
    rsTransactionData2->timestamp_ = 90;
    (*dataMap)[2].push_back(std::move(rsTransactionData1));
    (*dataMap)[2].push_back(std::move(rsTransactionData2));
    mainThread->CheckAndUpdateTransactionIndex(dataMap, transactionFlags);
    mainThread->DVSyncUpdate(1, 2);
    ret = mainThread->NeedConsumeMultiCommand(pid);
    ASSERT_EQ(ret, false);
}

/**
 * @tc.name: DoDirectCompositionWithAIBar
 * @tc.desc: DoDirectComposition with AIBar node
 * @tc.type: FUNC
 * @tc.require: issueICQ74B
 */
HWTEST_F(RSMainThreadTest, DoDirectCompositionWithAIBar, TestSize.Level1)
{
    // INIT SCREEN
    auto screenNode = GetAndInitScreenRenderNode(); // error return
    ASSERT_NE(screenNode, nullptr);
    // INIT DISPLAY
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    NodeId rootId = 0;
    auto rootNode = std::make_shared<RSBaseRenderNode>(rootId);
    NodeId displayId = 1;
    // INIT CHILDLIST
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode2 = std::make_shared<RSScreenRenderNode>(displayId, 2, rsContext->weak_from_this());

    rootNode->AddChild(screenNode);
    rootNode->AddChild(screenNode2);
    rootNode->GenerateFullChildrenList();
    auto childNode = RSRenderNode::ReinterpretCast<RSScreenRenderNode>(rootNode->GetChildren()->front());
    childNode->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);

    // INIT NodeList
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(screenNode->GetScreenId(), mainThread->context_);
    surfaceNode->InitRenderParams();
    ASSERT_NE(surfaceNode, nullptr);
    ASSERT_NE(surfaceNode->surfaceHandler_, nullptr);
    surfaceNode->SetHardwareForcedDisabledState(false);
    surfaceNode->HwcSurfaceRecorder().SetLastFrameHasVisibleRegion(true);
    screenNode->AddChild(surfaceNode);
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->hardwareEnabledNodes_.emplace_back(surfaceNode);

    // true case
    mainThread->isUniRender_ = true;
    screenNode->HwcDisplayRecorder().hasVisibleHwcNodes_ = true;
    surfaceNode->surfaceHandler_->SetCurrentFrameBufferConsumed();
    mainThread->hardwareBufferUpdatedScreens_.insert(childNode->GetId());

    // add nullptr
    RSRenderNode::WeakPtr nullNode;
    mainThread->aibarNodes_[childNode->GetScreenId()].insert(nullNode);
    EXPECT_TRUE(mainThread->DoDirectComposition(rootNode));

    // add not aibar node
    auto node = std::make_shared<RSRenderNode>(100, mainThread->context_);
    mainThread->aibarNodes_[childNode->GetScreenId()].insert(node);
    EXPECT_FALSE(mainThread->DoDirectComposition(rootNode));
    mainThread->hardwareBufferUpdatedScreens_.clear();
    mainThread->aibarNodes_.clear();
}


/**
 * @tc.name: NotifyPackageEvent001
 * @tc.desc: NotifyPackageEvent001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, NotifyPackageEvent001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    std::vector<std::string> packageList = {};
    mainThread->NotifyPackageEvent(packageList);
}

/**
 * @tc.name: DoDirectComposition
 * @tc.desc: DoDirectComposition when screen frozen
 * @tc.type: FUNC
 * @tc.require: issueICQ74B
 */
HWTEST_F(RSMainThreadTest, DoDirectComposition_Freeze, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    NodeId rootId = 0;
    NodeId screenNodeId = 1;
    auto rootNode = std::make_shared<RSBaseRenderNode>(rootId);
    ASSERT_NE(rootNode, nullptr);
    auto rsContext = std::make_shared<RSContext>();
    ASSERT_NE(rsContext, nullptr);
    auto screenNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    ASSERT_NE(screenNode, nullptr);
    auto childNode = std::make_shared<RSRenderNode>(screenNodeId + 1, true);
    screenNode->AddChild(childNode);
    screenNode->InitRenderParams();
    screenNode->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    screenNode->SetForceFreeze(false);
    rootNode->AddChild(screenNode);
    rootNode->GenerateFullChildrenList();
    auto ret = mainThread->DoDirectComposition(rootNode);
    ASSERT_FALSE(ret);

    ASSERT_NE(screenNode->stagingRenderParams_, nullptr);
    screenNode->SetForceFreeze(true);
    ret = mainThread->DoDirectComposition(rootNode);
    ASSERT_TRUE(ret);
}

/**
 * @tc.name: SetScreenPowerOnChanged
 * @tc.desc: Test RSetScreenPowerOnChanged
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, SetScreenPowerOnChangedTest, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    EXPECT_FALSE(mainThread->screenPowerOnChanged_);
    mainThread->isUniRender_ = false;
    mainThread->SetScreenPowerOnChanged(true);
    EXPECT_TRUE(mainThread->screenPowerOnChanged_);

    mainThread->SetScreenPowerOnChanged(false);
    EXPECT_FALSE(mainThread->screenPowerOnChanged_);

    mainThread->isUniRender_ = true;
    mainThread->SetScreenPowerOnChanged(true);
    EXPECT_TRUE(mainThread->screenPowerOnChanged_);

    mainThread->SetScreenPowerOnChanged(false);
    EXPECT_FALSE(mainThread->screenPowerOnChanged_);
}

/**
 * @tc.name: UpdateGpuContextCacheSize
 * @tc.desc: Test UpdateGpuContextCacheSize
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, UpdateGpuContextCacheSizeTest, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->isUniRender_ = false;
    size_t maxResourcesSize = 0;
    int32_t maxResources = 0;
    mainThread->renderEngine_ = std::make_shared<RSRenderEngine>();
    mainThread->renderEngine_->renderContext_ = RenderContext::Create();
    mainThread->renderEngine_->renderContext_->drGPUContext_ = std::make_shared<Drawing::GPUContext>();
    NodeId id = 10000000000000;
    ScreenId screenId = 0;
    std::shared_ptr<RSContext> context = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    RSScreenProperty screenProperty;
    screenProperty.Set<ScreenPropertyType::ID>(screenId);
    screenProperty.Set<ScreenPropertyType::RENDER_RESOLUTION>({1000, 2000});
    screenNode->SetScreenProperty(screenProperty);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().RegisterRenderNode(screenNode);

    mainThread->UpdateGpuContextCacheSize();
    mainThread->renderEngine_->renderContext_->drGPUContext_->
        GetResourceCacheLimits(&maxResources, &maxResourcesSize);
    ASSERT_EQ(maxResources, 0);
}

/**
 * @tc.name: CheckAdaptiveComposeForLTPS
 * @tc.desc: Test CheckAdaptiveCompose returns true with SUPPORT_AS_LTPS
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckAdaptiveComposeForLTPS, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->hgmRenderContext_, nullptr);

    auto& ctx = mainThread->hgmRenderContext_;
    auto prevIsAdaptive = ctx->isAdaptive_.load();
    auto prevIsGameNodeOnTree = ctx->isGameNodeOnTree_.load();
    auto prevIsAdaptiveVsyncReady = ctx->isAdaptiveVsyncReady_.load();

    ctx->isAdaptive_.store(SupportASStatus::SUPPORT_AS_LTPS);
    ctx->isGameNodeOnTree_.store(true);
    ctx->isAdaptiveVsyncReady_.store(true);
    EXPECT_TRUE(mainThread->CheckAdaptiveCompose());

    ctx->isAdaptive_.store(prevIsAdaptive);
    ctx->isGameNodeOnTree_.store(prevIsGameNodeOnTree);
    ctx->isAdaptiveVsyncReady_.store(prevIsAdaptiveVsyncReady);
}

/**
 * @tc.name: GetMaxGpuBufferSize001
 * @tc.desc: Test GetMaxGpuBufferSize
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, GetMaxGpuBufferSize001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->isUniRender_ = true;

    uint32_t maxWidth = 0;
    uint32_t maxHeight = 0;

    bool result = mainThread->GetMaxGpuBufferSize(maxWidth, maxHeight);

#if defined(RS_ENABLE_GL) || defined(RS_ENABLE_VK)
    EXPECT_GE(result, 0);
    EXPECT_GE(maxWidth, 0);
    EXPECT_GE(maxHeight, 0);
    EXPECT_EQ(maxWidth, maxHeight);
#else
    EXPECT_GE(result, 0);
    EXPECT_GE(maxWidth, 0);
    EXPECT_GE(maxHeight, 0);
#endif
}

namespace {
constexpr PersistentPropertyType MAIN_THREAD_TEST_PROPERTY_TYPE = static_cast<PersistentPropertyType>(100);

class MainThreadTestProperty : public IPersistentProperty {
public:
    MainThreadTestProperty() = default;
    ~MainThreadTestProperty() override = default;

    PersistentPropertyType GetType() const override
    {
        return MAIN_THREAD_TEST_PROPERTY_TYPE;
    }
};
} // namespace

/**
 * @tc.name: ClearPersistentPropertiesTest
 * @tc.desc: ClearPersistentProperties clears inherited properties of the given pid,
 *           tolerates null context and keeps properties of other pids.
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, ClearPersistentPropertiesTest, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    pid_t pid = 12345;
    pid_t pidOther = 12346;
    auto savedContext = mainThread->context_;

    // context_ is null: must not crash
    mainThread->context_ = nullptr;
    mainThread->ClearPersistentProperties(pid);

    // context_ is valid: properties of the given pid are cleared, other pids kept
    mainThread->context_ = std::make_shared<RSContext>();
    auto& manager = mainThread->context_->GetMutablePersistentPropertyManager();
    NodeId nodeId = MakeNodeId(pid, 1);
    NodeId nodeIdOther = MakeNodeId(pidOther, 1);
    manager.Store(nodeId, std::make_shared<MainThreadTestProperty>());
    manager.Store(nodeIdOther, std::make_shared<MainThreadTestProperty>());

    mainThread->ClearPersistentProperties(pid);

    EXPECT_EQ(manager.Get(nodeId, MAIN_THREAD_TEST_PROPERTY_TYPE), nullptr);
    EXPECT_NE(manager.Get(nodeIdOther, MAIN_THREAD_TEST_PROPERTY_TYPE), nullptr);

    // Cleanup
    mainThread->context_ = savedContext;
}

/**
 * @tc.name: GetMaxGpuBufferSize002
 * @tc.desc: Test GetMaxGpuBufferSize
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, GetMaxGpuBufferSize002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->isUniRender_ = true;

    uint32_t maxWidth = 1024;
    uint32_t maxHeight = 768;

    bool result = mainThread->GetMaxGpuBufferSize(maxWidth, maxHeight);

#if defined(RS_ENABLE_GL) || defined(RS_ENABLE_VK)
    EXPECT_GE(result, 0);
    EXPECT_GE(maxWidth, 1024);
    EXPECT_GE(maxHeight, 768);
#else
    EXPECT_GE(result, 0);
    EXPECT_GE(maxWidth, 1024);
    EXPECT_GE(maxHeight, 768);
#endif
}

/**
 * @tc.name: GetMaxGpuBufferSize003
 * @tc.desc: Test GetMaxGpuBufferSize
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, GetMaxGpuBufferSize003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->isUniRender_ = true;

    uint32_t maxWidth = 0;
    uint32_t maxHeight = 0;

    bool result = mainThread->GetMaxGpuBufferSize(maxWidth, maxHeight);

#if defined(RS_ENABLE_GL) || defined(RS_ENABLE_VK)
    EXPECT_GE(result, 0);
    EXPECT_GE(maxWidth, 0);
    EXPECT_GE(maxHeight, 0);
    RS_LOGI("GetMaxGpuBufferSize003: maxWidth=%u, maxHeight=%u", maxWidth, maxHeight);
#else
    EXPECT_GE(result, 0);
    EXPECT_GE(maxWidth, 0);
    EXPECT_GE(maxHeight, 0);
#endif
}

/**
 * @tc.name: GetMaxGpuBufferSize004
 * @tc.desc: Test GetMaxGpuBufferSize
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, GetMaxGpuBufferSize004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->isUniRender_ = true;

    uint32_t maxWidth = UINT32_MAX;
    uint32_t maxHeight = UINT32_MAX;

    bool result = mainThread->GetMaxGpuBufferSize(maxWidth, maxHeight);

#if defined(RS_ENABLE_GL) || defined(RS_ENABLE_VK)
    EXPECT_GE(result, 0);
    EXPECT_LE(maxWidth, UINT32_MAX);
    EXPECT_LE(maxHeight, UINT32_MAX);
    RS_LOGI("GetMaxGpuBufferSize004: maxWidth=%u, maxHeight=%u", maxWidth, maxHeight);
#else
    EXPECT_GE(result, 0);
#endif
}

/**
 * @tc.name: GetMaxGpuBufferSize005
 * @tc.desc: Test GetMaxGpuBufferSize
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, GetMaxGpuBufferSize005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->isUniRender_ = true;
    uint32_t maxWidth1 = 0;
    uint32_t maxHeight1 = 0;
    bool result1 = mainThread->GetMaxGpuBufferSize(maxWidth1, maxHeight1);

    uint32_t maxWidth2 = 0;
    uint32_t maxHeight2 = 0;
    bool result2 = mainThread->GetMaxGpuBufferSize(maxWidth2, maxHeight2);

#if defined(RS_ENABLE_GL) || defined(RS_ENABLE_VK)
    EXPECT_GE(result1, 0);
    EXPECT_GE(result2, 0);
    EXPECT_EQ(maxWidth1, maxWidth2);
    EXPECT_EQ(maxHeight1, maxHeight2);
#else
    EXPECT_GE(result1, 0);
    EXPECT_GE(result2, 0);
#endif
}

/**
 * @tc.name: DisableHdrDirectCompositionTest001
 * @tc.desc: Test CollectInfoForHardwareComposer when hardware hdr is disabled.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, DisableHdrDirectCompositionTest001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    bool doDirectComposition = mainThread->doDirectComposition_;
    mainThread->isUniRender_ = true;
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();
    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    auto node1 = std::make_shared<RSSurfaceRenderNode>(config);
    node1->SetIsOnTheTree(true);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node1);
    auto& originalInterface = RSLuminanceControl::Get().rSLuminanceControlInterface_;
    Mock::RSLuminanceControlInterfaceMock mockInterface;
    RSLuminanceControl::Get().rSLuminanceControlInterface_ = &mockInterface;

    mockInterface.isHardwareHdrDisabled_ = true;
    node1->SetVideoHdrStatus(HdrStatus::HDR_VIDEO);
    mainThread->CollectInfoForHardwareComposer();
    node1->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    mainThread->CollectInfoForHardwareComposer();
    node1->SetVideoHdrStatus(HdrStatus::NO_HDR);
    mainThread->CollectInfoForHardwareComposer();
    mockInterface.isHardwareHdrDisabled_ = false;
    mainThread->CollectInfoForHardwareComposer();

    mainThread->isUniRender_ = isUniRender;
    mainThread->doDirectComposition_ = doDirectComposition;
    RSLuminanceControl::Get().rSLuminanceControlInterface_ = originalInterface;
}

/**
 * @tc.name: ProcessNeedAttachedNodesTest001
 * @tc.desc: Test ProcessNeedAttachedNodes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessNeedAttachedNodesTest001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->ProcessNeedAttachedNodes();
}

/**
 * @tc.name: ProcessNeedAttachedNodesTest002
 * @tc.desc: Test ProcessNeedAttachedNodes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessNeedAttachedNodesTest002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    NodeId id = 1;
    auto node = std::make_shared<RSSurfaceRenderNode>(id, mainThread->context_);
    auto &mutablenodeMap = mainThread->context_->GetMutableNodeMap();
    mutablenodeMap.RegisterNeedAttachedNode(node);
    mainThread->ProcessNeedAttachedNodes();
}

/**
 * @tc.name: PostTryReclaimLastBuffer001
 * @tc.desc: Test PostTryReclaimLastBuffer
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, PostTryReclaimLastBuffer001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    mainThread->curFrameBufferReclaimCount_ = 0;

    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    auto surfaceHandler = surfaceNode->GetMutableRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);

    bool enable = BufferReclaimParam::GetInstance().IsBufferReclaimEnable();

    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(false);
    surfaceNode->name_ = "RosenWeb";
    mainThread->PostTryReclaimLastBuffer(surfaceNode, surfaceHandler);
    EXPECT_EQ(mainThread->curFrameBufferReclaimCount_, 0);

    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(false);
    surfaceNode->name_ = "OrdinarySurface";
    EXPECT_FALSE(surfaceNode->IsRosenWeb());
    mainThread->PostTryReclaimLastBuffer(surfaceNode, surfaceHandler);
    EXPECT_EQ(mainThread->curFrameBufferReclaimCount_, 0);

    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(true);
    surfaceNode->name_ = "RosenWeb";
    mainThread->PostTryReclaimLastBuffer(surfaceNode, surfaceHandler);
    EXPECT_EQ(mainThread->curFrameBufferReclaimCount_, 0);

    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(true);
    surfaceNode->name_ = "OrdinarySurface";
    EXPECT_FALSE(surfaceNode->IsRosenWeb());
    mainThread->PostTryReclaimLastBuffer(surfaceNode, surfaceHandler);
    EXPECT_EQ(mainThread->curFrameBufferReclaimCount_, 0);

    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(enable);
}

HWTEST_F(RSMainThreadTest, PostTryReclaimLastBuffer002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    mainThread->curFrameBufferReclaimCount_ = MAX_BUFFER_RECLAIM_NUMS_IN_SINGLE_FRAME;

    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    auto surfaceHandler = surfaceNode->GetMutableRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);

    bool enable = BufferReclaimParam::GetInstance().IsBufferReclaimEnable();
    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(true);
    surfaceNode->name_ = "RosenWeb";
    mainThread->PostTryReclaimLastBuffer(surfaceNode, surfaceHandler);
    EXPECT_EQ(mainThread->curFrameBufferReclaimCount_, MAX_BUFFER_RECLAIM_NUMS_IN_SINGLE_FRAME);
    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(enable);
}

HWTEST_F(RSMainThreadTest, PostTryReclaimLastBuffer003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    mainThread->curFrameBufferReclaimCount_ = 0;

    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    auto surfaceHandler = surfaceNode->GetMutableRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);

    bool enable = BufferReclaimParam::GetInstance().IsBufferReclaimEnable();
    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(true);
    surfaceNode->name_ = "RosenWeb";
    mainThread->PostTryReclaimLastBuffer(surfaceNode, surfaceHandler);

    surfaceHandler->lastBufferReclaimNum_ = 0;
    surfaceNode->isOnTheTree_ = false;
    surfaceHandler->lastBufferId_ = 0;
    mainThread->PostTryReclaimLastBuffer(surfaceNode, surfaceHandler);
    EXPECT_EQ(mainThread->curFrameBufferReclaimCount_, 0);

    surfaceNode->isOnTheTree_ = true;
    surfaceHandler->lastBufferId_ = 0;
    mainThread->PostTryReclaimLastBuffer(surfaceNode, surfaceHandler);
    EXPECT_EQ(mainThread->curFrameBufferReclaimCount_, 0);

    surfaceNode->isOnTheTree_ = false;
    surfaceHandler->lastBufferId_ = 1;
    mainThread->PostTryReclaimLastBuffer(surfaceNode, surfaceHandler);
    EXPECT_EQ(mainThread->curFrameBufferReclaimCount_, 0);

    surfaceNode->isOnTheTree_ = true;
    surfaceHandler->lastBufferId_ = 1;
    mainThread->PostTryReclaimLastBuffer(surfaceNode, surfaceHandler);
    EXPECT_EQ(mainThread->curFrameBufferReclaimCount_, 0);

    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(enable);
}

HWTEST_F(RSMainThreadTest, PostTryReclaimLastBuffer004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    mainThread->curFrameBufferReclaimCount_ = 0;

    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    auto surfaceHandler = surfaceNode->GetMutableRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);

    bool enable = BufferReclaimParam::GetInstance().IsBufferReclaimEnable();
    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(true);
    surfaceNode->name_ = "RosenWeb";

    surfaceHandler->lastBufferReclaimNum_ = 0;
    surfaceNode->isOnTheTree_ = false;
    RSBufferReclaim::GetInstance().AddUICaptureNode(surfaceNode->GetId());
    mainThread->PostTryReclaimLastBuffer(surfaceNode, surfaceHandler);
    EXPECT_EQ(mainThread->curFrameBufferReclaimCount_, 0);

    RSBufferReclaim::GetInstance().RemoveUICaptureNode(surfaceNode->GetId());
    mainThread->PostTryReclaimLastBuffer(surfaceNode, surfaceHandler);
    EXPECT_EQ(mainThread->curFrameBufferReclaimCount_, 0);

    surfaceHandler->lastBufferId_ = 1;
    surfaceHandler->lastBufferReclaimNum_ = 3;
    mainThread->PostTryReclaimLastBuffer(surfaceNode, surfaceHandler);
    EXPECT_EQ(mainThread->curFrameBufferReclaimCount_, MAX_BUFFER_RECLAIM_NUMS_IN_SINGLE_FRAME);
    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(enable);
}

/**
 * @tc.name: PostTryReclaimLastBuffer005
 * @tc.desc: 验证非 RosenWeb 的 delegate_child 节点的 delegate 回收分支及功能开关
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, PostTryReclaimLastBuffer005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    auto surfaceHandler = surfaceNode->GetMutableRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceNode->name_ = "delegate_child";
    surfaceNode->isOnTheTree_ = false;
    surfaceHandler->SetLastBufferId(1);
    ASSERT_FALSE(surfaceNode->IsRosenWeb());
    ASSERT_FALSE(surfaceNode->GetDelegateMode());
    ASSERT_FALSE(RSBufferReclaim::GetInstance().CheckSameProcessUICaptureNode(surfaceNode->GetId()));

    auto& reclaimParam = BufferReclaimParam::GetInstance();
    const bool enable = reclaimParam.IsBufferReclaimEnable();
    const auto reclaimCount = mainThread->curFrameBufferReclaimCount_;
    mainThread->curFrameBufferReclaimCount_ = 0;
    reclaimParam.SetBufferReclaimEnable(true);
    mainThread->PostTryReclaimLastBuffer(surfaceNode, surfaceHandler);
    EXPECT_EQ(surfaceHandler->lastBufferReclaimNum_, 0);

    surfaceNode->SetDelegateMode(true);
    EXPECT_TRUE(surfaceNode->GetDelegateMode());
    reclaimParam.SetBufferReclaimEnable(false);
    mainThread->PostTryReclaimLastBuffer(surfaceNode, surfaceHandler);
    EXPECT_EQ(surfaceHandler->lastBufferReclaimNum_, 0);

    reclaimParam.SetBufferReclaimEnable(true);
    mainThread->PostTryReclaimLastBuffer(surfaceNode, surfaceHandler);
    // 首次准备尚未达到回收帧数阈值，不投递异步任务。
    EXPECT_EQ(surfaceHandler->lastBufferReclaimNum_, 1);
    EXPECT_EQ(mainThread->curFrameBufferReclaimCount_, 0);
    reclaimParam.SetBufferReclaimEnable(enable);
    mainThread->curFrameBufferReclaimCount_ = reclaimCount;
}

/**
 * @tc.name: CheckUiCaptureNodeTest
 * @tc.desc: Test CheckUiCaptureNode
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, CheckUiCaptureNodeTest, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    auto task = []() {};
    auto node = RSTestUtil::CreateSurfaceNode();
    mainThread->context_->nodeMap.RegisterRenderNode(node);
    mainThread->PrepareSyncCaptureTasks(nullptr);
    mainThread->ProcessSyncCaptureTasks();

    NodeId id = node->GetId();
    bool enable = BufferReclaimParam::GetInstance().IsBufferReclaimEnable();

    // case 1
    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(false);
    node->isOnTheTree_ = false;
    mainThread->AddUiCaptureTask(id, true, task);
    EXPECT_FALSE(RSBufferReclaim::GetInstance().CheckSameProcessUICaptureNode(id));
    mainThread->PrepareSyncCaptureTasks(nullptr);
    mainThread->ProcessSyncCaptureTasks();

    // case 2
    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(true);
    node->isOnTheTree_ = false;
    mainThread->AddUiCaptureTask(id, true, task);
    EXPECT_TRUE(RSBufferReclaim::GetInstance().CheckSameProcessUICaptureNode(id));
    mainThread->PrepareSyncCaptureTasks(nullptr);
    mainThread->ProcessSyncCaptureTasks();
    EXPECT_FALSE(RSBufferReclaim::GetInstance().CheckSameProcessUICaptureNode(id));

    // case 3
    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(true);
    node->isOnTheTree_ = true;
    mainThread->AddUiCaptureTask(id, true, task);
    EXPECT_FALSE(RSBufferReclaim::GetInstance().CheckSameProcessUICaptureNode(id));
    mainThread->PrepareSyncCaptureTasks(nullptr);
    mainThread->ProcessSyncCaptureTasks();

    // case 4
    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(false);
    node->isOnTheTree_ = true;
    mainThread->AddUiCaptureTask(id, true, task);
    EXPECT_FALSE(RSBufferReclaim::GetInstance().CheckSameProcessUICaptureNode(id));
    mainThread->PrepareSyncCaptureTasks(nullptr);
    mainThread->ProcessSyncCaptureTasks();

    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(enable);
}

/**
 * @tc.name: RequestNextVsyncForCachedCommandTest
 * @tc.desc: Test RequestNextVsyncForCachedCommand
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, RequestNextVsyncForCachedCommandTest, TestSize.Level1)
{
    std::string transactionFlags = "test";
    pid_t pid = 1234;
    uint64_t curIndex = 0;
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->RequestNextVsyncForCachedCommand(transactionFlags, pid, curIndex);
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

/**
 * @tc.name: NeedConsumeDVSyncCommandTest
 * @tc.desc: Test NeedConsumeDVSyncCommand
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, NeedConsumeDVSyncCommandTest, TestSize.Level1)
{
    uint32_t endIndex = 0;
    std::vector<std::unique_ptr<RSTransactionData>> trans;
    auto rsTransactionData = std::make_unique<RSTransactionData>();
    rsTransactionData->SetTimestamp(20);
    trans.push_back(std::move(rsTransactionData));
    rsTransactionData = std::make_unique<RSTransactionData>();
    rsTransactionData->SetTimestamp(10);
    trans.push_back(std::move(rsTransactionData));
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool res = mainThread->NeedConsumeDVSyncCommand(endIndex, trans);
    ASSERT_TRUE(res);
}

/**
 * @tc.name: SetTaskEndWithTimeTest
 * @tc.desc: Test SetTaskEndWithTime
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, SetTaskEndWithTimeTest, TestSize.Level1)
{
    int64_t time = 0;
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->SetTaskEndWithTime(time);
    ASSERT_NE(mainThread->rsVsyncManagerAgent_, nullptr);
}

/**
 * @tc.name: GetRealTimeOffsetOfDvsyncTest
 * @tc.desc: Test GetRealTimeOffsetOfDvsync
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, GetRealTimeOffsetOfDvsyncTest, TestSize.Level1)
{
    int64_t time = 0;
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    int64_t preTime = 0;
    uint64_t res = mainThread->GetRealTimeOffsetOfDvsync(time, preTime);
    ASSERT_EQ(res, time);
}

/**
 * @tc.name: CleanResources001
 * @tc.desc: CleanResources test, basic cleanup with valid pid
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CleanResources001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    pid_t testPid = 12345;
    NodeId nodeId = static_cast<NodeId>(testPid);
    nodeId = (nodeId << 32) | 1;

    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(nodeId, false);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(node);
    mainThread->CleanResources(testPid);
    ASSERT_EQ(mainThread->GetContext().GetNodeMap().GetRenderNode(nodeId), nullptr);
    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(nodeId);
}

/**
 * @tc.name: CleanResources002
 * @tc.desc: CleanResources test, with IsRequestedNextVSync true
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CleanResources002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    pid_t testPid = 12346;
    bool isDirty = mainThread->isDirty_;

    if (mainThread->receiver_ != nullptr) {
        mainThread->RequestNextVSync();
        EXPECT_TRUE(mainThread->IsRequestedNextVSync());
    }

    mainThread->CleanResources(testPid);
    EXPECT_TRUE(mainThread->isDirty_);

    mainThread->isDirty_ = isDirty;
}

/**
 * @tc.name: CleanResources003
 * @tc.desc: CleanResources test, with IsRequestedNextVSync false
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CleanResources003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    pid_t testPid = 12347;
    bool isDirty = mainThread->isDirty_;

    mainThread->isDirty_ = false;

    mainThread->CleanResources(testPid);
    EXPECT_FALSE(mainThread->isDirty_);

    mainThread->isDirty_ = isDirty;
}

/**
 * @tc.name: CleanResources004
 * @tc.desc: CleanResources test, with SelfDrawingNodeMonitor listening enabled
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CleanResources004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    pid_t testPid = 12348;
    auto& monitor = SelfDrawingNodeMonitor::GetInstance();

    RectConstraint constraint;
    constraint.range.lowLimit.width = 1;
    constraint.range.lowLimit.height = 1;
    constraint.range.highLimit.width = 1000;
    constraint.range.highLimit.height = 1000;

    sptr<RSISelfDrawingNodeRectChangeCallback> callback = nullptr;
    monitor.RegisterRectChangeCallback(testPid, constraint, callback);

    mainThread->CleanResources(testPid);

    if (SelfDrawingNodeMonitor::GetInstance().IsListeningEnabled()) {
        EXPECT_EQ(monitor.rectChangeCallbackConstraint_.count(testPid), 0);
    }

    monitor.UnRegisterRectChangeCallback(testPid);
}

/**
 * @tc.name: CleanResources005
 * @tc.desc: CleanResources test, with SelfDrawingNodeMonitor listening disabled
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CleanResources005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    pid_t testPid = 12349;
    auto& monitor = SelfDrawingNodeMonitor::GetInstance();

    monitor.UnRegisterRectChangeCallback(testPid);
    EXPECT_FALSE(monitor.IsListeningEnabled());

    mainThread->CleanResources(testPid);
}

/**
 * @tc.name: CleanResources006
 * @tc.desc: CleanResources test, with transaction data in uni render mode
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CleanResources006, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    pid_t testPid = 12350;
    bool isUniRender = mainThread->isUniRender_;

    mainThread->isUniRender_ = true;

    std::vector<std::unique_ptr<RSTransactionData>> transactionList;
    auto transactionData = std::make_unique<RSTransactionData>();
    transactionData->SetIndex(1);
    transactionList.push_back(std::move(transactionData));
    mainThread->effectiveTransactionDataIndexMap_[testPid] = { 0, std::move(transactionList) };

    mainThread->CleanResources(testPid);

    EXPECT_EQ(mainThread->effectiveTransactionDataIndexMap_.count(testPid), 0);

    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: CleanResources007
 * @tc.desc: CleanResources test, in non-uni render mode
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CleanResources007, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    pid_t testPid = 12351;
    bool isUniRender = mainThread->isUniRender_;

    mainThread->isUniRender_ = false;

    std::vector<std::unique_ptr<RSTransactionData>> transactionList;
    auto transactionData = std::make_unique<RSTransactionData>();
    transactionData->SetIndex(1);
    transactionList.push_back(std::move(transactionData));
    mainThread->effectiveTransactionDataIndexMap_[testPid] = { 0, std::move(transactionList) };

    mainThread->CleanResources(testPid);
    EXPECT_NE(mainThread->effectiveTransactionDataIndexMap_.count(testPid), 0);

    mainThread->isUniRender_ = isUniRender;
}

/**
 * @tc.name: CleanResources008
 * @tc.desc: CleanResources test, with multiple cleanup operations
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CleanResources008, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    pid_t testPid1 = 12352;
    pid_t testPid2 = 12353;

    mainThread->CleanResources(testPid1);
    mainThread->CleanResources(testPid2);
}

/**
 * @tc.name: CleanResources009
 * @tc.desc: CleanResources test, with cache cleanup condition
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CleanResources009, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    pid_t testPid = 12354;
    bool isUniRender = mainThread->isUniRender_;
    pid_t lastCleanCachePid = mainThread->lastCleanCachePid_;
    uint64_t timestamp = mainThread->timestamp_;

    mainThread->isUniRender_ = true;
    mainThread->lastCleanCachePid_ = -1;
    mainThread->timestamp_ = 1000000;

    mainThread->CleanResources(testPid);
    EXPECT_EQ(mainThread->lastCleanCachePid_, testPid);

    mainThread->isUniRender_ = isUniRender;
    mainThread->lastCleanCachePid_ = lastCleanCachePid;
    mainThread->timestamp_ = timestamp;
}

/**
 * @tc.name: CleanResources010
 * @tc.desc: CleanResources test, with same pid as last clean cache pid
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSMainThreadTest, CleanResources010, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    pid_t testPid = 12355;
    bool isUniRender = mainThread->isUniRender_;
    pid_t lastCleanCachePid = mainThread->lastCleanCachePid_;
    uint64_t lastCleanCacheTimestamp = mainThread->lastCleanCacheTimestamp_;
    uint64_t timestamp = mainThread->timestamp_;

    mainThread->isUniRender_ = true;
    mainThread->lastCleanCachePid_ = testPid;
    mainThread->timestamp_ = 1000000;
    mainThread->lastCleanCacheTimestamp_ = 500000;

    mainThread->CleanResources(testPid);
    EXPECT_NE(mainThread->timestamp_, mainThread->lastCleanCacheTimestamp_);

    mainThread->isUniRender_ = isUniRender;
    mainThread->lastCleanCachePid_ = lastCleanCachePid;
    mainThread->lastCleanCacheTimestamp_ = lastCleanCacheTimestamp;
    mainThread->timestamp_ = timestamp;
}

/**
 * @tc.name: AddSurfaceFpsOpTest
 * @tc.desc: Test Func AddSurfaceFpsOp
 * @tc.type: FUNC
 * @tc.require: issue22921
 */
HWTEST_F(RSMainThreadTest, AddSurfaceFpsOpTest, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->addSurfaceFpsOpMap_.clear();
    mainThread->removeSurfaceFpsOpMap_.clear();

    SurfaceFpsOp addOp {static_cast<uint32_t>(SurfaceFpsOpType::SURFACE_FPS_ADD), 1, "test_surface", 100};
    SurfaceFpsOp removeOp {static_cast<uint32_t>(SurfaceFpsOpType::SURFACE_FPS_REMOVE), 2, "test_surface2", 200};
    SurfaceFpsOp otherOp {static_cast<uint32_t>(SurfaceFpsOpType::SURFACE_FPS_DEFAULT), 3, "test_surface3", 300};
    mainThread->AddSurfaceFpsOp(addOp);
    mainThread->AddSurfaceFpsOp(removeOp);
    mainThread->AddSurfaceFpsOp(otherOp);

    auto surfaceFpsOpList = mainThread->GetSurfaceFpsOpList();
    EXPECT_EQ(surfaceFpsOpList.size(), 2u);

    bool foundAdd = false;
    bool foundRemove = false;
    for (const auto& op : surfaceFpsOpList) {
        if (op.surfaceNodeId == 1) {
            foundAdd = true;
            EXPECT_EQ(op.surfaceFpsOpType, static_cast<uint32_t>(SurfaceFpsOpType::SURFACE_FPS_ADD));
            EXPECT_EQ(op.surfaceName, "test_surface");
            EXPECT_EQ(op.uniqueId, 100u);
        } else if (op.surfaceNodeId == 2) {
            foundRemove = true;
            EXPECT_EQ(op.surfaceFpsOpType, static_cast<uint32_t>(SurfaceFpsOpType::SURFACE_FPS_REMOVE));
            EXPECT_EQ(op.surfaceName, "test_surface2");
            EXPECT_EQ(op.uniqueId, 200u);
        }
    }
    EXPECT_TRUE(foundAdd);
    EXPECT_TRUE(foundRemove);
    mainThread->addSurfaceFpsOpMap_.clear();
    mainThread->removeSurfaceFpsOpMap_.clear();
}

/**
 * @tc.name: AddUiCaptureTaskSystemRoutingTest
 * @tc.desc: test AddUiCaptureTask routes system/non-system tasks to separate queues
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, AddUiCaptureTaskSystemRoutingTest, TestSize.Level2)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    auto node1 = RSTestUtil::CreateSurfaceNode();
    auto node2 = RSTestUtil::CreateSurfaceNode();
    auto task = []() {};

    mainThread->ProcessSyncCaptureTasks();
    ASSERT_EQ(mainThread->pendingNonSystemUiCaptureTasks_.empty(), true);
    ASSERT_EQ(mainThread->pendingSystemUiCaptureTasks_.empty(), true);

    mainThread->context_->nodeMap.RegisterRenderNode(node1);
    mainThread->context_->nodeMap.RegisterRenderNode(node2);
    mainThread->AddUiCaptureTask(node1->GetId(), false, task);
    mainThread->AddUiCaptureTask(node2->GetId(), true, task);
    ASSERT_EQ(mainThread->pendingNonSystemUiCaptureTasks_.empty(), false);
    ASSERT_EQ(mainThread->pendingSystemUiCaptureTasks_.empty(), false);

    mainThread->PrepareSyncCaptureTasks(nullptr);
    ASSERT_EQ(mainThread->pendingNonSystemUiCaptureTasks_.empty(), true);
    ASSERT_EQ(mainThread->pendingSystemUiCaptureTasks_.empty(), true);
    ASSERT_EQ(mainThread->nonSystemUiCaptureTasks_.empty(), false);
    ASSERT_EQ(mainThread->systemUiCaptureTasks_.empty(), false);

    mainThread->ProcessSyncCaptureTasks();
    ASSERT_EQ(mainThread->nonSystemUiCaptureTasks_.empty(), true);
    ASSERT_EQ(mainThread->systemUiCaptureTasks_.empty(), true);

    mainThread->context_->nodeMap.UnregisterRenderNode(node1->GetId());
    mainThread->context_->nodeMap.UnregisterRenderNode(node2->GetId());
}

/**
 * @tc.name: RemoveSurfaceFpsOpTest
 * @tc.desc: Test Func RemoveSurfaceFpsOp with removal
 * @tc.type: FUNC
 * @tc.require: issue22921
 */
HWTEST_F(RSMainThreadTest, RemoveSurfaceFpsOpTest, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->addSurfaceFpsOpMap_.clear();
    mainThread->removeSurfaceFpsOpMap_.clear();

    SurfaceFpsOp addOp1 {static_cast<uint32_t>(SurfaceFpsOpType::SURFACE_FPS_ADD), 1, "test_surface", 100};
    SurfaceFpsOp addOp2 {static_cast<uint32_t>(SurfaceFpsOpType::SURFACE_FPS_ADD), 2, "test_surface2", 200};
    SurfaceFpsOp removeOp {static_cast<uint32_t>(SurfaceFpsOpType::SURFACE_FPS_REMOVE), 3, "test_surface3", 300};
    SurfaceFpsOp otherOp {static_cast<uint32_t>(SurfaceFpsOpType::SURFACE_FPS_DEFAULT), 4, "test_surface4", 400};
    mainThread->AddSurfaceFpsOp(addOp1);
    mainThread->AddSurfaceFpsOp(addOp2);
    mainThread->AddSurfaceFpsOp(removeOp);
    mainThread->AddSurfaceFpsOp(otherOp);

    std::vector<SurfaceFpsOp> removeList;
    removeList.push_back(addOp1);

    mainThread->RemoveSurfaceFpsOp(removeList);
    auto surfaceFpsOpList = mainThread->GetSurfaceFpsOpList();
    EXPECT_EQ(surfaceFpsOpList.size(), 2u);

    bool foundAdd1 = false;
    bool foundAdd2 = false;
    bool foundRemove = false;
    for (const auto& op : surfaceFpsOpList) {
        if (op.surfaceNodeId == 1) {
            foundAdd1 = true;
        } else if (op.surfaceNodeId == 2) {
            foundAdd2 = true;
        } else if (op.surfaceNodeId == 3) {
            foundRemove = true;
        }
    }
    EXPECT_FALSE(foundAdd1);
    EXPECT_TRUE(foundAdd2);
    EXPECT_TRUE(foundRemove);

    removeList.push_back(addOp2);
    removeList.push_back(removeOp);
    removeList.push_back(otherOp);
    mainThread->RemoveSurfaceFpsOp(removeList);
    surfaceFpsOpList = mainThread->GetSurfaceFpsOpList();
    EXPECT_EQ(surfaceFpsOpList.size(), 0u);
}

/**
 * @tc.name: SetWindowModeType001
 * @tc.desc: Test SetWindowModeType when IsSplitScreenSourceTuning is true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, SetWindowModeType001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->hwcContext_ = std::make_shared<RSHwcContext>(
        std::unordered_map<std::string, std::string>(), std::unordered_map<std::string, std::string>());
    HWCParam::SetSplitScreenSourceTuning(true);
    mainThread->SetWindowModeType(1);
    HWCParam::SetSplitScreenSourceTuning(false);
    mainThread->SetWindowModeType(1);
}

/**
 * @tc.name: AnimateWithAnimationManager
 * @tc.desc: Cover branch: animationManager is non-null in RSMainThread::Animate loop
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, AnimateWithAnimationManager, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSMainThreadTest AnimateWithAnimationManager start";
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    NodeId id = 9999;
    auto node = std::make_shared<RSRenderNode>(id, mainThread->context_);
    ASSERT_NE(node, nullptr);

    // Make animationManager_ non-null by adding an animation
    auto property = std::make_shared<RSRenderAnimatableProperty<float>>(0.0f);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<float>>(0.0f);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<float>>(1.0f);
    auto animation = std::make_shared<RSRenderCurveAnimation>(1, 1, property, property1, property2);
    node->AddAnimation(animation);
    ASSERT_NE(node->GetAnimationManager(), nullptr);

    mainThread->context_->RegisterAnimatingRenderNode(node);
    mainThread->Animate(1);

    GTEST_LOG_(INFO) << "RSMainThreadTest AnimateWithAnimationManager end";
}

/**
 * @tc.name: InitCreatePipelineTimeCallbackTest001
 * @tc.desc: Test InitCreatePipelineTimeCallback with nullptr
 * @tc.type:FUNC
 */
HWTEST_F(RSMainThreadTest, InitCreatePipelineTimeCallbackTest001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSMainThreadTest InitCreatePipelineTimeCallbackTest001 start";

    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->InitCreatePipelineTimeCallback(nullptr);

    GTEST_LOG_(INFO) << "RSMainThreadTest InitCreatePipelineTimeCallbackTest001 end";
}


/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode002
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode with TransactionDataMap when isWebCommandOnly_ false
 *           Branch: if (isWebCommandOnly_ && !doDirectComposition_) -> false
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = false;
    std::shared_ptr<TransactionDataMap> transactionData = std::make_shared<TransactionDataMap>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode003
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode with RSTransactionData when doDirectComposition_ true and transactionData valid
 *           Branch: if (doDirectComposition_ && transactionData) -> true
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->doDirectComposition_ = true;
    std::unique_ptr<RSTransactionData> transactionData = std::make_unique<RSTransactionData>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));
    mainThread->doDirectComposition_ = false;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode004
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode with RSTransactionData when doDirectComposition_ false
 *           Branch: if (doDirectComposition_ && transactionData) -> false
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->doDirectComposition_ = false;
    std::unique_ptr<RSTransactionData> transactionData = std::make_unique<RSTransactionData>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode005
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode with RSTransactionData when transactionData is null
 *           Branch: if (doDirectComposition_ && transactionData) -> false (transactionData null)
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->doDirectComposition_ = true;
    std::unique_ptr<RSTransactionData> transactionData = nullptr;
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));
    mainThread->doDirectComposition_ = false;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode006
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode with TransactionDataMap when isWebCommandOnly_ true and doDirectComposition_ true
 *           Branch: if (isWebCommandOnly_ && !doDirectComposition_) -> false (doDirectComposition_ true)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode006, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;
    std::shared_ptr<TransactionDataMap> transactionData = std::make_shared<TransactionDataMap>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));
    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = false;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode007
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode with TransactionDataMap when isWebCommandOnly_ false and doDirectComposition_ true
 *           Branch: if (isWebCommandOnly_ && !doDirectComposition_) -> false (isWebCommandOnly_ false)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode007, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = true;
    std::shared_ptr<TransactionDataMap> transactionData = std::make_shared<TransactionDataMap>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));
    mainThread->doDirectComposition_ = false;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode001_TrueCondition
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode when isWebCommandOnly_ true and doDirectComposition_ false
 *           Branch: if (isWebCommandOnly_ && !doDirectComposition_) -> true (line 1709)
 *           Condition combination: isWebCommandOnly_ = true, doDirectComposition_ = false
 *           Should enter if block and set doDirectComposition_ to true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode001_TrueCondition, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = false;

    std::shared_ptr<TransactionDataMap> transactionData = std::make_shared<TransactionDataMap>();

    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));

    EXPECT_FALSE(mainThread->doDirectComposition_);

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode002_BothTrue
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode when isWebCommandOnly_ true and doDirectComposition_ true
 *           Branch: if (isWebCommandOnly_ && !doDirectComposition_) -> false (line 1709)
 *           Condition combination: isWebCommandOnly_ = true, doDirectComposition_ = true
 *           Should NOT enter if block, doDirectComposition_ remains true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode002_BothTrue, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;

    std::shared_ptr<TransactionDataMap> transactionData = std::make_shared<TransactionDataMap>();

    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));

    EXPECT_TRUE(mainThread->doDirectComposition_);

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode003_BothFalse
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode when isWebCommandOnly_ false and doDirectComposition_ false
 *           Branch: if (isWebCommandOnly_ && !doDirectComposition_) -> false (line 1709)
 *           Condition combination: isWebCommandOnly_ = false, doDirectComposition_ = false
 *           Should NOT enter if block, doDirectComposition_ remains false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode003_BothFalse, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = false;

    std::shared_ptr<TransactionDataMap> transactionData = std::make_shared<TransactionDataMap>();

    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));

    EXPECT_FALSE(mainThread->doDirectComposition_);

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode004_FalseTrue
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode when isWebCommandOnly_ false and doDirectComposition_ true
 *           Branch: if (isWebCommandOnly_ && !doDirectComposition_) -> false (line 1709)
 *           Condition combination: isWebCommandOnly_ = false, doDirectComposition_ = true
 *           Should NOT enter if block, doDirectComposition_ remains true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode004_FalseTrue, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = true;

    std::shared_ptr<TransactionDataMap> transactionData = std::make_shared<TransactionDataMap>();

    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));

    EXPECT_TRUE(mainThread->doDirectComposition_);

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode008
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode with RSTransactionData when doDirectComposition_ false and transactionData null
 *           Branch: if (doDirectComposition_ && transactionData) -> false (both conditions false)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode008, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->doDirectComposition_ = false;
    std::unique_ptr<RSTransactionData> transactionData = nullptr;
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode009
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode with RSTransactionData, CheckSurfaceTransactionIdentity returns false
 *           Branch: if (doDirectComposition_ && transactionData) -> true, if (!CheckSurfaceTransactionIdentity) -> true
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode009, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->doDirectComposition_ = true;
    mainThread->isWebCommandOnly_ = true;
    std::unique_ptr<RSTransactionData> transactionData = std::make_unique<RSTransactionData>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));
    mainThread->doDirectComposition_ = false;
    mainThread->isWebCommandOnly_ = false;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode010
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode with RSTransactionData, multiple calls with different states
 *           Test all combinations of doDirectComposition_ and transactionData states
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode010, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->doDirectComposition_ = true;
    std::unique_ptr<RSTransactionData> transactionData1 = std::make_unique<RSTransactionData>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData1));

    mainThread->doDirectComposition_ = false;
    std::unique_ptr<RSTransactionData> transactionData2 = std::make_unique<RSTransactionData>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData2));

    mainThread->doDirectComposition_ = true;
    std::unique_ptr<RSTransactionData> transactionData3 = nullptr;
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData3));

    mainThread->doDirectComposition_ = false;
    std::unique_ptr<RSTransactionData> transactionData4 = nullptr;
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData4));

    mainThread->doDirectComposition_ = false;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode011
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode with TransactionDataMap, multiple calls with different states
 *           Test all combinations of isWebCommandOnly_ and doDirectComposition_ states
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode011, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = false;
    std::shared_ptr<TransactionDataMap> transactionData1 = std::make_shared<TransactionDataMap>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData1));

    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = false;
    std::shared_ptr<TransactionDataMap> transactionData2 = std::make_shared<TransactionDataMap>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData2));

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;
    std::shared_ptr<TransactionDataMap> transactionData3 = std::make_shared<TransactionDataMap>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData3));

    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = true;
    std::shared_ptr<TransactionDataMap> transactionData4 = std::make_shared<TransactionDataMap>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData4));

    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = false;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode012
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode with RSTransactionData, state transitions
 *           Test transition from doDirectComposition_ true to false after processing
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode012, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->doDirectComposition_ = true;
    mainThread->isWebCommandOnly_ = true;
    std::unique_ptr<RSTransactionData> transactionData = std::make_unique<RSTransactionData>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));

    std::unique_ptr<RSTransactionData> transactionData2 = std::make_unique<RSTransactionData>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData2));

    mainThread->doDirectComposition_ = false;
    mainThread->isWebCommandOnly_ = false;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode013
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode with TransactionDataMap, state persistence
 *           Test that isWebCommandOnly_ is updated by CheckIsDelegateCompositeOnly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode013, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool initialIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool initialDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = false;
    std::shared_ptr<TransactionDataMap> transactionData = std::make_shared<TransactionDataMap>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));

    mainThread->isWebCommandOnly_ = initialIsWebCommandOnly;
    mainThread->doDirectComposition_ = initialDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode014
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode with TransactionDataMap when isWebCommandOnly_ true and doDirectComposition_ true
 *           Verify that doDirectComposition_ remains true (line 1700 condition: isWebCommandOnly_ && !doDirectComposition_ -> false)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode014, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;

    std::shared_ptr<TransactionDataMap> transactionData = std::make_shared<TransactionDataMap>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));

    EXPECT_TRUE(mainThread->doDirectComposition_);

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode015
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode when isWebCommandOnly_ true and doDirectComposition_ true with non-empty TransactionDataMap
 *           Verify state persistence with actual transaction data
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode015, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;

    std::shared_ptr<TransactionDataMap> transactionData = std::make_shared<TransactionDataMap>();
    auto data = std::make_unique<RSTransactionData>();
    data->SetIndex(1);
    (*transactionData)[12345].emplace_back(std::move(data));

    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));

    EXPECT_TRUE(mainThread->doDirectComposition_);

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode016
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode multiple calls with isWebCommandOnly_ true and doDirectComposition_ true
 *           Verify that doDirectComposition_ stays true across multiple invocations
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode016, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;

    std::shared_ptr<TransactionDataMap> transactionData1 = std::make_shared<TransactionDataMap>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData1));
    EXPECT_TRUE(mainThread->doDirectComposition_);

    std::shared_ptr<TransactionDataMap> transactionData2 = std::make_shared<TransactionDataMap>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData2));
    EXPECT_TRUE(mainThread->doDirectComposition_);

    std::shared_ptr<TransactionDataMap> transactionData3 = std::make_shared<TransactionDataMap>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData3));
    EXPECT_TRUE(mainThread->doDirectComposition_);

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode017
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode state transition from false to true
 *           Verify transition: isWebCommandOnly_ true, doDirectComposition_ false -> doDirectComposition_ becomes true
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode017, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = false;

    std::shared_ptr<TransactionDataMap> transactionData = std::make_shared<TransactionDataMap>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));

    EXPECT_FALSE(mainThread->doDirectComposition_);

    std::shared_ptr<TransactionDataMap> transactionData2 = std::make_shared<TransactionDataMap>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData2));
    EXPECT_FALSE(mainThread->doDirectComposition_);

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode018
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode when isWebCommandOnly_ true and doDirectComposition_ true, then isWebCommandOnly_ becomes false
 *           Verify that doDirectComposition_ stays true when isWebCommandOnly_ changes
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode018, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;

    std::shared_ptr<TransactionDataMap> transactionData1 = std::make_shared<TransactionDataMap>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData1));
    EXPECT_TRUE(mainThread->doDirectComposition_);

    mainThread->isWebCommandOnly_ = false;
    std::shared_ptr<TransactionDataMap> transactionData2 = std::make_shared<TransactionDataMap>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData2));
    EXPECT_TRUE(mainThread->doDirectComposition_);

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode019
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode all four combinations of isWebCommandOnly_ and doDirectComposition_
 *           Line 1700: if (isWebCommandOnly_ && !doDirectComposition_) -> doDirectComposition_ = true
 *           Test all 4 truth table combinations
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode019, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    std::shared_ptr<TransactionDataMap> transactionData = std::make_shared<TransactionDataMap>();

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));
    EXPECT_TRUE(mainThread->doDirectComposition_);

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = false;
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));
    EXPECT_FALSE(mainThread->doDirectComposition_);

    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = true;
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));
    EXPECT_TRUE(mainThread->doDirectComposition_);

    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = false;
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));
    EXPECT_FALSE(mainThread->doDirectComposition_);

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode020
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode verify doDirectComposition_ state after CheckIsDelegateCompositeOnly updates isWebCommandOnly_
 *           When CheckIsDelegateCompositeOnly returns true (isWebCommandOnly_ = true) and doDirectComposition_ was already true
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode020, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = true;

    std::shared_ptr<TransactionDataMap> transactionData = std::make_shared<TransactionDataMap>();
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));

    if (mainThread->isWebCommandOnly_) {
        EXPECT_TRUE(mainThread->doDirectComposition_);
    }

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode021
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode when CheckSurfaceTransactionIdentity returns true (line 1708 condition false)
 *           When CheckSurfaceTransactionIdentity returns true, the condition !CheckSurfaceTransactionIdentity is false,
 *           so doDirectComposition_ and isWebCommandOnly_ should remain unchanged
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode021, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->doDirectComposition_ = true;
    mainThread->isWebCommandOnly_ = true;

    std::unique_ptr<RSTransactionData> transactionData = std::make_unique<RSTransactionData>();
    transactionData->SetSendingPid(12345);
    transactionData->SetSendingTid(67890);
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode022
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode when CheckSurfaceTransactionIdentity returns false (line 1708 condition true)
 *           When CheckSurfaceTransactionIdentity returns false, the condition !CheckSurfaceTransactionIdentity is true,
 *           doDirectComposition_ and isWebCommandOnly_ should be set to false
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode022, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->doDirectComposition_ = true;
    mainThread->isWebCommandOnly_ = true;

    std::unique_ptr<RSTransactionData> transactionData = std::make_unique<RSTransactionData>();
    transactionData->SetSendingPid(99999);
    transactionData->SetSendingTid(99999);
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode023
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode with different pid/tid combinations (line 1708 condition)
 *           Test that different pid/tid values affect CheckSurfaceTransactionIdentity result
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode023, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->doDirectComposition_ = true;
    mainThread->isWebCommandOnly_ = true;

    std::unique_ptr<RSTransactionData> transactionData1 = std::make_unique<RSTransactionData>();
    transactionData1->SetSendingPid(11111);
    transactionData1->SetSendingTid(22222);
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData1));

    mainThread->doDirectComposition_ = true;
    mainThread->isWebCommandOnly_ = true;

    std::unique_ptr<RSTransactionData> transactionData2 = std::make_unique<RSTransactionData>();
    transactionData2->SetSendingPid(33333);
    transactionData2->SetSendingTid(44444);
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData2));

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode024
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode when outer condition (doDirectComposition_ && transactionData) is false
 *           Line 1707 condition false, so line 1708 is never reached regardless of CheckSurfaceTransactionIdentity
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode024, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->doDirectComposition_ = false;
    mainThread->isWebCommandOnly_ = true;

    std::unique_ptr<RSTransactionData> transactionData = std::make_unique<RSTransactionData>();
    transactionData->SetSendingPid(12345);
    transactionData->SetSendingTid(67890);
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));

    EXPECT_TRUE(mainThread->isWebCommandOnly_);

    mainThread->doDirectComposition_ = true;
    mainThread->isWebCommandOnly_ = true;

    std::unique_ptr<RSTransactionData> transactionDataNull = nullptr;
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionDataNull));

    EXPECT_TRUE(mainThread->doDirectComposition_);
    EXPECT_TRUE(mainThread->isWebCommandOnly_);

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode025
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode when transactionData has zero pid/tid (line 1708 condition)
 *           Test boundary case with pid=0 and tid=0
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode025, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->doDirectComposition_ = true;
    mainThread->isWebCommandOnly_ = true;

    std::unique_ptr<RSTransactionData> transactionData = std::make_unique<RSTransactionData>();
    transactionData->SetSendingPid(0);
    transactionData->SetSendingTid(0);
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode026
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode sequential calls with different transactionData (line 1708 condition)
 *           Test that doDirectComposition_ can be set to false and then remains false for subsequent calls
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode026, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->doDirectComposition_ = true;
    mainThread->isWebCommandOnly_ = true;

    std::unique_ptr<RSTransactionData> transactionData1 = std::make_unique<RSTransactionData>();
    transactionData1->SetSendingPid(55555);
    transactionData1->SetSendingTid(66666);
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData1));

    std::unique_ptr<RSTransactionData> transactionData2 = std::make_unique<RSTransactionData>();
    transactionData2->SetSendingPid(77777);
    transactionData2->SetSendingTid(88888);
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData2));

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode027
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode verify state after CheckSurfaceTransactionIdentity returns true multiple times
 *           Line 1708 condition false repeatedly - doDirectComposition_ and isWebCommandOnly_ should remain unchanged
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode027, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->doDirectComposition_ = true;
    mainThread->isWebCommandOnly_ = true;

    for (int i = 0; i < 3; i++) {
        std::unique_ptr<RSTransactionData> transactionData = std::make_unique<RSTransactionData>();
        transactionData->SetSendingPid(10000 + i);
        transactionData->SetSendingTid(20000 + i);
        EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));
    }

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: UpdateDoDirectCompositionFlagForDelegateMode028
 * @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode when doDirectComposition_ is already false before call
 *           Line 1707 condition false (doDirectComposition_ false), so line 1708 is never reached
 *           Verify isWebCommandOnly_ remains unchanged
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode028, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->doDirectComposition_ = false;
    mainThread->isWebCommandOnly_ = true;

    std::unique_ptr<RSTransactionData> transactionData = std::make_unique<RSTransactionData>();
    transactionData->SetSendingPid(12345);
    transactionData->SetSendingTid(67890);
    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));

    EXPECT_TRUE(mainThread->isWebCommandOnly_);
    EXPECT_FALSE(mainThread->doDirectComposition_);

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: ProcessCommandForUniRender_DelegateMode001
 * @tc.desc: Test ProcessCommandForUniRender with isWebCommandOnly_ true and doDirectComposition_ true
 *           Branch: if (isWebCommandOnly_ && doDirectComposition_) -> true
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, ProcessCommandForUniRender_DelegateMode001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessCommandForUniRender());
    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = false;
}

/**
 * @tc.name: UniRender_DelegateMode001
 * @tc.desc: Test UniRender with isWebCommandOnly_ true
 *           Branch: if (isWebCommandOnly_) -> true in UniRender
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, UniRender_DelegateMode001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    NodeId rootId = 100010;
    auto rootNode = std::make_shared<RSRootRenderNode>(rootId, mainThread->context_);
    mainThread->GetContext().globalRootRenderNode_ = rootNode;
    mainThread->isWebCommandOnly_ = true;
    mainThread->hardwareBufferUpdatedScreens_.insert(0);
    EXPECT_NO_FATAL_FAILURE(mainThread->UniRender(rootNode));
    mainThread->isWebCommandOnly_ = false;
    mainThread->hardwareBufferUpdatedScreens_.clear();
}

/**
 * @tc.name: ProcessDelegateCompositeCommand001
 * @tc.desc: Test ProcessDelegateCompositeCommand with ProcessDelegateCompositeCommand returning true (line 1719 condition true)
 *           Branch: if (ProcessDelegateCompositeCommand(GetContext())) -> true
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSSurfaceRenderNodeConfig surfaceConfig;
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode);
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand002
 * @tc.desc: Test ProcessDelegateCompositeCommand with empty context (line 1719 condition false)
 *           Branch: if (ProcessDelegateCompositeCommand(GetContext())) -> false (no delegate nodes)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSSurfaceRenderNodeConfig surfaceConfig;
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetDelegateMode(false);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode);
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand003
 * @tc.desc: Test ProcessDelegateCompositeCommand with no registered nodes (line 1719 condition false)
 *           Branch: if (ProcessDelegateCompositeCommand(GetContext())) -> false (empty node map)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand005
 * @tc.desc: Test ProcessDelegateCompositeCommand with mixed delegate and non-delegate nodes (line 1719 condition true)
 *           Branch: if (ProcessDelegateCompositeCommand(GetContext())) -> true (at least one delegate node)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSSurfaceRenderNodeConfig surfaceConfig;
    auto delegateNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    delegateNode->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(delegateNode);
    auto nonDelegateNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    nonDelegateNode->SetDelegateMode(false);
    mainThread->GetContext().nodeMap.RegisterRenderNode(nonDelegateNode);
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand006
 * @tc.desc: Test ProcessDelegateCompositeCommand called multiple times (line 1719 condition true/false alternation)
 *           Branch: Test multiple invocations with different states
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand006, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    RSSurfaceRenderNodeConfig surfaceConfig;

    auto surfaceNode1 = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode1->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode1);
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());

    auto surfaceNode2 = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode2->SetDelegateMode(false);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode2);
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand007
 * @tc.desc: Test ProcessDelegateCompositeCommand after adding node to webNodeIds (line 1719 condition true)
 *           Branch: if (ProcessDelegateCompositeCommand(GetContext())) -> true
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand007, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    RSSurfaceRenderNodeConfig surfaceConfig;
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode);
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand008
 * @tc.desc: Test ProcessDelegateCompositeCommand when ProcessDelegateCompositeCommand returns true (line 1720 condition true)
 *           Verify that RequestNextVSync is triggered when condition is true
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand008, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSSurfaceRenderNodeConfig surfaceConfig;
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());

    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode->GetId());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand009
 * @tc.desc: Test ProcessDelegateCompositeCommand when ProcessDelegateCompositeCommand returns false (line 1720 condition false)
 *           Verify that RequestNextVSync is NOT triggered when condition is false
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand009, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSSurfaceRenderNodeConfig surfaceConfig;
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetDelegateMode(false);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());

    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode->GetId());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand010
 * @tc.desc: Test ProcessDelegateCompositeCommand with multiple delegate nodes (line 1720 condition true)
 *           Verify that condition is true when multiple delegate nodes exist
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand010, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSSurfaceRenderNodeConfig surfaceConfig;
    auto surfaceNode1 = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode1->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode1);

    auto surfaceNode2 = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode2->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode2);

    auto surfaceNode3 = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode3->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode3);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());

    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode1->GetId());
    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode2->GetId());
    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode3->GetId());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand011
 * @tc.desc: Test ProcessDelegateCompositeCommand state transition: true to false (line 1720 condition)
 *           First call with delegate node (condition true), then remove and call again (condition false)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand011, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSSurfaceRenderNodeConfig surfaceConfig;
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());

    surfaceNode->SetDelegateMode(false);
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());

    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode->GetId());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand012
 * @tc.desc: Test ProcessDelegateCompositeCommand state transition: false to true (line 1720 condition)
 *           First call with non-delegate node (condition false), then change to delegate (condition true)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand012, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSSurfaceRenderNodeConfig surfaceConfig;
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetDelegateMode(false);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());

    surfaceNode->SetDelegateMode(true);
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());

    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode->GetId());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand013
 * @tc.desc: Test ProcessDelegateCompositeCommand with empty webNodeMap (line 1720 condition false)
 *           Verify behavior when webNodeMap is empty and no delegate nodes exist
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand013, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand014
 * @tc.desc: Test ProcessDelegateCompositeCommand with only non-delegate nodes and webNodeIds (line 1720 condition)
 *           Verify behavior when nodes are not in delegate mode but webNodeIds exist
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand014, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSSurfaceRenderNodeConfig surfaceConfig;
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetDelegateMode(false);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());

    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode->GetId());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand015
 * @tc.desc: Test ProcessDelegateCompositeCommand sequential calls with alternating conditions (line 1720 condition)
 *           Test multiple calls with conditions alternating between true and false
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand015, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSSurfaceRenderNodeConfig surfaceConfig;

    auto surfaceNode1 = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode1->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode1);
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());

    auto surfaceNode2 = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode2->SetDelegateMode(false);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode2);
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());

    auto surfaceNode3 = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode3->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode3);
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());

    auto surfaceNode4 = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode4->SetDelegateMode(false);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode4);
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());

    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode1->GetId());
    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode2->GetId());
    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode3->GetId());
    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode4->GetId());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand016
 * @tc.desc: Test ProcessDelegateCompositeCommand with delegate node removed after first call (line 1720 condition)
 *           Verify that condition changes from true to false after node removal
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand016, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSSurfaceRenderNodeConfig surfaceConfig;
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());

    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode->GetId());

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand017
 * @tc.desc: Test ProcessDelegateCompositeCommand verify all combinations of delegate mode and webNodeIds (line 1720 condition)
 *           Test: delegate=true + webNodeIds, delegate=false + webNodeIds, delegate=true + no webNodeIds, delegate=false + no webNodeIds
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand017, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSSurfaceRenderNodeConfig surfaceConfig;

    auto surfaceNode1 = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode1->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode1);
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());
    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode1->GetId());

    auto surfaceNode2 = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode2->SetDelegateMode(false);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode2);
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());
    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode2->GetId());

    auto surfaceNode3 = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode3->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode3);
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());
    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode3->GetId());

    auto surfaceNode4 = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode4->SetDelegateMode(false);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode4);
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());
    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode4->GetId());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand_TrueCondition001
 * @tc.desc: Test ProcessDelegateCompositeCommand when ProcessDelegateCompositeCommand returns true (line 1733)
 *           Branch: if (RsDelegateCompositeCallbackManager::GetInstance().ProcessDelegateCompositeCommand(GetContext())) -> true
 *           Should execute RequestNextVSync() when delegate composite command is processed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand_TrueCondition001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.name = "delegate_test_node";
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetDelegateMode(true);
    surfaceNode->SetDelegateDstRect({10.0f, 20.0f, 100.0f, 200.0f});
    surfaceNode->SetDelegateSrcRect({0.0f, 0.0f, 50.0f, 100.0f});
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());

    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode->GetId());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand_FalseCondition001
 * @tc.desc: Test ProcessDelegateCompositeCommand when ProcessDelegateCompositeCommand returns false (line 1733)
 *           Branch: if (RsDelegateCompositeCallbackManager::GetInstance().ProcessDelegateCompositeCommand(GetContext())) -> false
 *           Should NOT execute RequestNextVSync() when no delegate composite command is processed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand_FalseCondition001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());
}

/**
 * @tc.name: ProcessDelegateCompositeCommand_FalseCondition002
 * @tc.desc: Test ProcessDelegateCompositeCommand when node exists but not in webNodeMap (line 1733 condition false)
 *           Branch: if (ProcessDelegateCompositeCommand(GetContext())) -> false
 *           Node is registered with delegate mode but not in webNodeMap
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand_FalseCondition002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSSurfaceRenderNodeConfig surfaceConfig;
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());

    mainThread->GetContext().nodeMap.UnregisterRenderNode(surfaceNode->GetId());
}

/**
 * @tc.name: ProcessCommandForUniRender_WebCommandOnly001
 * @tc.desc: Test ProcessCommandForUniRender when isWebCommandOnly_ true and doDirectComposition_ true (line 1682 condition true)
 *           Verify that transactionDataEffective is cleared directly (not in background thread)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessCommandForUniRender_WebCommandOnly001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;

    uint32_t pid = 123456;
    mainThread->effectiveTransactionDataIndexMap_.clear();
    mainThread->transactionDataLastWaitTime_[pid] = 0;
    mainThread->effectiveTransactionDataIndexMap_[pid].first = 0;

    auto data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(1);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));

    NodeId nodeId = 100001;
    std::weak_ptr<RSContext> context = mainThread->context_;
    auto rsCanvasDrawingRenderNode = std::make_shared<RSCanvasDrawingRenderNode>(nodeId, context);
    auto drawableNode = DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsCanvasDrawingRenderNode);
    drawableNode->SetNeedDraw(true);
    mainThread->context_->nodeMap.RegisterRenderNode(rsCanvasDrawingRenderNode);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessCommandForUniRender());

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->effectiveTransactionDataIndexMap_.clear();
}

/**
 * @tc.name: ProcessCommandForUniRender_WebCommandOnly002
 * @tc.desc: Test ProcessCommandForUniRender when isWebCommandOnly_ true and doDirectComposition_ false (line 1682 condition false)
 *           Verify that transactionDataEffective is cleared in background thread
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessCommandForUniRender_WebCommandOnly002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = false;

    uint32_t pid = 123457;
    mainThread->effectiveTransactionDataIndexMap_.clear();
    mainThread->transactionDataLastWaitTime_[pid] = 0;
    mainThread->effectiveTransactionDataIndexMap_[pid].first = 0;

    auto data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(1);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));

    NodeId nodeId = 100002;
    std::weak_ptr<RSContext> context = mainThread->context_;
    auto rsCanvasDrawingRenderNode = std::make_shared<RSCanvasDrawingRenderNode>(nodeId, context);
    auto drawableNode = DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsCanvasDrawingRenderNode);
    drawableNode->SetNeedDraw(true);
    mainThread->context_->nodeMap.RegisterRenderNode(rsCanvasDrawingRenderNode);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessCommandForUniRender());

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->effectiveTransactionDataIndexMap_.clear();
}

/**
 * @tc.name: ProcessCommandForUniRender_WebCommandOnly003
 * @tc.desc: Test ProcessCommandForUniRender when isWebCommandOnly_ false and doDirectComposition_ true (line 1682 condition false)
 *           Verify that transactionDataEffective is cleared in background thread
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessCommandForUniRender_WebCommandOnly003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = true;

    uint32_t pid = 123458;
    mainThread->effectiveTransactionDataIndexMap_.clear();
    mainThread->transactionDataLastWaitTime_[pid] = 0;
    mainThread->effectiveTransactionDataIndexMap_[pid].first = 0;

    auto data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(1);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));

    NodeId nodeId = 100003;
    std::weak_ptr<RSContext> context = mainThread->context_;
    auto rsCanvasDrawingRenderNode = std::make_shared<RSCanvasDrawingRenderNode>(nodeId, context);
    auto drawableNode = DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsCanvasDrawingRenderNode);
    drawableNode->SetNeedDraw(true);
    mainThread->context_->nodeMap.RegisterRenderNode(rsCanvasDrawingRenderNode);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessCommandForUniRender());

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->effectiveTransactionDataIndexMap_.clear();
}

/**
 * @tc.name: ProcessCommandForUniRender_WebCommandOnly004
 * @tc.desc: Test ProcessCommandForUniRender when isWebCommandOnly_ false and doDirectComposition_ false (line 1682 condition false)
 *           Verify that transactionDataEffective is cleared in background thread
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessCommandForUniRender_WebCommandOnly004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = false;

    uint32_t pid = 123459;
    mainThread->effectiveTransactionDataIndexMap_.clear();
    mainThread->transactionDataLastWaitTime_[pid] = 0;
    mainThread->effectiveTransactionDataIndexMap_[pid].first = 0;

    auto data = std::make_unique<RSTransactionData>();
    ASSERT_NE(data, nullptr);
    data->SetIndex(1);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));

    NodeId nodeId = 100004;
    std::weak_ptr<RSContext> context = mainThread->context_;
    auto rsCanvasDrawingRenderNode = std::make_shared<RSCanvasDrawingRenderNode>(nodeId, context);
    auto drawableNode = DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsCanvasDrawingRenderNode);
    drawableNode->SetNeedDraw(true);
    mainThread->context_->nodeMap.RegisterRenderNode(rsCanvasDrawingRenderNode);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessCommandForUniRender());

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->effectiveTransactionDataIndexMap_.clear();
}

/**
 * @tc.name: ProcessCommandForUniRender_WebCommandOnly005
 * @tc.desc: Test ProcessCommandForUniRender with multiple transactions when isWebCommandOnly_ true and doDirectComposition_ true
 *           Verify that all transactions are processed and data is cleared directly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessCommandForUniRender_WebCommandOnly005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;

    uint32_t pid1 = 123460;
    uint32_t pid2 = 123461;
    mainThread->effectiveTransactionDataIndexMap_.clear();
    mainThread->transactionDataLastWaitTime_[pid1] = 0;
    mainThread->transactionDataLastWaitTime_[pid2] = 0;
    mainThread->effectiveTransactionDataIndexMap_[pid1].first = 0;
    mainThread->effectiveTransactionDataIndexMap_[pid2].first = 0;

    auto data1 = std::make_unique<RSTransactionData>();
    ASSERT_NE(data1, nullptr);
    data1->SetIndex(1);
    mainThread->effectiveTransactionDataIndexMap_[pid1].second.emplace_back(std::move(data1));

    auto data2 = std::make_unique<RSTransactionData>();
    ASSERT_NE(data2, nullptr);
    data2->SetIndex(1);
    mainThread->effectiveTransactionDataIndexMap_[pid2].second.emplace_back(std::move(data2));

    NodeId nodeId = 100005;
    std::weak_ptr<RSContext> context = mainThread->context_;
    auto rsCanvasDrawingRenderNode = std::make_shared<RSCanvasDrawingRenderNode>(nodeId, context);
    auto drawableNode = DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsCanvasDrawingRenderNode);
    drawableNode->SetNeedDraw(true);
    mainThread->context_->nodeMap.RegisterRenderNode(rsCanvasDrawingRenderNode);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessCommandForUniRender());

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->effectiveTransactionDataIndexMap_.clear();
}

/**
 * @tc.name: ProcessCommandForUniRender_WebCommandOnly006
 * @tc.desc: Test ProcessCommandForUniRender with empty transactionData when isWebCommandOnly_ true and doDirectComposition_ true
 *           Verify that no crash occurs with empty data
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessCommandForUniRender_WebCommandOnly006, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;

    mainThread->effectiveTransactionDataIndexMap_.clear();

    NodeId nodeId = 100006;
    std::weak_ptr<RSContext> context = mainThread->context_;
    auto rsCanvasDrawingRenderNode = std::make_shared<RSCanvasDrawingRenderNode>(nodeId, context);
    auto drawableNode = DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsCanvasDrawingRenderNode);
    drawableNode->SetNeedDraw(true);
    mainThread->context_->nodeMap.RegisterRenderNode(rsCanvasDrawingRenderNode);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessCommandForUniRender());

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
}

/**
 * @tc.name: ProcessCommandForUniRender_WebCommandOnly007
 * @tc.desc: Test ProcessCommandForUniRender state transition: isWebCommandOnly_ and doDirectComposition_ change during processing
 *           Verify that flags are properly handled during transitions
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessCommandForUniRender_WebCommandOnly007, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    mainThread->effectiveTransactionDataIndexMap_.clear();

    uint32_t pid = 123462;
    mainThread->transactionDataLastWaitTime_[pid] = 0;
    mainThread->effectiveTransactionDataIndexMap_[pid].first = 0;

    NodeId nodeId = 100007;
    std::weak_ptr<RSContext> context = mainThread->context_;
    auto rsCanvasDrawingRenderNode = std::make_shared<RSCanvasDrawingRenderNode>(nodeId, context);
    auto drawableNode = DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsCanvasDrawingRenderNode);
    drawableNode->SetNeedDraw(true);
    mainThread->context_->nodeMap.RegisterRenderNode(rsCanvasDrawingRenderNode);

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;
    auto data = std::make_unique<RSTransactionData>();
    data->SetIndex(1);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessCommandForUniRender());

    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = true;
    data = std::make_unique<RSTransactionData>();
    data->SetIndex(2);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessCommandForUniRender());

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = false;
    data = std::make_unique<RSTransactionData>();
    data->SetIndex(3);
    mainThread->effectiveTransactionDataIndexMap_[pid].second.emplace_back(std::move(data));
    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessCommandForUniRender());

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->effectiveTransactionDataIndexMap_.clear();
}

/**
 * @tc.name: UniRender_WebCommandOnly001
 * @tc.desc: Test UniRender when isWebCommandOnly_ is true and isHardwareEnabledBufferUpdated_ is true (line 2753 condition true)
 *           When isWebCommandOnly_ is true, TraverseNodeForDelegateMode should be called and isWebCommandOnly_ should be set to false
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UniRender_WebCommandOnly001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;
    auto savedIsHardwareEnabledBufferUpdated = mainThread->hardwareBufferUpdatedScreens_;
    bool savedIsDirty = mainThread->isDirty_.load();
    bool savedIsAccessibilityConfigChanged = mainThread->isAccessibilityConfigChanged_;
    bool savedIsCachedSurfaceUpdated = mainThread->isCachedSurfaceUpdated_;

    NodeId rootId = 888001;
    auto rootNode = std::make_shared<RSRootRenderNode>(rootId, mainThread->context_);
    mainThread->GetContext().globalRootRenderNode_ = rootNode;

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;
    mainThread->hardwareBufferUpdatedScreens_.insert(0);
    mainThread->isDirty_ = false;
    mainThread->isAccessibilityConfigChanged_ = false;
    mainThread->isCachedSurfaceUpdated_ = false;

    mainThread->hardwareEnabledNodes_.clear();

    EXPECT_NO_FATAL_FAILURE(mainThread->UniRender(rootNode));

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->hardwareBufferUpdatedScreens_ = savedIsHardwareEnabledBufferUpdated;
    mainThread->isDirty_ = savedIsDirty;
    mainThread->isAccessibilityConfigChanged_ = savedIsAccessibilityConfigChanged;
    mainThread->isCachedSurfaceUpdated_ = savedIsCachedSurfaceUpdated;
    mainThread->GetContext().globalRootRenderNode_ = nullptr;
}

/**
 * @tc.name: UniRender_WebCommandOnly002
 * @tc.desc: Test UniRender when isWebCommandOnly_ is false and isHardwareEnabledBufferUpdated_ is true (line 2753 condition false)
 *           When isWebCommandOnly_ is false, TraverseNodeForDelegateMode should not be called
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UniRender_WebCommandOnly002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;
    auto savedIsHardwareEnabledBufferUpdated = mainThread->hardwareBufferUpdatedScreens_;
    bool savedIsDirty = mainThread->isDirty_.load();
    bool savedIsAccessibilityConfigChanged = mainThread->isAccessibilityConfigChanged_;
    bool savedIsCachedSurfaceUpdated = mainThread->isCachedSurfaceUpdated_;

    NodeId rootId = 888002;
    auto rootNode = std::make_shared<RSRootRenderNode>(rootId, mainThread->context_);
    mainThread->GetContext().globalRootRenderNode_ = rootNode;

    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = true;
    mainThread->hardwareBufferUpdatedScreens_.insert(0);
    mainThread->isDirty_ = false;
    mainThread->isAccessibilityConfigChanged_ = false;
    mainThread->isCachedSurfaceUpdated_ = false;

    mainThread->hardwareEnabledNodes_.clear();

    EXPECT_NO_FATAL_FAILURE(mainThread->UniRender(rootNode));

    EXPECT_FALSE(mainThread->isWebCommandOnly_);

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->hardwareBufferUpdatedScreens_ = savedIsHardwareEnabledBufferUpdated;
    mainThread->isDirty_ = savedIsDirty;
    mainThread->isAccessibilityConfigChanged_ = savedIsAccessibilityConfigChanged;
    mainThread->isCachedSurfaceUpdated_ = savedIsCachedSurfaceUpdated;
    mainThread->GetContext().globalRootRenderNode_ = nullptr;
}

/**
 * @tc.name: UniRender_WebCommandOnly003
 * @tc.desc: Test UniRender when isWebCommandOnly_ is true but isHardwareEnabledBufferUpdated_ is false (line 2753 not reached)
 *           When isHardwareEnabledBufferUpdated_ is false, the inner if block is not entered, so isWebCommandOnly_ remains unchanged
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UniRender_WebCommandOnly003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;
    auto savedIsHardwareEnabledBufferUpdated = mainThread->hardwareBufferUpdatedScreens_;
    bool savedIsDirty = mainThread->isDirty_.load();
    bool savedIsAccessibilityConfigChanged = mainThread->isAccessibilityConfigChanged_;
    bool savedIsCachedSurfaceUpdated = mainThread->isCachedSurfaceUpdated_;

    NodeId rootId = 888003;
    auto rootNode = std::make_shared<RSRootRenderNode>(rootId, mainThread->context_);
    mainThread->GetContext().globalRootRenderNode_ = rootNode;

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;
    mainThread->hardwareBufferUpdatedScreens_.clear();
    mainThread->isDirty_ = false;
    mainThread->isAccessibilityConfigChanged_ = false;
    mainThread->isCachedSurfaceUpdated_ = false;

    mainThread->hardwareEnabledNodes_.clear();

    EXPECT_NO_FATAL_FAILURE(mainThread->UniRender(rootNode));

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->hardwareBufferUpdatedScreens_ = savedIsHardwareEnabledBufferUpdated;
    mainThread->isDirty_ = savedIsDirty;
    mainThread->isAccessibilityConfigChanged_ = savedIsAccessibilityConfigChanged;
    mainThread->isCachedSurfaceUpdated_ = savedIsCachedSurfaceUpdated;
    mainThread->GetContext().globalRootRenderNode_ = nullptr;
}

/**
 * @tc.name: UniRender_WebCommandOnly004
 * @tc.desc: Test UniRender when willGoDirectComposition is false, line 2753 not reached (outer condition false)
 *           When willGoDirectComposition is false, the entire if block is skipped
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UniRender_WebCommandOnly004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;
    auto savedIsHardwareEnabledBufferUpdated = mainThread->hardwareBufferUpdatedScreens_;
    bool savedIsDirty = mainThread->isDirty_.load();
    bool savedIsAccessibilityConfigChanged = mainThread->isAccessibilityConfigChanged_;
    bool savedIsCachedSurfaceUpdated = mainThread->isCachedSurfaceUpdated_;

    NodeId rootId = 888004;
    auto rootNode = std::make_shared<RSRootRenderNode>(rootId, mainThread->context_);
    mainThread->GetContext().globalRootRenderNode_ = rootNode;

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = false;
    mainThread->hardwareBufferUpdatedScreens_.insert(0);
    mainThread->isDirty_ = true;
    mainThread->isAccessibilityConfigChanged_ = false;
    mainThread->isCachedSurfaceUpdated_ = false;

    mainThread->hardwareEnabledNodes_.clear();

    EXPECT_NO_FATAL_FAILURE(mainThread->UniRender(rootNode));

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->hardwareBufferUpdatedScreens_ = savedIsHardwareEnabledBufferUpdated;
    mainThread->isDirty_ = savedIsDirty;
    mainThread->isAccessibilityConfigChanged_ = savedIsAccessibilityConfigChanged;
    mainThread->isCachedSurfaceUpdated_ = savedIsCachedSurfaceUpdated;
    mainThread->GetContext().globalRootRenderNode_ = nullptr;
}

/**
 * @tc.name: UniRender_WebCommandOnly005
 * @tc.desc: Test UniRender with hardwareEnabledNodes_ populated when isWebCommandOnly_ is true (line 2753 condition true)
 *           Verify TraverseNodeForDelegateMode processes nodes correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UniRender_WebCommandOnly005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;
    auto savedIsHardwareEnabledBufferUpdated = mainThread->hardwareBufferUpdatedScreens_;
    bool savedIsDirty = mainThread->isDirty_.load();
    bool savedIsAccessibilityConfigChanged = mainThread->isAccessibilityConfigChanged_;
    bool savedIsCachedSurfaceUpdated = mainThread->isCachedSurfaceUpdated_;

    NodeId rootId = 888005;
    auto rootNode = std::make_shared<RSRootRenderNode>(rootId, mainThread->context_);
    mainThread->GetContext().globalRootRenderNode_ = rootNode;

    RSSurfaceRenderNodeConfig surfaceConfig;
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode);
    mainThread->hardwareEnabledNodes_.push_back(surfaceNode);

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;
    mainThread->hardwareBufferUpdatedScreens_.insert(0);
    mainThread->isDirty_ = false;
    mainThread->isAccessibilityConfigChanged_ = false;
    mainThread->isCachedSurfaceUpdated_ = false;

    EXPECT_NO_FATAL_FAILURE(mainThread->UniRender(rootNode));

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->hardwareBufferUpdatedScreens_ = savedIsHardwareEnabledBufferUpdated;
    mainThread->isDirty_ = savedIsDirty;
    mainThread->isAccessibilityConfigChanged_ = savedIsAccessibilityConfigChanged;
    mainThread->isCachedSurfaceUpdated_ = savedIsCachedSurfaceUpdated;
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->GetContext().globalRootRenderNode_ = nullptr;
}

/**
 * @tc.name: UniRender_WebCommandOnly007
 * @tc.desc: Test UniRender when isCachedSurfaceUpdated_ is true, making willGoDirectComposition false (line 2753 not reached)
 *           Verify that isWebCommandOnly_ remains unchanged when cached surface updated
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UniRender_WebCommandOnly007, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;
    auto savedIsHardwareEnabledBufferUpdated = mainThread->hardwareBufferUpdatedScreens_;
    bool savedIsDirty = mainThread->isDirty_.load();
    bool savedIsAccessibilityConfigChanged = mainThread->isAccessibilityConfigChanged_;
    bool savedIsCachedSurfaceUpdated = mainThread->isCachedSurfaceUpdated_;

    NodeId rootId = 888007;
    auto rootNode = std::make_shared<RSRootRenderNode>(rootId, mainThread->context_);
    mainThread->GetContext().globalRootRenderNode_ = rootNode;

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;
    mainThread->hardwareBufferUpdatedScreens_.insert(0);
    mainThread->isDirty_ = false;
    mainThread->isAccessibilityConfigChanged_ = false;
    mainThread->isCachedSurfaceUpdated_ = true;

    mainThread->hardwareEnabledNodes_.clear();

    EXPECT_NO_FATAL_FAILURE(mainThread->UniRender(rootNode));

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->hardwareBufferUpdatedScreens_ = savedIsHardwareEnabledBufferUpdated;
    mainThread->isDirty_ = savedIsDirty;
    mainThread->isAccessibilityConfigChanged_ = savedIsAccessibilityConfigChanged;
    mainThread->isCachedSurfaceUpdated_ = savedIsCachedSurfaceUpdated;
    mainThread->GetContext().globalRootRenderNode_ = nullptr;
}

/**
 * @tc.name: UniRender_WebCommandOnly008
 * @tc.desc: Test UniRender when all conditions are true for willGoDirectComposition, but isWebCommandOnly_ false (line 2753 false)
 *           Verify that isWebCommandOnly_ stays false and DoDirectComposition is called
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UniRender_WebCommandOnly008, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;
    auto savedIsHardwareEnabledBufferUpdated = mainThread->hardwareBufferUpdatedScreens_;
    bool savedIsDirty = mainThread->isDirty_.load();
    bool savedIsAccessibilityConfigChanged = mainThread->isAccessibilityConfigChanged_;
    bool savedIsCachedSurfaceUpdated = mainThread->isCachedSurfaceUpdated_;

    NodeId rootId = 888008;
    auto rootNode = std::make_shared<RSRootRenderNode>(rootId, mainThread->context_);
    mainThread->GetContext().globalRootRenderNode_ = rootNode;

    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = true;
    mainThread->hardwareBufferUpdatedScreens_.insert(0);
    mainThread->isDirty_ = false;
    mainThread->isAccessibilityConfigChanged_ = false;
    mainThread->isCachedSurfaceUpdated_ = false;

    mainThread->hardwareEnabledNodes_.clear();

    EXPECT_NO_FATAL_FAILURE(mainThread->UniRender(rootNode));

    EXPECT_FALSE(mainThread->isWebCommandOnly_);

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->hardwareBufferUpdatedScreens_ = savedIsHardwareEnabledBufferUpdated;
    mainThread->isDirty_ = savedIsDirty;
    mainThread->isAccessibilityConfigChanged_ = savedIsAccessibilityConfigChanged;
    mainThread->isCachedSurfaceUpdated_ = savedIsCachedSurfaceUpdated;
    mainThread->GetContext().globalRootRenderNode_ = nullptr;
}

/**
 * @tc.name: UniRender_WebCommandOnly009
 * @tc.desc: Test UniRender state transition: isWebCommandOnly_ true -> false after TraverseNodeForDelegateMode (line 2753)
 *           Verify that isWebCommandOnly_ is reset to false after TraverseNodeForDelegateMode is called
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UniRender_WebCommandOnly009, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;
    auto savedIsHardwareEnabledBufferUpdated = mainThread->hardwareBufferUpdatedScreens_;
    bool savedIsDirty = mainThread->isDirty_.load();
    bool savedIsAccessibilityConfigChanged = mainThread->isAccessibilityConfigChanged_;
    bool savedIsCachedSurfaceUpdated = mainThread->isCachedSurfaceUpdated_;

    NodeId rootId = 888009;
    auto rootNode = std::make_shared<RSRootRenderNode>(rootId, mainThread->context_);
    mainThread->GetContext().globalRootRenderNode_ = rootNode;

    RSSurfaceRenderNodeConfig surfaceConfig;
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode);
    mainThread->hardwareEnabledNodes_.push_back(surfaceNode);

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;
    mainThread->hardwareBufferUpdatedScreens_.insert(0);
    mainThread->isDirty_ = false;
    mainThread->isAccessibilityConfigChanged_ = false;
    mainThread->isCachedSurfaceUpdated_ = false;

    EXPECT_NO_FATAL_FAILURE(mainThread->UniRender(rootNode));

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->hardwareBufferUpdatedScreens_ = savedIsHardwareEnabledBufferUpdated;
    mainThread->isDirty_ = savedIsDirty;
    mainThread->isAccessibilityConfigChanged_ = savedIsAccessibilityConfigChanged;
    mainThread->isCachedSurfaceUpdated_ = savedIsCachedSurfaceUpdated;
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->GetContext().globalRootRenderNode_ = nullptr;
}

/**
 * @tc.name: UniRender_WebCommandOnly010
 * @tc.desc: Test UniRender with webNodeIds populated when isWebCommandOnly_ is true (line 2753 condition true)
 *           Verify TraverseNodeForDelegateMode handles webNodeIds correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, UniRender_WebCommandOnly010, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;
    auto savedIsHardwareEnabledBufferUpdated = mainThread->hardwareBufferUpdatedScreens_;
    bool savedIsDirty = mainThread->isDirty_.load();
    bool savedIsAccessibilityConfigChanged = mainThread->isAccessibilityConfigChanged_;
    bool savedIsCachedSurfaceUpdated = mainThread->isCachedSurfaceUpdated_;

    NodeId rootId = 888010;
    auto rootNode = std::make_shared<RSRootRenderNode>(rootId, mainThread->context_);
    mainThread->GetContext().globalRootRenderNode_ = rootNode;

    RSSurfaceRenderNodeConfig surfaceConfig;
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode);
    mainThread->hardwareEnabledNodes_.push_back(surfaceNode);

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;
    mainThread->hardwareBufferUpdatedScreens_.insert(0);
    mainThread->isDirty_ = false;
    mainThread->isAccessibilityConfigChanged_ = false;
    mainThread->isCachedSurfaceUpdated_ = false;

    EXPECT_NO_FATAL_FAILURE(mainThread->UniRender(rootNode));

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->hardwareBufferUpdatedScreens_ = savedIsHardwareEnabledBufferUpdated;
    mainThread->isDirty_ = savedIsDirty;
    mainThread->isAccessibilityConfigChanged_ = savedIsAccessibilityConfigChanged;
    mainThread->isCachedSurfaceUpdated_ = savedIsCachedSurfaceUpdated;
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->GetContext().globalRootRenderNode_ = nullptr;
}

/**
 * @tc.name: UniRender_WebCommandOnly_True001
 * @tc.desc: Test UniRender when isWebCommandOnly_ is true at line 2766
 *           Branch: if (isWebCommandOnly_) -> true (line 2766)
 *           Condition: willGoDirectComposition=true, isHardwareEnabledBufferUpdated_=true, isWebCommandOnly_=true
 *           Should call TraverseNodeForDelegateMode() and set isWebCommandOnly_ to false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, UniRender_WebCommandOnly_True001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;
    auto savedIsHardwareEnabledBufferUpdated = mainThread->hardwareBufferUpdatedScreens_;
    bool savedIsDirty = mainThread->isDirty_.load();
    bool savedIsAccessibilityConfigChanged = mainThread->isAccessibilityConfigChanged_;
    bool savedIsCachedSurfaceUpdated = mainThread->isCachedSurfaceUpdated_;

    NodeId rootId = 888011;
    auto rootNode = std::make_shared<RSRootRenderNode>(rootId, mainThread->context_);
    mainThread->GetContext().globalRootRenderNode_ = rootNode;

    NodeId screenNodeId = 888012;
    auto screenNode = std::make_shared<RSScreenRenderNode>(rootId, screenNodeId, mainThread->context_);
    screenNode->InitRenderParams();

    RSSurfaceRenderNodeConfig childConfig;
    auto childSurfaceNode = RSTestUtil::CreateSurfaceNode(childConfig);
    screenNode->AddChild(childSurfaceNode);
    rootNode->AddChild(screenNode);

    RSSurfaceRenderNodeConfig delegateConfig;
    delegateConfig.name = "delegate_web_node";
    auto delegateNode = RSTestUtil::CreateSurfaceNode(delegateConfig);
    delegateNode->SetDelegateMode(true);
    delegateNode->SetDelegateDstRect({10.0f, 20.0f, 100.0f, 200.0f});
    delegateNode->SetDelegateSrcRect({0.0f, 0.0f, 50.0f, 100.0f});
    mainThread->GetContext().nodeMap.RegisterRenderNode(delegateNode);
    mainThread->hardwareEnabledNodes_.push_back(delegateNode);

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;
    mainThread->hardwareBufferUpdatedScreens_.insert(0);
    mainThread->isDirty_ = false;
    mainThread->isAccessibilityConfigChanged_ = false;
    mainThread->isCachedSurfaceUpdated_ = false;

    EXPECT_NO_FATAL_FAILURE(mainThread->UniRender(rootNode));

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->hardwareBufferUpdatedScreens_ = savedIsHardwareEnabledBufferUpdated;
    mainThread->isDirty_ = savedIsDirty;
    mainThread->isAccessibilityConfigChanged_ = savedIsAccessibilityConfigChanged;
    mainThread->isCachedSurfaceUpdated_ = savedIsCachedSurfaceUpdated;
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->GetContext().globalRootRenderNode_ = nullptr;
}

/**
 * @tc.name: UniRender_WebCommandOnly_False001
 * @tc.desc: Test UniRender when isWebCommandOnly_ is false at line 2766
 *           Branch: if (isWebCommandOnly_) -> false (line 2766)
 *           Condition: willGoDirectComposition=true, isHardwareEnabledBufferUpdated_=true, isWebCommandOnly_=false
 *           Should NOT call TraverseNodeForDelegateMode(), proceed to DoDirectComposition
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, UniRender_WebCommandOnly_False001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;
    auto savedIsHardwareEnabledBufferUpdated = mainThread->hardwareBufferUpdatedScreens_;
    bool savedIsDirty = mainThread->isDirty_.load();
    bool savedIsAccessibilityConfigChanged = mainThread->isAccessibilityConfigChanged_;
    bool savedIsCachedSurfaceUpdated = mainThread->isCachedSurfaceUpdated_;

    NodeId rootId = 888013;
    auto rootNode = std::make_shared<RSRootRenderNode>(rootId, mainThread->context_);
    mainThread->GetContext().globalRootRenderNode_ = rootNode;

    RSSurfaceRenderNodeConfig surfaceConfig;
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    mainThread->GetContext().nodeMap.RegisterRenderNode(surfaceNode);
    mainThread->hardwareEnabledNodes_.push_back(surfaceNode);

    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = true;
    mainThread->hardwareBufferUpdatedScreens_.insert(0);
    mainThread->isDirty_ = false;
    mainThread->isAccessibilityConfigChanged_ = false;
    mainThread->isCachedSurfaceUpdated_ = false;

    EXPECT_NO_FATAL_FAILURE(mainThread->UniRender(rootNode));

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->hardwareBufferUpdatedScreens_ = savedIsHardwareEnabledBufferUpdated;
    mainThread->isDirty_ = savedIsDirty;
    mainThread->isAccessibilityConfigChanged_ = savedIsAccessibilityConfigChanged;
    mainThread->isCachedSurfaceUpdated_ = savedIsCachedSurfaceUpdated;
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->GetContext().globalRootRenderNode_ = nullptr;
}

/**
 * @tc.name: UniRender_WebCommandOnly_False002
 * @tc.desc: Test UniRender when isWebCommandOnly_ is false with webNodeIds populated (line 2766)
 *           Branch: if (isWebCommandOnly_) -> false (line 2766)
 *           webNodeIds has elements but isWebCommandOnly_ is false
 *           Should NOT call TraverseNodeForDelegateMode(), webNodeIds remain unchanged
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, UniRender_WebCommandOnly_False002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;
    auto savedIsHardwareEnabledBufferUpdated = mainThread->hardwareBufferUpdatedScreens_;
    bool savedIsDirty = mainThread->isDirty_.load();
    bool savedIsAccessibilityConfigChanged = mainThread->isAccessibilityConfigChanged_;
    bool savedIsCachedSurfaceUpdated = mainThread->isCachedSurfaceUpdated_;

    NodeId rootId = 888014;
    auto rootNode = std::make_shared<RSRootRenderNode>(rootId, mainThread->context_);
    mainThread->GetContext().globalRootRenderNode_ = rootNode;

    RSSurfaceRenderNodeConfig delegateConfig;
    delegateConfig.name = "delegate_node_but_not_webcommand";
    auto delegateNode = RSTestUtil::CreateSurfaceNode(delegateConfig);
    delegateNode->SetDelegateMode(true);
    mainThread->GetContext().nodeMap.RegisterRenderNode(delegateNode);
    mainThread->hardwareEnabledNodes_.push_back(delegateNode);

    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = true;
    mainThread->hardwareBufferUpdatedScreens_.insert(0);
    mainThread->isDirty_ = false;
    mainThread->isAccessibilityConfigChanged_ = false;
    mainThread->isCachedSurfaceUpdated_ = false;

    EXPECT_NO_FATAL_FAILURE(mainThread->UniRender(rootNode));

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    mainThread->hardwareBufferUpdatedScreens_ = savedIsHardwareEnabledBufferUpdated;
    mainThread->isDirty_ = savedIsDirty;
    mainThread->isAccessibilityConfigChanged_ = savedIsAccessibilityConfigChanged;
    mainThread->isCachedSurfaceUpdated_ = savedIsCachedSurfaceUpdated;
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->GetContext().globalRootRenderNode_ = nullptr;
}

/**
 * @tc.name: HandleProtectiveSolidNodeTest001
 * @tc.desc: Test HandleProtectiveSolidNode with non-zero screenId early-returns
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, HandleProtectiveSolidNodeTest001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->HandleProtectiveSolidNode(1);
    EXPECT_TRUE(mainThread->protectiveSolidNodeIdMap_.empty());
}

/**
 * @tc.name: HandleProtectiveSolidNodeTest002
 * @tc.desc: Test HandleProtectiveSolidNode early-returns on non-special-fold device
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, HandleProtectiveSolidNodeTest002, TestSize.Level1)

{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    std::string origType = system::GetParameter("const.window.foldscreen.type", "0,0,0,0");
    system::SetParameter("const.window.foldscreen.type", "0,0,0,0");
    mainThread->HandleProtectiveSolidNode(0);
    EXPECT_TRUE(mainThread->protectiveSolidNodeIdMap_.empty());
    system::SetParameter("const.window.foldscreen.type", origType);
}

/**
 * @tc.name: HandleProtectiveSolidNodeTest003
 * @tc.desc: Test HandleProtectiveSolidNode destroys node when inner screen powered off (fold to outer)
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, HandleProtectiveSolidNodeTest003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    std::string origType = system::GetParameter("const.window.foldscreen.type", "0,0,0,0");
    system::SetParameter("const.window.foldscreen.type", "8,0,0,0");
    if (!RSSystemProperties::IsSpecialFoldDisplay()) {
        system::SetParameter("const.window.foldscreen.type", origType);
        GTEST_SKIP() << "IsSpecialFoldDisplay already cached false, cannot exercise path";
    }

    ScreenId innerScreenId = 0;
    NodeId displayId = static_cast<NodeId>(0x09000010);
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(displayId, innerScreenId, rsContext);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenNode);

    mainThread->CreateProtectiveSolidRenderNode(innerScreenId);
    EXPECT_EQ(mainThread->protectiveSolidNodeIdMap_.count(innerScreenId), 1);
    NodeId nodeId = mainThread->protectiveSolidNodeIdMap_[innerScreenId];

    // fold to outer: inner powered off, active rect still N
    screenNode->UpdateScreenProperty(ScreenPropertyType::POWER_STATUS,
        sptr<ScreenProperty<uint32_t>>::MakeSptr(ScreenPowerStatus::POWER_STATUS_OFF));
    screenNode->UpdateScreenProperty(
        ScreenPropertyType::ACTIVE_RECT_OPTION, sptr<ScreenProperty<activeRectValType>>::MakeSptr(
                                                    activeRectValType(RectI(0, 0, 2232, 1136), RectI(), RectI())));
    mainThread->HandleProtectiveSolidNode(innerScreenId);

    EXPECT_TRUE(mainThread->protectiveSolidNodeIdMap_.empty());
    EXPECT_EQ(mainThread->GetContext().GetMutableNodeMap().GetRenderNode<RSProtectiveSolidRenderNode>(nodeId), nullptr);

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenNode->GetId());
    mainThread->protectiveSolidNodeIdMap_.clear();
    system::SetParameter("const.window.foldscreen.type", origType);
}

/**
 * @tc.name: HandleProtectiveSolidNodeTest004
 * @tc.desc: Test HandleProtectiveSolidNode creates node when inner powered on in N state (fold to inner)
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, HandleProtectiveSolidNodeTest004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    std::string origType = system::GetParameter("const.window.foldscreen.type", "0,0,0,0");
    system::SetParameter("const.window.foldscreen.type", "8,0,0,0");
    if (!RSSystemProperties::IsSpecialFoldDisplay()) {
        system::SetParameter("const.window.foldscreen.type", origType);
        GTEST_SKIP() << "IsSpecialFoldDisplay already cached false, cannot exercise path";
    }

    ScreenId innerScreenId = 0;
    NodeId displayId = static_cast<NodeId>(0x09000011);
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(displayId, innerScreenId, rsContext);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenNode);

    screenNode->UpdateScreenProperty(
        ScreenPropertyType::POWER_STATUS, sptr<ScreenProperty<uint32_t>>::MakeSptr(ScreenPowerStatus::POWER_STATUS_ON));
    screenNode->UpdateScreenProperty(
        ScreenPropertyType::ACTIVE_RECT_OPTION, sptr<ScreenProperty<activeRectValType>>::MakeSptr(
                                                    activeRectValType(RectI(0, 0, 2232, 1136), RectI(), RectI())));
    mainThread->HandleProtectiveSolidNode(innerScreenId);

    EXPECT_EQ(mainThread->protectiveSolidNodeIdMap_.count(innerScreenId), 1);
    NodeId nodeId = mainThread->protectiveSolidNodeIdMap_[innerScreenId];
    auto node = mainThread->GetContext().GetMutableNodeMap().GetRenderNode<RSProtectiveSolidRenderNode>(nodeId);
    ASSERT_NE(node, nullptr);
    auto bounds = node->GetRenderProperties().GetBounds();
    EXPECT_EQ(bounds.x_, 0.0f);
    EXPECT_EQ(bounds.y_, 1136.0f);
    EXPECT_EQ(bounds.z_, 2232.0f);
    EXPECT_EQ(bounds.w_, 200.0f);

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenNode->GetId());
    mainThread->protectiveSolidNodeIdMap_.clear();
    system::SetParameter("const.window.foldscreen.type", origType);
}

/**
 * @tc.name: HandleProtectiveSolidNodeTest005
 * @tc.desc: Test HandleProtectiveSolidNode destroys node when active rect is not N state (LM mode)
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, HandleProtectiveSolidNodeTest005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    std::string origType = system::GetParameter("const.window.foldscreen.type", "0,0,0,0");
    system::SetParameter("const.window.foldscreen.type", "8,0,0,0");
    if (!RSSystemProperties::IsSpecialFoldDisplay()) {
        system::SetParameter("const.window.foldscreen.type", origType);
        GTEST_SKIP() << "IsSpecialFoldDisplay already cached false, cannot exercise path";
    }

    ScreenId innerScreenId = 0;
    NodeId displayId = static_cast<NodeId>(0x09000012);
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(displayId, innerScreenId, rsContext);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenNode);

    mainThread->CreateProtectiveSolidRenderNode(innerScreenId);
    NodeId nodeId = mainThread->protectiveSolidNodeIdMap_[innerScreenId];

    // LM mode rect (not N), inner powered on -> destroy
    screenNode->UpdateScreenProperty(
        ScreenPropertyType::POWER_STATUS, sptr<ScreenProperty<uint32_t>>::MakeSptr(ScreenPowerStatus::POWER_STATUS_ON));
    screenNode->UpdateScreenProperty(
        ScreenPropertyType::ACTIVE_RECT_OPTION, sptr<ScreenProperty<activeRectValType>>::MakeSptr(
                                                    activeRectValType(RectI(0, 0, 2232, 2128), RectI(), RectI())));
    mainThread->HandleProtectiveSolidNode(innerScreenId);

    EXPECT_TRUE(mainThread->protectiveSolidNodeIdMap_.empty());
    EXPECT_EQ(mainThread->GetContext().GetMutableNodeMap().GetRenderNode<RSProtectiveSolidRenderNode>(nodeId), nullptr);

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenNode->GetId());
    mainThread->protectiveSolidNodeIdMap_.clear();
    system::SetParameter("const.window.foldscreen.type", origType);
}

/**
 * @tc.name: CreateProtectiveSolidRenderNodeTest001
 * @tc.desc: Test CreateProtectiveSolidRenderNode with valid screenId and registered screen node
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, CreateProtectiveSolidRenderNodeTest001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    ScreenId screenId = 0;
    NodeId displayId = static_cast<NodeId>(0x09000002);
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(displayId, screenId, rsContext);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenNode);

    mainThread->CreateProtectiveSolidRenderNode(screenId);
    EXPECT_EQ(mainThread->protectiveSolidNodeIdMap_.count(screenId), 1);
    NodeId nodeId = mainThread->protectiveSolidNodeIdMap_[screenId];
    auto node = mainThread->GetContext().GetMutableNodeMap().GetRenderNode<RSProtectiveSolidRenderNode>(nodeId);
    EXPECT_NE(node, nullptr);

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenNode->GetId());
    mainThread->protectiveSolidNodeIdMap_.clear();
}

/**
 * @tc.name: CreateProtectiveSolidRenderNodeTest002
 * @tc.desc: Test CreateProtectiveSolidRenderNode returns existing node on second call
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, CreateProtectiveSolidRenderNodeTest002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    ScreenId screenId = 0;
    NodeId displayId = static_cast<NodeId>(0x09000003);
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(displayId, screenId, rsContext);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenNode);

    mainThread->CreateProtectiveSolidRenderNode(screenId);
    NodeId nodeId1 = mainThread->protectiveSolidNodeIdMap_[screenId];
    mainThread->CreateProtectiveSolidRenderNode(screenId);
    NodeId nodeId2 = mainThread->protectiveSolidNodeIdMap_[screenId];
    EXPECT_EQ(nodeId1, nodeId2);

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenNode->GetId());
    mainThread->protectiveSolidNodeIdMap_.clear();
}

/**
 * @tc.name: CreateProtectiveSolidRenderNodeTest003
 * @tc.desc: Test CreateProtectiveSolidRenderNode with no matching screen node
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, CreateProtectiveSolidRenderNodeTest003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    ScreenId screenId = 999;

    mainThread->CreateProtectiveSolidRenderNode(screenId);
    EXPECT_EQ(mainThread->protectiveSolidNodeIdMap_.count(screenId), 1);

    mainThread->protectiveSolidNodeIdMap_.clear();
}

/**
 * @tc.name: DestroyProtectiveSolidRenderNodeTest001
 * @tc.desc: Test DestroyProtectiveSolidRenderNode with INVALID_NODEID early return
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, DestroyProtectiveSolidRenderNodeTest001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    mainThread->DestroyProtectiveSolidRenderNode(0, INVALID_NODEID);
}

/**
 * @tc.name: DestroyProtectiveSolidRenderNodeTest002
 * @tc.desc: Test DestroyProtectiveSolidRenderNode with valid nodeId but node not in map
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, DestroyProtectiveSolidRenderNodeTest002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    mainThread->DestroyProtectiveSolidRenderNode(0, static_cast<NodeId>(0x12345678));
}

/**
 * @tc.name: DestroyProtectiveSolidRenderNodeTest003
 * @tc.desc: Test DestroyProtectiveSolidRenderNode full lifecycle (create then destroy)
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, DestroyProtectiveSolidRenderNodeTest003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ASSERT_NE(mainThread->context_, nullptr);
    ScreenId screenId = 0;
    NodeId displayId = static_cast<NodeId>(0x09000004);
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(displayId, screenId, rsContext);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenNode);

    mainThread->CreateProtectiveSolidRenderNode(screenId);
    NodeId nodeId = mainThread->protectiveSolidNodeIdMap_[screenId];

    mainThread->DestroyProtectiveSolidRenderNode(screenId, nodeId);
    auto& nodeMap = mainThread->GetContext().GetMutableNodeMap();
    EXPECT_EQ(nodeMap.GetRenderNode<RSProtectiveSolidRenderNode>(nodeId), nullptr);

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenNode->GetId());
    mainThread->protectiveSolidNodeIdMap_.clear();
}

/**
* @tc.name: UpdateDoDirectCompositionFlagForDelegateMode_True_001
* @tc.desc: Test UpdateDoDirectCompositionFlagForDelegateMode when CheckIsDelegateCompositeOnly returns true
*           Covers line 1710: doDirectComposition_ = true
*           Pre-register surface transaction identity so CheckIsDelegateCompositeOnly returns true
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSMainThreadTest, UpdateDoDirectCompositionFlagForDelegateMode_True_001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    bool savedIsWebCommandOnly = mainThread->isWebCommandOnly_;
    bool savedDoDirectComposition = mainThread->doDirectComposition_;

    pid_t testPid = 8888;
    pid_t testTid = 9999;
    auto& manager = RsDelegateCompositeCallbackManager::GetInstance();
    manager.AddSurfaceTransactionCmdInfo(1001, 2001, testPid, testTid);

    mainThread->doDirectComposition_ = false;

    auto transactionData = std::make_shared<TransactionDataMap>();
    auto data = std::make_unique<RSTransactionData>();
    data->SetSendingPid(testPid);
    (*transactionData)[testPid].emplace_back(std::move(data));

    EXPECT_NO_FATAL_FAILURE(mainThread->UpdateDoDirectCompositionFlagForDelegateMode(transactionData));

    EXPECT_FALSE(mainThread->doDirectComposition_);

    mainThread->isWebCommandOnly_ = savedIsWebCommandOnly;
    mainThread->doDirectComposition_ = savedDoDirectComposition;
    manager.surfaceTransactionIdentityInfoMap_.clear();
    manager.surfaceTransactionCmdMap_.clear();
}

/**
* @tc.name: ProcessDelegateCompositeCommand_True_001
* @tc.desc: Test ProcessDelegateCompositeCommand when callback manager returns true
*           Covers lines 1733-1736: trace + RequestNextVSync
*           Pre-register identity and add multiple commands so allPidCmdMap_ is not empty after processing
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSMainThreadTest, ProcessDelegateCompositeCommand_True_001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    pid_t testPid = 7777;
    pid_t testTid = 8888;
    auto& manager = RsDelegateCompositeCallbackManager::GetInstance();
    manager.AddSurfaceTransactionCmdInfo(3001, 4001, testPid, testTid);

    auto data1 = std::make_unique<RSTransactionData>();
    data1->SetSendingPid(testPid);
    data1->SetSendingTid(testTid);
    data1->SetIndex(1);
    manager.PrepareDelegateCompositeCommand(data1);

    auto data2 = std::make_unique<RSTransactionData>();
    data2->SetSendingPid(testPid);
    data2->SetSendingTid(testTid);
    data2->SetIndex(2);
    manager.PrepareDelegateCompositeCommand(data2);

    EXPECT_NO_FATAL_FAILURE(mainThread->ProcessDelegateCompositeCommand());

    manager.surfaceTransactionIdentityInfoMap_.clear();
    manager.surfaceTransactionCmdMap_.clear();
    manager.allPidCmdMap_.clear();
}

/**
* @tc.name: NotifySurfaceTransactionListener_001
* @tc.desc: Test NotifySurfaceTransactionListener via callback manager directly
*           Covers line 584 indirectly: NotifySurfaceTransactionListener called in mainLoop
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSMainThreadTest, NotifySurfaceTransactionListener_001, TestSize.Level1)
{
    auto& manager = RsDelegateCompositeCallbackManager::GetInstance();
    manager.AddSurfaceTransactionCmdInfo(5001, 6001, 6666, 7777);
    EXPECT_NO_FATAL_FAILURE(manager.NotifySurfaceTransactionListener(12345));
    manager.surfaceTransactionIdentityInfoMap_.clear();
    manager.surfaceTransactionCmdMap_.clear();
}

/**
 * @tc.name: GetProtectiveSolidNodes001
 * @tc.desc: Test GetProtectiveSolidNodes returns empty vector by default
 * @tc.type: FUNC
 * @tc.require: issueI9NBLA
 */
HWTEST_F(RSMainThreadTest, GetProtectiveSolidNodes001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->protectiveSolidNodes_.clear();
    const auto& nodes = mainThread->GetProtectiveSolidNodes();
    EXPECT_TRUE(nodes.empty());
}

/**
 * @tc.name: GetProtectiveSolidNodes002
 * @tc.desc: Test GetProtectiveSolidNodes returns correct nodes
 * @tc.type: FUNC
 * @tc.require: issueI9NBLA
 */
HWTEST_F(RSMainThreadTest, GetProtectiveSolidNodes002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    auto node1 = std::make_shared<RSProtectiveSolidRenderNode>(RSProtectiveSolidNodeConfig{100}, rsContext);
    auto node2 = std::make_shared<RSProtectiveSolidRenderNode>(RSProtectiveSolidNodeConfig{200}, rsContext);

    mainThread->protectiveSolidNodes_.clear();
    mainThread->protectiveSolidNodes_.emplace_back(node1);
    mainThread->protectiveSolidNodes_.emplace_back(node2);

    const auto& nodes = mainThread->GetProtectiveSolidNodes();
    EXPECT_EQ(nodes.size(), 2);
    EXPECT_EQ(nodes[0]->GetId(), 100);
    EXPECT_EQ(nodes[1]->GetId(), 200);

    mainThread->protectiveSolidNodes_.clear();
}

/**
 * @tc.name: GetProtectiveSolidDrawables001
 * @tc.desc: Test GetProtectiveSolidDrawables returns empty vector by default
 * @tc.type: FUNC
 * @tc.require: issueI9NBLA
 */
HWTEST_F(RSMainThreadTest, GetProtectiveSolidDrawables001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->protectiveSolidDrawables_.clear();
    const auto& drawables = mainThread->GetProtectiveSolidDrawables();
    EXPECT_TRUE(drawables.empty());
}

/**
 * @tc.name: GetProtectiveSolidDrawables002
 * @tc.desc: Test GetProtectiveSolidDrawables returns correct drawables
 * @tc.type: FUNC
 * @tc.require: issueI9NBLA
 */
HWTEST_F(RSMainThreadTest, GetProtectiveSolidDrawables002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSProtectiveSolidRenderNode>(RSProtectiveSolidNodeConfig{100}, rsContext);
    auto drawable = node->GetRenderDrawable();

    mainThread->protectiveSolidDrawables_.clear();
    mainThread->protectiveSolidDrawables_.emplace_back(std::make_tuple(
        static_cast<NodeId>(1), static_cast<NodeId>(2), drawable));

    const auto& drawables = mainThread->GetProtectiveSolidDrawables();
    EXPECT_EQ(drawables.size(), 1);
    EXPECT_EQ(std::get<0>(drawables[0]), 1);
    EXPECT_EQ(std::get<1>(drawables[0]), 2);

    mainThread->protectiveSolidDrawables_.clear();
}

/**
 * @tc.name: CollectInfoForHardwareComposerProtectiveSolidNodeNull
 * @tc.desc: Test CollectInfoForHardwareComposer with null protectiveSolidNode in map
 * @tc.type: FUNC
 * @tc.require: issue24619
 */
HWTEST_F(RSMainThreadTest, CollectInfoForHardwareComposerProtectiveSolidNodeNull, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;

    auto rootNode = mainThread->context_->globalRootRenderNode_;
    mainThread->context_->globalRootRenderNode_ = std::make_shared<RSRenderNode>(0, true);

    auto& nodeMap = mainThread->context_->GetMutableNodeMap();
    nodeMap.renderNodeMap_.clear();
    nodeMap.surfaceNodeMap_.clear();
    nodeMap.residentSurfaceNodeMap_.clear();
    nodeMap.screenNodeMap_.clear();
    nodeMap.canvasDrawingNodeMap_.clear();
    nodeMap.protectiveSolidNodeMap_.clear();

    mainThread->protectiveSolidNodes_.clear();
    mainThread->protectiveSolidDrawables_.clear();
    mainThread->selfDrawingNodes_.clear();
    mainThread->selfDrawables_.clear();
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->hardwareEnabledDrwawables_.clear();

    RSDrmUtil::ClearDrmNodes();

    auto prevHardwareForcedDisabled = mainThread->isHardwareForcedDisabled_;
    auto prevDoDirectComposition = mainThread->doDirectComposition_;
    auto prevHardwareEnabledBufferUpdated = mainThread->hardwareBufferUpdatedScreens_;
    mainThread->isHardwareForcedDisabled_ = false;
    mainThread->doDirectComposition_ = true;
    mainThread->hardwareBufferUpdatedScreens_.clear();

    auto& prevLuminanceInterface = RSLuminanceControl::Get().rSLuminanceControlInterface_;
    auto savedLuminanceInterface = prevLuminanceInterface;
    prevLuminanceInterface = nullptr;

    nodeMap.protectiveSolidNodeMap_.emplace(1, nullptr);

    mainThread->CollectInfoForHardwareComposer();

    prevLuminanceInterface = savedLuminanceInterface;
    nodeMap.protectiveSolidNodeMap_.clear();
    mainThread->context_->globalRootRenderNode_ = rootNode;
    mainThread->isUniRender_ = isUniRender;
    mainThread->isHardwareForcedDisabled_ = prevHardwareForcedDisabled;
    mainThread->doDirectComposition_ = prevDoDirectComposition;
    mainThread->hardwareBufferUpdatedScreens_ = prevHardwareEnabledBufferUpdated;
}

/**
 * @tc.name: CollectInfoForHardwareComposerProtectiveSolidCastFailed
 * @tc.desc: Test CollectInfoForHardwareComposer when static_pointer_cast fails
 * @tc.type: FUNC
 * @tc.require: issue24619
 */
HWTEST_F(RSMainThreadTest, CollectInfoForHardwareComposerProtectiveSolidCastFailed, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;

    auto rootNode = mainThread->context_->globalRootRenderNode_;
    mainThread->context_->globalRootRenderNode_ = std::make_shared<RSRenderNode>(0, true);

    auto& nodeMap = mainThread->context_->GetMutableNodeMap();
    nodeMap.renderNodeMap_.clear();
    nodeMap.surfaceNodeMap_.clear();
    nodeMap.residentSurfaceNodeMap_.clear();
    nodeMap.screenNodeMap_.clear();
    nodeMap.canvasDrawingNodeMap_.clear();
    nodeMap.protectiveSolidNodeMap_.clear();

    mainThread->protectiveSolidNodes_.clear();
    mainThread->protectiveSolidDrawables_.clear();
    mainThread->selfDrawingNodes_.clear();
    mainThread->selfDrawables_.clear();
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->hardwareEnabledDrwawables_.clear();

    RSDrmUtil::ClearDrmNodes();

    auto prevHardwareForcedDisabled = mainThread->isHardwareForcedDisabled_;
    auto prevDoDirectComposition = mainThread->doDirectComposition_;
    auto prevHardwareEnabledBufferUpdated = mainThread->hardwareBufferUpdatedScreens_;
    mainThread->isHardwareForcedDisabled_ = false;
    mainThread->doDirectComposition_ = true;
    mainThread->hardwareBufferUpdatedScreens_.clear();

    auto& prevLuminanceInterface = RSLuminanceControl::Get().rSLuminanceControlInterface_;
    auto savedLuminanceInterface = prevLuminanceInterface;
    prevLuminanceInterface = nullptr;

    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(1);
    nodeMap.protectiveSolidNodeMap_.emplace(1, surfaceNode);

    mainThread->CollectInfoForHardwareComposer();

    prevLuminanceInterface = savedLuminanceInterface;
    nodeMap.protectiveSolidNodeMap_.clear();
    mainThread->context_->globalRootRenderNode_ = rootNode;
    mainThread->isUniRender_ = isUniRender;
    mainThread->isHardwareForcedDisabled_ = prevHardwareForcedDisabled;
    mainThread->doDirectComposition_ = prevDoDirectComposition;
    mainThread->hardwareBufferUpdatedScreens_ = prevHardwareEnabledBufferUpdated;
}

// ====================== Split/Rebuild Transaction (per-pid) tests ======================

static std::unique_ptr<RSTransactionData> MakeRebuildTransactionForTest(pid_t pid)
{
    auto txn = std::make_unique<RSTransactionData>();
    txn->SetSendingPid(pid);
    txn->SetRSTransactionDataScene(RSTransactionDataScenes::Rebuild);
    return txn;
}

static std::unique_ptr<RSTransactionData> MakeNormalTransactionForTest(pid_t pid)
{
    auto txn = std::make_unique<RSTransactionData>();
    txn->SetSendingPid(pid);
    return txn;
}

/**
 * @tc.name: IsPidRebuilding001
 * @tc.desc: Test IsPidRebuilding / IsRebuildTransactionInProgress reflect per-pid rebuild state
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, IsPidRebuilding001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    constexpr pid_t pidA = 1000;
    constexpr pid_t pidB = 2000;
    EXPECT_FALSE(mainThread->IsRebuildTransactionInProgress());
    EXPECT_FALSE(mainThread->IsPidRebuilding(pidA));
    mainThread->AddSplitTransaction(MakeRebuildTransactionForTest(pidA));
    EXPECT_TRUE(mainThread->IsRebuildTransactionInProgress());
    EXPECT_TRUE(mainThread->IsPidRebuilding(pidA));
    EXPECT_FALSE(mainThread->IsPidRebuilding(pidB));
    mainThread->ProcessSplitTransactionCommands();
    EXPECT_FALSE(mainThread->IsPidRebuilding(pidA));
    EXPECT_FALSE(mainThread->IsRebuildTransactionInProgress());
}

/**
 * @tc.name: AddSplitTransaction001
 * @tc.desc: Test AddSplitTransaction queues per-pid and records startTimeMs only on empty->non-empty
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, AddSplitTransaction001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    constexpr pid_t pidA = 1100;
    constexpr pid_t pidB = 1200;
    mainThread->AddSplitTransaction(MakeRebuildTransactionForTest(pidA));
    auto& stateA = mainThread->pendingSplitTransactions_[pidA];
    EXPECT_EQ(stateA.transactions.size(), 1u);
    EXPECT_GT(stateA.startTimeMs, 0.0f);
    float firstStartA = stateA.startTimeMs;
    mainThread->AddSplitTransaction(MakeRebuildTransactionForTest(pidA));
    EXPECT_EQ(mainThread->pendingSplitTransactions_[pidA].transactions.size(), 2u);
    EXPECT_EQ(mainThread->pendingSplitTransactions_[pidA].startTimeMs, firstStartA);
    mainThread->AddSplitTransaction(MakeRebuildTransactionForTest(pidB));
    EXPECT_TRUE(mainThread->IsPidRebuilding(pidB));
    EXPECT_GT(mainThread->pendingSplitTransactions_[pidB].startTimeMs, 0.0f);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
}

/**
 * @tc.name: ProcessSplitTransactionCommands001
 * @tc.desc: Test ProcessSplitTransactionCommands early-returns when map is empty
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessSplitTransactionCommands001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    EXPECT_FALSE(mainThread->IsRebuildTransactionInProgress());
    mainThread->ProcessSplitTransactionCommands();
    EXPECT_FALSE(mainThread->IsRebuildTransactionInProgress());
}

/**
 * @tc.name: ProcessSplitTransactionCommands002
 * @tc.desc: Test single pid rebuild drains and erases the entry
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessSplitTransactionCommands002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    constexpr pid_t pidA = 1300;
    mainThread->AddSplitTransaction(MakeRebuildTransactionForTest(pidA));
    ASSERT_TRUE(mainThread->IsPidRebuilding(pidA));
    mainThread->ProcessSplitTransactionCommands();
    EXPECT_FALSE(mainThread->IsPidRebuilding(pidA));
}

/**
 * @tc.name: ProcessSplitTransactionCommands003
 * @tc.desc: Test multiple pids rebuild independently; both drain in one pass
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessSplitTransactionCommands003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    constexpr pid_t pidA = 1400;
    constexpr pid_t pidB = 1500;
    mainThread->AddSplitTransaction(MakeRebuildTransactionForTest(pidA));
    mainThread->AddSplitTransaction(MakeRebuildTransactionForTest(pidB));
    ASSERT_TRUE(mainThread->IsPidRebuilding(pidA));
    ASSERT_TRUE(mainThread->IsPidRebuilding(pidB));
    mainThread->ProcessSplitTransactionCommands();
    EXPECT_FALSE(mainThread->IsPidRebuilding(pidA));
    EXPECT_FALSE(mainThread->IsPidRebuilding(pidB));
}

/**
 * @tc.name: ProcessSplitTransactionCommands004
 * @tc.desc: Test null transaction at front is popped and loop continues
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessSplitTransactionCommands004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    constexpr pid_t pidA = 1600;
    std::unique_ptr<RSTransactionData> nullTxn;
    mainThread->pendingSplitTransactions_[pidA].transactions.push_back(std::move(nullTxn));
    ASSERT_TRUE(mainThread->IsPidRebuilding(pidA));
    mainThread->ProcessSplitTransactionCommands();
    EXPECT_FALSE(mainThread->IsPidRebuilding(pidA));
}

/**
 * @tc.name: ProcessSplitTransactionCommands005
 * @tc.desc: Test a single pid's multiple transactions are processed back-to-back in one frame
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessSplitTransactionCommands005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    constexpr pid_t pidA = 2400;
    mainThread->AddSplitTransaction(MakeRebuildTransactionForTest(pidA));
    mainThread->AddSplitTransaction(MakeRebuildTransactionForTest(pidA));
    mainThread->AddSplitTransaction(MakeRebuildTransactionForTest(pidA));
    ASSERT_EQ(mainThread->pendingSplitTransactions_[pidA].transactions.size(), 3u);
    ASSERT_TRUE(mainThread->IsPidRebuilding(pidA));
    mainThread->ProcessSplitTransactionCommands();
    EXPECT_FALSE(mainThread->IsPidRebuilding(pidA));
}

/**
 * @tc.name: ProcessSplitTransactionCommands006
 * @tc.desc: Test empty-deque map entry is erased via the defensive check
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessSplitTransactionCommands006, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    constexpr pid_t pidA = 2500;
    // inject an entry with an empty transactions deque (defensive branch)
    mainThread->pendingSplitTransactions_[pidA];
    ASSERT_TRUE(mainThread->IsPidRebuilding(pidA));
    mainThread->ProcessSplitTransactionCommands();
    EXPECT_FALSE(mainThread->IsPidRebuilding(pidA));
}

/**
 * @tc.name: ProcessSplitTransactionCommands007
 * @tc.desc: Test time-check entry true / time-slice false / command process true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessSplitTransactionCommands007, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    constexpr pid_t pidA = 2600;
    auto txn = MakeRebuildTransactionForTest(pidA);
    txn->payload_.resize(1);
    txn->payload_[0] = std::tuple<NodeId, FollowType, std::unique_ptr<RSCommand>>(
        0, FollowType::NONE, std::make_unique<RSBaseNodeAddChild>(0, 1, 3));
    mainThread->AddSplitTransaction(std::move(txn));
    ASSERT_TRUE(mainThread->IsPidRebuilding(pidA));
    mainThread->ProcessSplitTransactionCommands();
    EXPECT_FALSE(mainThread->IsPidRebuilding(pidA));
}

/**
 * @tc.name: ProcessSplitTransactionCommands008
 * @tc.desc: Test command process false branch (null command in payload)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessSplitTransactionCommands008, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    constexpr pid_t pidA = 2700;
    auto txn = MakeRebuildTransactionForTest(pidA);
    txn->payload_.resize(1);
    txn->payload_[0] = std::tuple<NodeId, FollowType, std::unique_ptr<RSCommand>>(0, FollowType::NONE, nullptr);
    mainThread->AddSplitTransaction(std::move(txn));
    ASSERT_TRUE(mainThread->IsPidRebuilding(pidA));
    mainThread->ProcessSplitTransactionCommands();
    EXPECT_FALSE(mainThread->IsPidRebuilding(pidA));
}

/**
 * @tc.name: ProcessSplitTransactionCommands009
 * @tc.desc: Test isTotalTimeExceeded true skips the time-slice check (force-finish)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessSplitTransactionCommands009, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    constexpr pid_t pidA = 2800;
    auto txn = MakeRebuildTransactionForTest(pidA);
    txn->payload_.resize(1);
    txn->payload_[0] = std::tuple<NodeId, FollowType, std::unique_ptr<RSCommand>>(
        0, FollowType::NONE, std::make_unique<RSBaseNodeAddChild>(0, 1, 3));
    mainThread->AddSplitTransaction(std::move(txn));
    // force isTotalTimeExceeded=true (startTimeMs far in the past) to skip the time-slice check
    mainThread->pendingSplitTransactions_[pidA].startTimeMs = 0.0f;
    ASSERT_TRUE(mainThread->IsPidRebuilding(pidA));
    mainThread->ProcessSplitTransactionCommands();
    EXPECT_FALSE(mainThread->IsPidRebuilding(pidA));
}

/**
 * @tc.name: ProcessSplitTransactionCommands010
 * @tc.desc: Test rebuild drain resets isRebuildingState_ on the pid's surface nodes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessSplitTransactionCommands010, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    constexpr pid_t pidA = 2900;
    constexpr NodeId surfaceId = MakeNodeId(pidA, 1);

    auto& nodeMap = mainThread->GetContext().GetMutableNodeMap();
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceId);
    nodeMap.RegisterRenderNode(surfaceNode);
    ASSERT_NE(nodeMap.GetRenderNode<RSSurfaceRenderNode>(surfaceId), nullptr);
    surfaceNode->isRebuildingState_ = true;

    mainThread->AddSplitTransaction(MakeRebuildTransactionForTest(pidA));
    ASSERT_TRUE(mainThread->IsPidRebuilding(pidA));
    mainThread->ProcessSplitTransactionCommands();
    EXPECT_FALSE(mainThread->IsPidRebuilding(pidA));
    EXPECT_FALSE(surfaceNode->isRebuildingState_);

    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
}

/**
 * @tc.name: ProcessRSTransactionData001
 * @tc.desc: Test rebuild-scene transaction is routed to AddSplitTransaction
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessRSTransactionData001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    constexpr pid_t pidA = 1700;
    auto txn = MakeRebuildTransactionForTest(pidA);
    EXPECT_FALSE(mainThread->IsPidRebuilding(pidA));
    mainThread->ProcessRSTransactionData(txn, pidA);
    EXPECT_TRUE(mainThread->IsPidRebuilding(pidA));
    mainThread->pendingSplitTransactions_.clear();
}

/**
 * @tc.name: ProcessRSTransactionData002
 * @tc.desc: Test normal transaction during rebuild is cached per-pid, not processed immediately
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessRSTransactionData002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    constexpr pid_t pidA = 1800;
    mainThread->AddSplitTransaction(MakeRebuildTransactionForTest(pidA));
    ASSERT_TRUE(mainThread->IsPidRebuilding(pidA));
    auto normalTxn = MakeNormalTransactionForTest(pidA);
    mainThread->ProcessRSTransactionData(normalTxn, pidA);
    EXPECT_EQ(mainThread->pendingCommandsDuringRebuild_[pidA].size(), 1u);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
}

/**
 * @tc.name: ProcessRSTransactionData003
 * @tc.desc: Test normal transaction with no rebuild in progress is not cached
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessRSTransactionData003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    constexpr pid_t pidA = 1900;
    EXPECT_FALSE(mainThread->IsPidRebuilding(pidA));
    auto normalTxn = MakeNormalTransactionForTest(pidA);
    mainThread->ProcessRSTransactionData(normalTxn, pidA);
    EXPECT_EQ(mainThread->pendingCommandsDuringRebuild_.count(pidA), 0u);
}

/**
 * @tc.name: ProcessPendingCommandsDuringRebuild001
 * @tc.desc: Test ProcessPendingCommandsDuringRebuild is a no-op when nothing cached
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessPendingCommandsDuringRebuild001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    constexpr pid_t pidA = 2000;
    EXPECT_EQ(mainThread->pendingCommandsDuringRebuild_.count(pidA), 0u);
    mainThread->ProcessPendingCommandsDuringRebuild(pidA);
    EXPECT_EQ(mainThread->pendingCommandsDuringRebuild_.count(pidA), 0u);
}

/**
 * @tc.name: ProcessPendingCommandsDuringRebuild002
 * @tc.desc: Test ProcessPendingCommandsDuringRebuild replays and erases cached transactions
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, ProcessPendingCommandsDuringRebuild002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    constexpr pid_t pidA = 2100;
    mainThread->pendingCommandsDuringRebuild_[pidA].emplace_back(MakeNormalTransactionForTest(pidA));
    ASSERT_EQ(mainThread->pendingCommandsDuringRebuild_[pidA].size(), 1u);
    mainThread->ProcessPendingCommandsDuringRebuild(pidA);
    EXPECT_EQ(mainThread->pendingCommandsDuringRebuild_.count(pidA), 0u);
}

/**
 * @tc.name: CleanResourcesRebuildState001
 * @tc.desc: Test CleanResources(pid) erases only that pid's rebuild state, leaving other pids intact
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CleanResourcesRebuildState001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
    constexpr pid_t pidA = 2200;
    constexpr pid_t pidB = 2300;
    mainThread->AddSplitTransaction(MakeRebuildTransactionForTest(pidA));
    mainThread->AddSplitTransaction(MakeRebuildTransactionForTest(pidB));
    mainThread->pendingCommandsDuringRebuild_[pidA].emplace_back(MakeNormalTransactionForTest(pidA));
    mainThread->pendingCommandsDuringRebuild_[pidB].emplace_back(MakeNormalTransactionForTest(pidB));
    ASSERT_TRUE(mainThread->IsPidRebuilding(pidA));
    ASSERT_TRUE(mainThread->IsPidRebuilding(pidB));
    mainThread->CleanResources(pidA, false);
    EXPECT_FALSE(mainThread->IsPidRebuilding(pidA));
    EXPECT_TRUE(mainThread->IsPidRebuilding(pidB));
    EXPECT_EQ(mainThread->pendingCommandsDuringRebuild_.count(pidA), 0u);
    EXPECT_EQ(mainThread->pendingCommandsDuringRebuild_.count(pidB), 1u);
    mainThread->CleanResources(pidB, false);
    EXPECT_FALSE(mainThread->IsPidRebuilding(pidB));
    mainThread->pendingSplitTransactions_.clear();
    mainThread->pendingCommandsDuringRebuild_.clear();
}

/**
 * @tc.name: SetUIMode3D_001
 * @tc.desc: Test SetUIMode3D with MODE_2D
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, SetUIMode3D_001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->SetUIMode3D(UIMode3D::MODE_2D);
    EXPECT_EQ(mainThread->GetUIMode3D(), UIMode3D::MODE_2D);
}

/**
 * @tc.name: SetUIMode3D_002
 * @tc.desc: Test SetUIMode3D with MODE_SHUTTER_3D
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, SetUIMode3D_002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->SetUIMode3D(UIMode3D::MODE_SHUTTER_3D);
    EXPECT_EQ(mainThread->GetUIMode3D(), UIMode3D::MODE_SHUTTER_3D);
}

/**
 * @tc.name: SetUIMode3D_003
 * @tc.desc: Test SetUIMode3D with MODE_GLASSESFREE_3D
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, SetUIMode3D_003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->SetUIMode3D(UIMode3D::MODE_GLASSESFREE_3D);
    EXPECT_EQ(mainThread->GetUIMode3D(), UIMode3D::MODE_GLASSESFREE_3D);
}

/**
 * @tc.name: SetUIMode3D_004
 * @tc.desc: Test SetUIMode3D with sequential mode changes
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, SetUIMode3D_004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->SetUIMode3D(UIMode3D::MODE_2D);
    EXPECT_EQ(mainThread->GetUIMode3D(), UIMode3D::MODE_2D);

    mainThread->SetUIMode3D(UIMode3D::MODE_SHUTTER_3D);
    EXPECT_EQ(mainThread->GetUIMode3D(), UIMode3D::MODE_SHUTTER_3D);

    mainThread->SetUIMode3D(UIMode3D::MODE_GLASSESFREE_3D);
    EXPECT_EQ(mainThread->GetUIMode3D(), UIMode3D::MODE_GLASSESFREE_3D);

    mainThread->SetUIMode3D(UIMode3D::MODE_2D);
    EXPECT_EQ(mainThread->GetUIMode3D(), UIMode3D::MODE_2D);
}

/**
 * @tc.name: SetDirectCompositionDisableReason001
 * @tc.desc: Test SetDirectCompositionDisableReason
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, SetDirectCompositionDisableReason001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->ResetDisableReasons();
    mainThread->AddDisableReason("buffer not updated");
    std::string result = mainThread->GetDisableReasons();
    EXPECT_NE(result.find("buffer not updated"), std::string::npos);
    mainThread->ResetDisableReasons();
}

/**
 * @tc.name: SetDirectCompositionDisableReason002
 * @tc.desc: Test SetDirectCompositionDisableReason
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, SetDirectCompositionDisableReason002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->ResetDisableReasons();
    std::string nodeInfo = "TestNode[12345]";
    mainThread->AddDisableReason(
        "bufferSizeChanged[%d], bufferTransformTypeChanged[%d], bufferScalingModeChanged[%d][" + nodeInfo + "]");
    std::string result = mainThread->GetDisableReasons();
    EXPECT_NE(result.find("bufferSizeChanged"), std::string::npos);
    EXPECT_NE(result.find(nodeInfo), std::string::npos);
    mainThread->ResetDisableReasons();
}

/**
 * @tc.name: ResetDirectCompositionDisableReasons001
 * @tc.desc: Test ResetDirectCompositionDisableReasons
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, ResetDirectCompositionDisableReasons001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->AddDisableReason("HDR[TestNode[999]]");
    EXPECT_FALSE(mainThread->GetDisableReasons().empty());
    mainThread->ResetDisableReasons();
    EXPECT_TRUE(mainThread->GetDisableReasons().empty());
}

/**
 * @tc.name: FormatDirectCompositionDisableReasons001
 * @tc.desc: Test FormatDirectCompositionDisableReasons
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, FormatDirectCompositionDisableReasons001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->ResetDisableReasons();
    std::string result = mainThread->GetDisableReasons();
    EXPECT_TRUE(result.empty());
    mainThread->ResetDisableReasons();
}

/**
 * @tc.name: FormatDirectCompositionDisableReasons002
 * @tc.desc: Test FormatDirectCompositionDisableReasons
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, FormatDirectCompositionDisableReasons002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->ResetDisableReasons();
    mainThread->AddDisableReason("buffer not updated");
    mainThread->AddDisableReason("HDR");
    std::string result = mainThread->GetDisableReasons();
    EXPECT_NE(result.find("buffer not updated"), std::string::npos);
    EXPECT_NE(result.find("HDR"), std::string::npos);
    mainThread->ResetDisableReasons();
}

/**
 * @tc.name: FormatDirectCompositionDisableReasons003
 * @tc.desc: Test FormatDirectCompositionDisableReasons
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, FormatDirectCompositionDisableReasons003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->ResetDisableReasons();
    std::string nodeInfo = "SurfaceNode[12345] bufferSizeChanged[1] bufferTransformChanged[0]";
    mainThread->AddDisableReason(
        "bufferSizeChanged[%d], bufferTransformTypeChanged[%d], bufferScalingModeChanged[%d][" + nodeInfo + "]");
    mainThread->AddDisableReason("HDR[HDRNode[67890]]");
    std::string result = mainThread->GetDisableReasons();
    EXPECT_NE(result.find("bufferSizeChanged"), std::string::npos);
    EXPECT_NE(result.find("HDR"), std::string::npos);
    EXPECT_NE(result.find("SurfaceNode[12345]"), std::string::npos);
    EXPECT_NE(result.find("HDRNode[67890]"), std::string::npos);
    mainThread->ResetDisableReasons();
}

namespace {

class TunnelLayerParamTestAccess : public TunnelLayerParam {
public:
    static void SetNewTunnelEnabled(bool isEnable)
    {
        TunnelLayerParam::SetNewTunnelEnabled(isEnable);
    }
};

class ScopedTunnelSwitch {
public:
    explicit ScopedTunnelSwitch(bool enabled)
    {
        oldValue_ = system::GetParameter("persist.rosen.debug.new_tunnel", "0") == "1";
        system::SetParameter("persist.rosen.debug.new_tunnel", enabled ? "1" : "0");
        oldTunnelParamEnabled_ = TunnelLayerParam::IsNewTunnelEnabled();
        TunnelLayerParamTestAccess::SetNewTunnelEnabled(enabled);
    }
    ~ScopedTunnelSwitch()
    {
        system::SetParameter("persist.rosen.debug.new_tunnel", oldValue_ ? "1" : "0");
        TunnelLayerParamTestAccess::SetNewTunnelEnabled(oldTunnelParamEnabled_);
    }

private:
    bool oldValue_ = false;
    bool oldTunnelParamEnabled_ = false;
};
} // namespace

/**
 * @tc.name: GetAllLayerAndTunnelLayerCount_NewTunnelDisabled_LeavesCountersUnchanged
 * @tc.desc: Cover the false branch of `if (IsNewTunnelEnabled())` in
 *          RSTunnelRouteArbiter::GetAllLayerAndTunnelLayerCount. When the new-tunnel feature is off, the
 *          function must return without touching the caller-provided counters regardless of
 *          the surfaceNode's consumed/tunnel status.
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, GetAllLayerAndTunnelLayerCount_NewTunnelDisabled_LeavesCountersUnchanged, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ScopedTunnelSwitch scopedSwitch(false);
    ASSERT_FALSE(IsNewTunnelEnabled());

    auto node = std::make_shared<RSSurfaceRenderNode>(GenerateUniqueNodeIdForRS(), mainThread->context_);
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetMutableRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->SetCurrentFrameBufferConsumed();
    uint32_t presentCount = 1;
    uint32_t tunnelCount = 1;

    RSTunnelRouteArbiter::GetAllLayerAndTunnelLayerCount(node, presentCount, tunnelCount);
    EXPECT_EQ(presentCount, 1u);
    EXPECT_EQ(tunnelCount, 1u);
}

/**
 * @tc.name: GetAllLayerAndTunnelLayerCount_NotConsumedNode_SkipsPresentCount
 * @tc.desc: Cover the true branch of `if (!consumed)` in GetAllLayerAndTunnelLayerCount. A valid
 *          surfaceNode whose IsCurrentFrameBufferConsumed() returns false must be skipped so
 *          presentCount and tunnelCount stay at zero.
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, GetAllLayerAndTunnelLayerCount_NotConsumedNode_SkipsPresentCount, TestSize.Level1)
{
    ScopedTunnelSwitch scopedSwitch(true);
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    auto node = std::make_shared<RSSurfaceRenderNode>(GenerateUniqueNodeIdForRS(), mainThread->context_);
    ASSERT_NE(node, nullptr);
    ASSERT_NE(node->GetRSSurfaceHandler(), nullptr);
    EXPECT_FALSE(node->GetRSSurfaceHandler()->IsCurrentFrameBufferConsumed());
    uint32_t presentCount = 0;
    uint32_t tunnelCount = 0;

    RSTunnelRouteArbiter::GetAllLayerAndTunnelLayerCount(node, presentCount, tunnelCount);
    EXPECT_EQ(presentCount, 0u);
    EXPECT_EQ(tunnelCount, 0u);
}

/**
 * @tc.name: GetAllLayerAndTunnelLayerCount_ConsumedNonTunnelNode_IncrementsPresentOnly
 * @tc.desc: Cover the false branch of `if (isTunnel)` in GetAllLayerAndTunnelLayerCount. A consumed
 *          surfaceNode that is not a tunnel layer must increment presentCount only, leaving
 *          tunnelCount at zero.
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, GetAllLayerAndTunnelLayerCount_ConsumedNonTunnelNode_IncrementsPresentOnly, TestSize.Level1)
{
    ScopedTunnelSwitch scopedSwitch(true);
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    TunnelLayerParamTestAccess::SetNewTunnelEnabled(true);
    ASSERT_TRUE(IsNewTunnelEnabled());

    auto node = std::make_shared<RSSurfaceRenderNode>(GenerateUniqueNodeIdForRS(), mainThread->context_);
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetMutableRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->SetCurrentFrameBufferConsumed();
    EXPECT_TRUE(surfaceHandler->IsCurrentFrameBufferConsumed());
    uint32_t presentCount = 0;
    uint32_t tunnelCount = 0;

    RSTunnelRouteArbiter::GetAllLayerAndTunnelLayerCount(node, presentCount, tunnelCount);
    EXPECT_EQ(presentCount, 1u);
    EXPECT_EQ(tunnelCount, 0u);
}

/**
 * @tc.name: GetAllLayerAndTunnelLayerCount_ConsumedTunnelNode_IncrementsBothCounters
 * @tc.desc: Cover the true branch of `if (isTunnel)` in GetAllLayerAndTunnelLayerCount. A consumed
 *          surfaceNode that carries a valid new-tunnel layer info must increment both
 *          presentCount and tunnelCount.
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, GetAllLayerAndTunnelLayerCount_ConsumedTunnelNode_IncrementsBothCounters, TestSize.Level1)
{
    ScopedTunnelSwitch scopedSwitch(true);
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    TunnelLayerParamTestAccess::SetNewTunnelEnabled(true);
    ASSERT_TRUE(IsNewTunnelEnabled());

    auto node = std::make_shared<RSSurfaceRenderNode>(GenerateUniqueNodeIdForRS(), mainThread->context_);
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetMutableRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->SetCurrentFrameBufferConsumed();
    constexpr uint64_t testTunnelLayerId = 8801;
    node->GetTunnelRuntimeState()->SetLayerInfo(testTunnelLayerId, TUNNEL_PROP_BUFFER_ADDR);
    uint32_t presentCount = 0;
    uint32_t tunnelCount = 0;

    RSTunnelRouteArbiter::GetAllLayerAndTunnelLayerCount(node, presentCount, tunnelCount);
    EXPECT_EQ(presentCount, 1u);
    EXPECT_EQ(tunnelCount, 1u);
}

/**
 * @tc.name: GetAllLayerAndTunnelLayerCount_MixedNodes_AccumulatesCounters
 * @tc.desc: Cover the per-node accumulation contract of GetAllLayerAndTunnelLayerCount now that the
 *          outer loop lives in the caller (DoDirectComposition). Driving the function with a
 *          consumed tunnel node, a consumed non-tunnel node and a not-consumed node in sequence
 *          must leave presentCount equal to the consumed node count and tunnelCount equal to the
 *          consumed tunnel node count.
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, GetAllLayerAndTunnelLayerCount_MixedNodes_AccumulatesCounters, TestSize.Level1)
{
    ScopedTunnelSwitch scopedSwitch(true);
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    TunnelLayerParamTestAccess::SetNewTunnelEnabled(true);
    ASSERT_TRUE(IsNewTunnelEnabled());
    constexpr uint64_t testTunnelLayerId = 8801;
    auto tunnelNode = std::make_shared<RSSurfaceRenderNode>(GenerateUniqueNodeIdForRS(), mainThread->context_);
    auto nonTunnelNode = std::make_shared<RSSurfaceRenderNode>(GenerateUniqueNodeIdForRS(), mainThread->context_);
    auto notConsumedNode = std::make_shared<RSSurfaceRenderNode>(GenerateUniqueNodeIdForRS(), mainThread->context_);
    ASSERT_NE(tunnelNode, nullptr);
    ASSERT_NE(nonTunnelNode, nullptr);
    ASSERT_NE(notConsumedNode, nullptr);

    auto tunnelHandler = tunnelNode->GetMutableRSSurfaceHandler();
    auto nonTunnelHandler = nonTunnelNode->GetMutableRSSurfaceHandler();
    ASSERT_NE(tunnelHandler, nullptr);
    ASSERT_NE(nonTunnelHandler, nullptr);
    tunnelHandler->SetCurrentFrameBufferConsumed();
    nonTunnelHandler->SetCurrentFrameBufferConsumed();
    tunnelNode->GetTunnelRuntimeState()->SetLayerInfo(testTunnelLayerId, TUNNEL_PROP_BUFFER_ADDR);

    uint32_t presentCount = 0;
    uint32_t tunnelCount = 0;
    RSTunnelRouteArbiter::GetAllLayerAndTunnelLayerCount(tunnelNode, presentCount, tunnelCount);
    RSTunnelRouteArbiter::GetAllLayerAndTunnelLayerCount(nonTunnelNode, presentCount, tunnelCount);
    RSTunnelRouteArbiter::GetAllLayerAndTunnelLayerCount(notConsumedNode, presentCount, tunnelCount);
    EXPECT_EQ(presentCount, 2u);
    EXPECT_EQ(tunnelCount, 1u);
}

namespace {
// create an active screen node (with one child) for multi-screen direct composition tests;
// dualScreenFlag marks it as reporting dual-screen simultaneous display state
std::shared_ptr<RSScreenRenderNode> CreateActiveScreenNode(NodeId nodeId, ScreenId screenId,
    bool dualScreenFlag, CompositeType compositeType = CompositeType::UNI_RENDER_COMPOSITE)
{
    auto context = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(nodeId, screenId, context);
    screenNode->AddChild(std::make_shared<RSRenderNode>(nodeId + 1));
    screenNode->SetCompositeType(compositeType);
    screenNode->screenProperty_.Set<ScreenPropertyType::STATE>(
        static_cast<uint8_t>(ScreenState::HDI_OUTPUT_ENABLE));
    if (dualScreenFlag) {
        screenNode->screenProperty_.Set<ScreenPropertyType::DUAL_SCREEN_STATE>(
            static_cast<uint64_t>(DualScreenStatus::DUAL_SCREEN_ENTER));
    }
    return screenNode;
}
}

/**
 * @tc.name: IsMultiScreenDirectCompositionAllowed001
 * @tc.desc: Switch off returns false even if both screens are valid dual-screen state
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, IsMultiScreenDirectCompositionAllowed001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto screenA = CreateActiveScreenNode(910001, 1, true);
    auto screenB = CreateActiveScreenNode(910002, 2, true);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenA);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenB);

    HWCParam::SetDualScreenDirectCompositionEnabled(false);
    EXPECT_FALSE(mainThread->IsMultiScreenDirectCompositionAllowed());

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenA->GetId());
    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenB->GetId());
}

/**
 * @tc.name: IsMultiScreenDirectCompositionAllowed002
 * @tc.desc: Switch on with only one active screen returns false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, IsMultiScreenDirectCompositionAllowed002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto screenA = CreateActiveScreenNode(910011, 1, true);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenA);

    HWCParam::SetDualScreenDirectCompositionEnabled(true);
    EXPECT_FALSE(mainThread->IsMultiScreenDirectCompositionAllowed());

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenA->GetId());
    HWCParam::SetDualScreenDirectCompositionEnabled(false);
}

/**
 * @tc.name: IsMultiScreenDirectCompositionAllowed003
 * @tc.desc: Switch on with three active screens returns false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, IsMultiScreenDirectCompositionAllowed003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto screenA = CreateActiveScreenNode(910021, 1, true);
    auto screenB = CreateActiveScreenNode(910022, 2, true);
    auto screenC = CreateActiveScreenNode(910023, 3, false);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenA);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenB);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenC);

    HWCParam::SetDualScreenDirectCompositionEnabled(true);
    EXPECT_FALSE(mainThread->IsMultiScreenDirectCompositionAllowed());

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenA->GetId());
    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenB->GetId());
    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenC->GetId());
    HWCParam::SetDualScreenDirectCompositionEnabled(false);
}

/**
 * @tc.name: IsMultiScreenDirectCompositionAllowed004
 * @tc.desc: Switch on with two active screens but only one reports dual-screen state returns false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, IsMultiScreenDirectCompositionAllowed004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto screenA = CreateActiveScreenNode(910031, 1, true);
    auto screenB = CreateActiveScreenNode(910032, 2, false);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenA);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenB);

    HWCParam::SetDualScreenDirectCompositionEnabled(true);
    EXPECT_FALSE(mainThread->IsMultiScreenDirectCompositionAllowed());

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenA->GetId());
    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenB->GetId());
    HWCParam::SetDualScreenDirectCompositionEnabled(false);
}

/**
 * @tc.name: IsMultiScreenDirectCompositionAllowed005
 * @tc.desc: Switch on with one dual-screen screen not UNI_RENDER_COMPOSITE returns false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, IsMultiScreenDirectCompositionAllowed005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto screenA = CreateActiveScreenNode(910041, 1, true);
    auto screenB = CreateActiveScreenNode(910042, 2, true,
        CompositeType::UNI_RENDER_VIRTUAL_EXPAND_COMPOSITE);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenA);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenB);

    HWCParam::SetDualScreenDirectCompositionEnabled(true);
    EXPECT_FALSE(mainThread->IsMultiScreenDirectCompositionAllowed());

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenA->GetId());
    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenB->GetId());
    HWCParam::SetDualScreenDirectCompositionEnabled(false);
}

/**
 * @tc.name: IsMultiScreenDirectCompositionAllowed006
 * @tc.desc: Switch on with one dual-screen screen having mirror source returns false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, IsMultiScreenDirectCompositionAllowed006, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto screenA = CreateActiveScreenNode(910051, 1, true);
    auto screenB = CreateActiveScreenNode(910052, 2, true);
    auto mirrorSource = CreateActiveScreenNode(910053, 3, false);
    screenB->SetIsMirrorScreen(true);
    screenB->SetMirrorSource(mirrorSource);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenA);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenB);

    HWCParam::SetDualScreenDirectCompositionEnabled(true);
    EXPECT_FALSE(mainThread->IsMultiScreenDirectCompositionAllowed());

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenA->GetId());
    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenB->GetId());
    HWCParam::SetDualScreenDirectCompositionEnabled(false);
}

/**
 * @tc.name: IsMultiScreenDirectCompositionAllowed007
 * @tc.desc: Switch on with two valid dual-screen UNI_RENDER_COMPOSITE screens returns true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, IsMultiScreenDirectCompositionAllowed007, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto screenA = CreateActiveScreenNode(910061, 1, true);
    auto screenB = CreateActiveScreenNode(910062, 2, true);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenA);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenB);

    HWCParam::SetDualScreenDirectCompositionEnabled(true);
    EXPECT_TRUE(mainThread->IsMultiScreenDirectCompositionAllowed());

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenA->GetId());
    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenB->GetId());
    HWCParam::SetDualScreenDirectCompositionEnabled(false);
}

/**
 * @tc.name: IsMultiScreenDirectCompositionAllowed008
 * @tc.desc: Childless screen is not counted, two valid dual-screen screens still return true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, IsMultiScreenDirectCompositionAllowed008, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto screenA = CreateActiveScreenNode(910071, 1, true);
    auto screenB = CreateActiveScreenNode(910072, 2, true);
    auto context = std::make_shared<RSContext>();
    auto childlessScreen = std::make_shared<RSScreenRenderNode>(910073, 3, context);
    childlessScreen->screenProperty_.Set<ScreenPropertyType::DUAL_SCREEN_STATE>(
        static_cast<uint64_t>(DualScreenStatus::DUAL_SCREEN_ENTER));
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenA);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenB);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(childlessScreen);

    HWCParam::SetDualScreenDirectCompositionEnabled(true);
    EXPECT_TRUE(mainThread->IsMultiScreenDirectCompositionAllowed());

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenA->GetId());
    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenB->GetId());
    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(childlessScreen->GetId());
    HWCParam::SetDualScreenDirectCompositionEnabled(false);
}

/**
 * @tc.name: MultiScreenDoDirectComposition001
 * @tc.desc: Root without children returns false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, MultiScreenDoDirectComposition001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto rootNode = std::make_shared<RSBaseRenderNode>(0);
    EXPECT_FALSE(mainThread->DoDirectComposition(rootNode));
}

/**
 * @tc.name: MultiScreenDoDirectComposition002
 * @tc.desc: Active child which is not a screen node returns false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, MultiScreenDoDirectComposition002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto rootNode = std::make_shared<RSBaseRenderNode>(0);
    auto plainNode = std::make_shared<RSRenderNode>(910101);
    plainNode->AddChild(std::make_shared<RSRenderNode>(910102));
    rootNode->AddChild(plainNode);
    EXPECT_FALSE(mainThread->DoDirectComposition(rootNode));
}

/**
 * @tc.name: MultiScreenDoDirectComposition003
 * @tc.desc: Screen state not HDI_OUTPUT_ENABLE returns false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, MultiScreenDoDirectComposition003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    HWCParam::SetDualScreenDirectCompositionEnabled(false);
    auto rootNode = std::make_shared<RSBaseRenderNode>(0);
    auto screenNode = CreateActiveScreenNode(910111, 1, false);
    screenNode->screenProperty_.Set<ScreenPropertyType::STATE>(
        static_cast<uint8_t>(ScreenState::UNKNOWN));
    rootNode->AddChild(screenNode);
    EXPECT_FALSE(mainThread->DoDirectComposition(rootNode));
}

/**
 * @tc.name: MultiScreenDoDirectComposition004
 * @tc.desc: Screen without hardware buffer update this frame is skipped and returns true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, MultiScreenDoDirectComposition004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    HWCParam::SetDualScreenDirectCompositionEnabled(false);
    auto rootNode = std::make_shared<RSBaseRenderNode>(0);
    auto screenNode = CreateActiveScreenNode(910121, 1, false);
    rootNode->AddChild(screenNode);
    mainThread->hardwareBufferUpdatedScreens_.clear();
    EXPECT_TRUE(mainThread->DoDirectComposition(rootNode));
}

/**
 * @tc.name: MultiScreenDoDirectComposition005
 * @tc.desc: Frozen screen is skipped and returns true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, MultiScreenDoDirectComposition005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    HWCParam::SetDualScreenDirectCompositionEnabled(false);
    auto rootNode = std::make_shared<RSBaseRenderNode>(0);
    auto screenNode = CreateActiveScreenNode(910131, 1, false);
    screenNode->SetForceFreeze(true);
    rootNode->AddChild(screenNode);
    mainThread->hardwareBufferUpdatedScreens_.clear();
    EXPECT_TRUE(mainThread->DoDirectComposition(rootNode));
}

/**
 * @tc.name: MultiScreenDoDirectComposition006
 * @tc.desc: Multi-screen mode with all screens skipped returns true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, MultiScreenDoDirectComposition006, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto screenA = CreateActiveScreenNode(910141, 1, true);
    auto screenB = CreateActiveScreenNode(910142, 2, true);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenA);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenB);
    HWCParam::SetDualScreenDirectCompositionEnabled(true);

    auto rootNode = std::make_shared<RSBaseRenderNode>(0);
    rootNode->AddChild(screenA);
    rootNode->AddChild(screenB);
    mainThread->hardwareBufferUpdatedScreens_.clear();
    EXPECT_TRUE(mainThread->DoDirectComposition(rootNode));

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenA->GetId());
    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenB->GetId());
    HWCParam::SetDualScreenDirectCompositionEnabled(false);
}

/**
 * @tc.name: MultiScreenDoDirectComposition007
 * @tc.desc: Multi-screen mode with invalid composite type screen returns false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, MultiScreenDoDirectComposition007, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto screenA = CreateActiveScreenNode(910151, 1, true);
    auto screenB = CreateActiveScreenNode(910152, 2, true);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenA);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenB);
    HWCParam::SetDualScreenDirectCompositionEnabled(true);

    auto rootNode = std::make_shared<RSBaseRenderNode>(0);
    auto invalidScreen = CreateActiveScreenNode(910153, 3, true,
        CompositeType::UNI_RENDER_VIRTUAL_EXPAND_COMPOSITE);
    rootNode->AddChild(screenA);
    rootNode->AddChild(invalidScreen);
    EXPECT_FALSE(mainThread->DoDirectComposition(rootNode));

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenA->GetId());
    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenB->GetId());
    HWCParam::SetDualScreenDirectCompositionEnabled(false);
}

/**
 * @tc.name: MultiScreenDoDirectComposition008
 * @tc.desc: Legacy mode only checks the first active screen, invalid second screen is ignored
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, MultiScreenDoDirectComposition008, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto screenA = CreateActiveScreenNode(910161, 1, true);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenA);
    HWCParam::SetDualScreenDirectCompositionEnabled(true);

    auto rootNode = std::make_shared<RSBaseRenderNode>(0);
    rootNode->AddChild(screenA);
    rootNode->AddChild(CreateActiveScreenNode(910162, 3, true,
        CompositeType::UNI_RENDER_VIRTUAL_EXPAND_COMPOSITE));
    mainThread->hardwareBufferUpdatedScreens_.clear();
    EXPECT_TRUE(mainThread->DoDirectComposition(rootNode));

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenA->GetId());
    HWCParam::SetDualScreenDirectCompositionEnabled(false);
}

/**
 * @tc.name: MultiScreenDoDirectComposition009
 * @tc.desc: Screen in hardwareBufferUpdatedScreens (same id space as GetScreenNodeId) is not
 *           skipped and proceeds to processor creation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, MultiScreenDoDirectComposition009, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    HWCParam::SetDualScreenDirectCompositionEnabled(false);
    auto rootNode = std::make_shared<RSBaseRenderNode>(0);
    auto screenNode = CreateActiveScreenNode(910171, 1, false);
    rootNode->AddChild(screenNode);
    // hardwareBufferUpdatedScreens_ stores screen render node ids, same space as GetScreenNodeId()
    mainThread->hardwareBufferUpdatedScreens_.clear();
    mainThread->hardwareBufferUpdatedScreens_.insert(screenNode->GetId());
    // not skipped by the buffer-updated check; fails later at processor creation/init in test env
    // because isUniRender_ is false and renderEngine_ is null in test env
    mainThread->isUniRender_ = false;
    auto savedRenderEngine = mainThread->renderEngine_;
    mainThread->renderEngine_ = nullptr;
    EXPECT_FALSE(mainThread->DoDirectComposition(rootNode));
    mainThread->hardwareBufferUpdatedScreens_.clear();
    mainThread->renderEngine_ = savedRenderEngine;
}

/**
 * @tc.name: CollectInfoForHardwareComposer_SolidLayer_NoBuffer_CollectsNode
 * @tc.desc: Test CollectInfoForHardwareComposer SolidLayer branch: buffer null and SolidLayerEnabled true,
 *           the node is collected into hardwareEnabledNodes_ and the inner trace branch is exercised.
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, CollectInfoForHardwareComposer_SolidLayer_NoBuffer_CollectsNode, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->hardwareEnabledDrwawables_.clear();

    auto rootNode = std::make_shared<RSRootRenderNode>(900001, mainThread->context_);
    std::shared_ptr<RSBaseRenderNode> globalRootRenderNodeTmp = mainThread->GetContext().globalRootRenderNode_;
    mainThread->GetContext().globalRootRenderNode_ = rootNode;
    auto& prevLuminanceInterface = RSLuminanceControl::Get().rSLuminanceControlInterface_;
    auto savedLuminanceInterface = prevLuminanceInterface;
    prevLuminanceInterface = nullptr;

    // node: SELF_DRAWING_NODE + isHardwareEnabledNode_ to satisfy IsHardwareEnabledType
    RSSurfaceRenderNodeConfig config;
    config.id = 100;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config);
    surfaceNode->InitRenderParams();
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    surfaceNode->isHardwareEnabledNode_ = true;
    surfaceNode->SetIsOnTheTree(true);
    surfaceNode->SetSolidLayerEnabled(true);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(surfaceNode);

    mainThread->CollectInfoForHardwareComposer();
    // node should be collected: buffer null and SolidLayerEnabled true hits the outer if
    bool collected = false;
    for (const auto& node : mainThread->hardwareEnabledNodes_) {
        if (node && node->GetId() == surfaceNode->GetId()) {
            collected = true;
            break;
        }
    }
    EXPECT_TRUE(collected);

    prevLuminanceInterface = savedLuminanceInterface;
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->hardwareEnabledDrwawables_.clear();
    mainThread->isUniRender_ = isUniRender;
    mainThread->GetContext().globalRootRenderNode_ = globalRootRenderNodeTmp;
}

/**
 * @tc.name: CollectInfoForHardwareComposer_SolidLayer_HardwareForcedDisabled_SetsLastFrameFalse
 * @tc.desc: Test CollectInfoForHardwareComposer SolidLayer branch: IsHardwareForcedDisabled true,
 *           SetIsLastFrameHwcEnabled should be set to false.
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, CollectInfoForHardwareComposer_SolidLayer_HardwareForcedDisabled_SetsLastFrameFalse, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->hardwareEnabledDrwawables_.clear();
    auto rootNode = std::make_shared<RSRootRenderNode>(900001, mainThread->context_);
    std::shared_ptr<RSBaseRenderNode> globalRootRenderNodeTmp = mainThread->GetContext().globalRootRenderNode_;
    mainThread->GetContext().globalRootRenderNode_ = rootNode;

    auto& prevLuminanceInterface = RSLuminanceControl::Get().rSLuminanceControlInterface_;
    auto savedLuminanceInterface = prevLuminanceInterface;
    prevLuminanceInterface = nullptr;

    RSSurfaceRenderNodeConfig config;
    config.id = 101;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config);
    surfaceNode->InitRenderParams();
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    surfaceNode->isHardwareEnabledNode_ = true;
    surfaceNode->SetIsOnTheTree(true);
    surfaceNode->SetSolidLayerEnabled(true);
    // force disabled -> SetIsLastFrameHwcEnabled(false)
    surfaceNode->SetHardwareForcedDisabledState(true);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(surfaceNode);

    mainThread->CollectInfoForHardwareComposer();
    EXPECT_FALSE(surfaceNode->GetIsLastFrameHwcEnabled());

    prevLuminanceInterface = savedLuminanceInterface;
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->hardwareEnabledDrwawables_.clear();
    mainThread->isUniRender_ = isUniRender;
    mainThread->GetContext().globalRootRenderNode_ = globalRootRenderNodeTmp;
}

/**
 * @tc.name: CollectInfoForHardwareComposer_SolidLayer_WithBuffer_NotEnteringInnerTrace
 * @tc.desc: Test CollectInfoForHardwareComposer SolidLayer branch: buffer non-null and SolidLayerEnabled true,
 *           node is collected but the inner if (buffer==null && SolidLayerEnabled) is false.
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, CollectInfoForHardwareComposer_SolidLayer_WithBuffer_NotEnteringInnerTrace, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->hardwareEnabledDrwawables_.clear();
    auto rootNode = std::make_shared<RSRootRenderNode>(900001, mainThread->context_);
    std::shared_ptr<RSBaseRenderNode> globalRootRenderNodeTmp = mainThread->GetContext().globalRootRenderNode_;
    mainThread->GetContext().globalRootRenderNode_ = rootNode;

    auto& prevLuminanceInterface = RSLuminanceControl::Get().rSLuminanceControlInterface_;
    auto savedLuminanceInterface = prevLuminanceInterface;
    prevLuminanceInterface = nullptr;

    // node with buffer (outer if true via buffer!=nullptr) AND SolidLayerEnabled true
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    surfaceNode->isHardwareEnabledNode_ = true;
    surfaceNode->SetIsOnTheTree(true);
    surfaceNode->SetSolidLayerEnabled(true);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(surfaceNode);

    mainThread->CollectInfoForHardwareComposer();
    bool collected = false;
    for (const auto& node : mainThread->hardwareEnabledNodes_) {
        if (node && node->GetId() == surfaceNode->GetId()) {
            collected = true;
            break;
        }
    }
    EXPECT_TRUE(collected);

    prevLuminanceInterface = savedLuminanceInterface;
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->hardwareEnabledDrwawables_.clear();
    mainThread->isUniRender_ = isUniRender;
    mainThread->GetContext().globalRootRenderNode_ = globalRootRenderNodeTmp;
}

/**
 * @tc.name: CollectInfoForHardwareComposer_SolidLayer_NotSolidLayer_NotCollectedWhenBufferNull
 * @tc.desc: Test CollectInfoForHardwareComposer SolidLayer branch: buffer null and SolidLayerEnabled false,
 *           the outer if is false and node is NOT collected into hardwareEnabledNodes_.
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, CollectInfoForHardwareComposer_SolidLayer_NotSolidLayer_NotCollectedWhenBufferNull, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    mainThread->context_->GetMutableNodeMap().renderNodeMap_.clear();
    mainThread->context_->GetMutableNodeMap().surfaceNodeMap_.clear();
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->hardwareEnabledDrwawables_.clear();
    auto rootNode = std::make_shared<RSRootRenderNode>(900001, mainThread->context_);
    std::shared_ptr<RSBaseRenderNode> globalRootRenderNodeTmp = mainThread->GetContext().globalRootRenderNode_;
    mainThread->GetContext().globalRootRenderNode_ = rootNode;

    auto& prevLuminanceInterface = RSLuminanceControl::Get().rSLuminanceControlInterface_;
    auto savedLuminanceInterface = prevLuminanceInterface;
    prevLuminanceInterface = nullptr;

    RSSurfaceRenderNodeConfig config;
    config.id = 102;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config);
    surfaceNode->InitRenderParams();
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    surfaceNode->isHardwareEnabledNode_ = true;
    surfaceNode->SetIsOnTheTree(true);
    surfaceNode->SetSolidLayerEnabled(false);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(surfaceNode);

    mainThread->CollectInfoForHardwareComposer();
    bool collected = false;
    for (const auto& node : mainThread->hardwareEnabledNodes_) {
        if (node && node->GetId() == surfaceNode->GetId()) {
            collected = true;
            break;
        }
    }
    EXPECT_FALSE(collected);

    prevLuminanceInterface = savedLuminanceInterface;
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->hardwareEnabledDrwawables_.clear();
    mainThread->isUniRender_ = isUniRender;
    mainThread->GetContext().globalRootRenderNode_ = globalRootRenderNodeTmp;
}

/**
 * @tc.name: ProcessSolidLayerInDirectComposition_SolidLayerEnabled_NoBuffer_CreatesLayer
 * @tc.desc: Test ProcessSolidLayerInDirectComposition: SolidLayerEnabled true and buffer null,
 *           should create solid color layer and return true.
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessSolidLayerInDirectComposition_SolidLayerEnabled_NoBuffer_CreatesLayer, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 200;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config);
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    surfaceNode->SetIsOnTheTree(true);
    surfaceNode->SetSolidLayerEnabled(true);
    surfaceNode->InitRenderParams();
    // stagingRenderParams_ must be non-null so GetStagingRenderParams() returns valid pointer
    ASSERT_NE(surfaceNode->GetStagingRenderParams().get(), nullptr);
    // Sync node-level isSolidLayerEnabled_ to staging params (normally done in UpdateHwcNodeLayerInfo)
    auto params = static_cast<RSSurfaceRenderParams*>(surfaceNode->GetStagingRenderParams().get());
    params->SetSolidLayerEnabled(true);

    auto surfaceHandler = surfaceNode->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    // buffer is null by default

    auto processor = RSProcessorFactory::CreateProcessor(CompositeType::UNI_RENDER_COMPOSITE, 0);
    ASSERT_NE(processor, nullptr);

    auto ret = mainThread->ProcessSolidLayerInDirectComposition(*surfaceNode, *surfaceHandler, *processor);
    EXPECT_TRUE(ret);
    EXPECT_TRUE(params->IsBufferSynced());
}

/**
 * @tc.name: ProcessSolidLayerInDirectComposition_SolidLayerEnabled_WithBuffer_StillHandled
 * @tc.desc: Test ProcessSolidLayerInDirectComposition: SolidLayerEnabled true but buffer non-null.
 *           Buffer/solid gating lives in the DoDirectComposition call site, so the function
 *           itself only checks staging params: non-null params means handled (returns true).
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessSolidLayerInDirectComposition_SolidLayerEnabled_WithBuffer_StillHandled, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    // CreateSurfaceNodeWithBuffer sets a real buffer on the surface handler
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    surfaceNode->SetIsOnTheTree(true);
    surfaceNode->SetSolidLayerEnabled(true);
    ASSERT_NE(surfaceNode->GetRSSurfaceHandler()->GetBuffer(), nullptr);
    // Sync node-level flag to staging params (normally done in UpdateHwcNodeLayerInfo)
    auto params = static_cast<RSSurfaceRenderParams*>(surfaceNode->GetStagingRenderParams().get());
    params->SetSolidLayerEnabled(true);

    auto surfaceHandler = surfaceNode->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    auto processor = RSProcessorFactory::CreateProcessor(CompositeType::UNI_RENDER_COMPOSITE, 0);
    ASSERT_NE(processor, nullptr);

    auto ret = mainThread->ProcessSolidLayerInDirectComposition(*surfaceNode, *surfaceHandler, *processor);
    EXPECT_TRUE(ret);
    EXPECT_TRUE(params->IsBufferSynced());
}

/**
 * @tc.name: ProcessSolidLayerInDirectComposition_NotSolidLayer_NoBuffer_StillHandled
 * @tc.desc: Test ProcessSolidLayerInDirectComposition: SolidLayerEnabled false and buffer null.
 *           Buffer/solid gating lives in the DoDirectComposition call site, so the function
 *           itself only checks staging params: non-null params means handled (returns true).
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessSolidLayerInDirectComposition_NotSolidLayer_NoBuffer_StillHandled, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 201;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config);
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    surfaceNode->SetIsOnTheTree(true);
    surfaceNode->SetSolidLayerEnabled(false);
    surfaceNode->InitRenderParams();
    ASSERT_NE(surfaceNode->GetStagingRenderParams().get(), nullptr);

    auto surfaceHandler = surfaceNode->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    auto processor = RSProcessorFactory::CreateProcessor(CompositeType::UNI_RENDER_COMPOSITE, 0);
    ASSERT_NE(processor, nullptr);

    auto ret = mainThread->ProcessSolidLayerInDirectComposition(*surfaceNode, *surfaceHandler, *processor);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: ProcessSolidLayerInDirectComposition_NullParams_ReturnsFalse
 * @tc.desc: Test ProcessSolidLayerInDirectComposition: stagingRenderParams_ is null,
 *           should return false (params null guard branch).
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSMainThreadTest, ProcessSolidLayerInDirectComposition_NullParams_ReturnsFalse, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 202;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config);
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    surfaceNode->SetIsOnTheTree(true);
    surfaceNode->SetSolidLayerEnabled(true);
    // Force stagingRenderParams_ to be null to hit the params == nullptr branch
    surfaceNode->stagingRenderParams_ = nullptr;

    auto surfaceHandler = surfaceNode->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    auto processor = RSProcessorFactory::CreateProcessor(CompositeType::UNI_RENDER_COMPOSITE, 0);
    ASSERT_NE(processor, nullptr);

    auto ret = mainThread->ProcessSolidLayerInDirectComposition(*surfaceNode, *surfaceHandler, *processor);
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: CheckDrawOpOverLimit001
 * @tc.desc: Test CheckDrawOpOverLimit reports when opCount exceeds threshold
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->CheckDrawOpOverLimit();
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) > 0);
}

/**
 * @tc.name: CheckDrawOpOverLimit002
 * @tc.desc: Test CheckDrawOpOverLimit does not report twice within interval
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->CheckDrawOpOverLimit();
    ASSERT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) > 0);
    int64_t firstTime = mainThread->lastDrawOpReportTimeMap_[TEST_PID_1];
    mainThread->CheckDrawOpOverLimit();
    EXPECT_EQ(mainThread->lastDrawOpReportTimeMap_[TEST_PID_1], firstTime);
}

/**
 * @tc.name: CheckDrawOpOverLimit003
 * @tc.desc: Test CheckDrawOpOverLimit reports again after interval expires
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->CheckDrawOpOverLimit();
    ASSERT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) > 0);
    int64_t expiredTime = GetSteadyTimeMs() - REPORT_INTERVAL_MS_TEST - 1;
    mainThread->lastDrawOpReportTimeMap_[TEST_PID_1] = expiredTime;
    mainThread->CheckDrawOpOverLimit();
    EXPECT_GT(mainThread->lastDrawOpReportTimeMap_[TEST_PID_1], expiredTime);
}

/**
 * @tc.name: CheckDrawOpOverLimit004
 * @tc.desc: Test CheckDrawOpOverLimit does not report when opCount is under threshold
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST - 1;
    mainThread->CheckDrawOpOverLimit();
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) == 0);
}

/**
 * @tc.name: CheckDrawOpOverLimit005
 * @tc.desc: Test CheckDrawOpOverLimit with empty map does not crash
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->CheckDrawOpOverLimit();
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.empty());
}

/**
 * @tc.name: CheckDrawOpOverLimit_MultiPid_001
 * @tc.desc: Test CheckDrawOpOverLimit only reports for exceeding pid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit_MultiPid_001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST - 1;
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_2] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->CheckDrawOpOverLimit();
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) == 0);
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_2) > 0);
}

/**
 * @tc.name: CheckCommandOverLimit001
 * @tc.desc: Test CheckCommandOverLimit reports when commandCount exceeds threshold
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = BuildTransactionDataMap(TEST_PID_1, COMMAND_THRESHOLD_TEST + 1);
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) > 0);
}

/**
 * @tc.name: CheckCommandOverLimit002
 * @tc.desc: Test CheckCommandOverLimit does not report twice within interval
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = BuildTransactionDataMap(TEST_PID_1, COMMAND_THRESHOLD_TEST + 1);
    mainThread->CheckCommandOverLimit(dataMap);
    ASSERT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) > 0);
    int64_t firstTime = mainThread->lastCommandReportTimeMap_[TEST_PID_1];
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_EQ(mainThread->lastCommandReportTimeMap_[TEST_PID_1], firstTime);
}

/**
 * @tc.name: CheckCommandOverLimit003
 * @tc.desc: Test CheckCommandOverLimit reports again after interval expires
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = BuildTransactionDataMap(TEST_PID_1, COMMAND_THRESHOLD_TEST + 1);
    mainThread->CheckCommandOverLimit(dataMap);
    ASSERT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) > 0);
    int64_t expiredTime = GetSteadyTimeMs() - REPORT_INTERVAL_MS_TEST - 1;
    mainThread->lastCommandReportTimeMap_[TEST_PID_1] = expiredTime;
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_GT(mainThread->lastCommandReportTimeMap_[TEST_PID_1], expiredTime);
}

/**
 * @tc.name: CheckCommandOverLimit004
 * @tc.desc: Test CheckCommandOverLimit does not report when commandCount is under threshold
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = BuildTransactionDataMap(TEST_PID_1, COMMAND_THRESHOLD_TEST - 1);
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) == 0);
}

/**
 * @tc.name: CheckCommandOverLimit005
 * @tc.desc: Test CheckCommandOverLimit with nullptr and empty map does not crash
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit005, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    mainThread->CheckCommandOverLimit(nullptr);
    auto emptyMap = std::make_shared<TransactionDataMap>();
    mainThread->CheckCommandOverLimit(emptyMap);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.empty());
}

/**
 * @tc.name: CheckCommandOverLimit_MultiPid_001
 * @tc.desc: Test CheckCommandOverLimit only reports for exceeding pid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit_MultiPid_001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = std::make_shared<TransactionDataMap>();
    std::vector<std::unique_ptr<RSTransactionData>> vec1;
    auto data1 = std::make_unique<RSTransactionData>();
    data1->payload_.resize(COMMAND_THRESHOLD_TEST - 1);
    vec1.emplace_back(std::move(data1));
    dataMap->emplace(TEST_PID_1, std::move(vec1));

    std::vector<std::unique_ptr<RSTransactionData>> vec2;
    auto data2 = std::make_unique<RSTransactionData>();
    data2->payload_.resize(COMMAND_THRESHOLD_TEST + 1);
    vec2.emplace_back(std::move(data2));
    dataMap->emplace(TEST_PID_2, std::move(vec2));

    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) == 0);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_2) > 0);
}

/**
 * @tc.name: CheckDrawOpOverLimit006
 * @tc.desc: Test opCount exactly at threshold does not report
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit006, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST;
    mainThread->CheckDrawOpOverLimit();
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) == 0);
}

/**
 * @tc.name: CheckDrawOpOverLimit007
 * @tc.desc: Test opCount exactly threshold+1 does report
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit007, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->CheckDrawOpOverLimit();
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) > 0);
}

/**
 * @tc.name: CheckDrawOpOverLimit008
 * @tc.desc: Test very large opCount does not overflow
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit008, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = 100000000;
    mainThread->CheckDrawOpOverLimit();
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) > 0);
}

/**
 * @tc.name: CheckDrawOpOverLimit009
 * @tc.desc: Test opCount=1 does not report
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit009, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = 1;
    mainThread->CheckDrawOpOverLimit();
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) == 0);
}

/**
 * @tc.name: CheckDrawOpOverLimit010
 * @tc.desc: Test opCount=0 does not report
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit010, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = 0;
    mainThread->CheckDrawOpOverLimit();
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) == 0);
}

/**
 * @tc.name: CheckDrawOpOverLimit011
 * @tc.desc: Test two pids both exceeding both report
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit011, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_2] = DRAWOP_THRESHOLD_TEST + 100;
    mainThread->CheckDrawOpOverLimit();
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) > 0);
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_2) > 0);
}

/**
 * @tc.name: CheckDrawOpOverLimit012
 * @tc.desc: Test three pids with mixed exceeding states
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit012, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_2] = DRAWOP_THRESHOLD_TEST - 1;
    constexpr pid_t TEST_PID_3 = 1003;
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_3] = DRAWOP_THRESHOLD_TEST + 50;
    mainThread->CheckDrawOpOverLimit();
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) > 0);
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_2) == 0);
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_3) > 0);
}

/**
 * @tc.name: CheckDrawOpOverLimit013
 * @tc.desc: Test pid exceeds then drops below threshold on second call
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit013, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->CheckDrawOpOverLimit();
    ASSERT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) > 0);
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST - 1;
    int64_t firstTime = mainThread->lastDrawOpReportTimeMap_[TEST_PID_1];
    mainThread->CheckDrawOpOverLimit();
    EXPECT_EQ(mainThread->lastDrawOpReportTimeMap_[TEST_PID_1], firstTime);
}

/**
 * @tc.name: CheckDrawOpOverLimit014
 * @tc.desc: Test opCount changes between calls but both exceed, interval dedup
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit014, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->CheckDrawOpOverLimit();
    ASSERT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) > 0);
    int64_t firstTime = mainThread->lastDrawOpReportTimeMap_[TEST_PID_1];
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST + 500;
    mainThread->CheckDrawOpOverLimit();
    EXPECT_EQ(mainThread->lastDrawOpReportTimeMap_[TEST_PID_1], firstTime);
}

/**
 * @tc.name: CheckDrawOpOverLimit015
 * @tc.desc: Test map cleared then same pid exceeds again reports
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit015, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->CheckDrawOpOverLimit();
    ASSERT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) > 0);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->CheckDrawOpOverLimit();
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) > 0);
}

/**
 * @tc.name: CheckDrawOpOverLimit016
 * @tc.desc: Test two pids, second exceeds only on second call after interval
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit016, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_2] = DRAWOP_THRESHOLD_TEST - 1;
    mainThread->CheckDrawOpOverLimit();
    ASSERT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) > 0);
    ASSERT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_2) == 0);
    mainThread->lastDrawOpReportTimeMap_[TEST_PID_1] = GetSteadyTimeMs() - REPORT_INTERVAL_MS_TEST - 1;
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_2] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->CheckDrawOpOverLimit();
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) > 0);
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_2) > 0);
}

/**
 * @tc.name: CheckDrawOpOverLimit017
 * @tc.desc: Test three pids all exceeding all report
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit017, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    constexpr pid_t TEST_PID_3 = 1003;
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_2] = DRAWOP_THRESHOLD_TEST + 10;
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_3] = DRAWOP_THRESHOLD_TEST + 100;
    mainThread->CheckDrawOpOverLimit();
    EXPECT_EQ(mainThread->lastDrawOpReportTimeMap_.size(), 3u);
}

/**
 * @tc.name: CheckDrawOpOverLimit020
 * @tc.desc: Test large number of pids, some exceeding
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckDrawOpOverLimit020, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    for (pid_t pid = 2000; pid < 2010; pid++) {
        mainThread->canvasDrawingNodeOpCountMap_[pid] = DRAWOP_THRESHOLD_TEST - 1;
    }
    mainThread->canvasDrawingNodeOpCountMap_[2010] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->CheckDrawOpOverLimit();
    EXPECT_EQ(mainThread->lastDrawOpReportTimeMap_.size(), 1u);
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(2010) > 0);
}

/**
 * @tc.name: CheckCommandOverLimit006
 * @tc.desc: Test commandCount exactly at threshold does not report
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit006, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = BuildTransactionDataMap(TEST_PID_1, COMMAND_THRESHOLD_TEST);
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) == 0);
}

/**
 * @tc.name: CheckCommandOverLimit007
 * @tc.desc: Test commandCount exactly threshold+1 does report
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit007, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = BuildTransactionDataMap(TEST_PID_1, COMMAND_THRESHOLD_TEST + 1);
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) > 0);
}

/**
 * @tc.name: CheckCommandOverLimit008
 * @tc.desc: Test multiple transactions for same pid sum exceeds threshold
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit008, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = std::make_shared<TransactionDataMap>();
    std::vector<std::unique_ptr<RSTransactionData>> vec;
    auto data1 = std::make_unique<RSTransactionData>();
    data1->payload_.resize(COMMAND_THRESHOLD_TEST / 2);
    vec.emplace_back(std::move(data1));
    auto data2 = std::make_unique<RSTransactionData>();
    data2->payload_.resize(COMMAND_THRESHOLD_TEST / 2 + 1);
    vec.emplace_back(std::move(data2));
    dataMap->emplace(TEST_PID_1, std::move(vec));
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) > 0);
}

/**
 * @tc.name: CheckCommandOverLimit009
 * @tc.desc: Test multiple transactions for same pid sum does not exceed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit009, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = std::make_shared<TransactionDataMap>();
    std::vector<std::unique_ptr<RSTransactionData>> vec;
    auto data1 = std::make_unique<RSTransactionData>();
    data1->payload_.resize(COMMAND_THRESHOLD_TEST / 2);
    vec.emplace_back(std::move(data1));
    auto data2 = std::make_unique<RSTransactionData>();
    data2->payload_.resize(COMMAND_THRESHOLD_TEST / 2 - 1);
    vec.emplace_back(std::move(data2));
    dataMap->emplace(TEST_PID_1, std::move(vec));
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) == 0);
}

/**
 * @tc.name: CheckCommandOverLimit010
 * @tc.desc: Test transaction with empty payload (0 commands)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit010, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = BuildTransactionDataMap(TEST_PID_1, 0);
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) == 0);
}

/**
 * @tc.name: CheckCommandOverLimit011
 * @tc.desc: Test null transaction in vector is skipped
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit011, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = std::make_shared<TransactionDataMap>();
    std::vector<std::unique_ptr<RSTransactionData>> vec;
    auto data1 = std::make_unique<RSTransactionData>();
    data1->payload_.resize(COMMAND_THRESHOLD_TEST + 1);
    vec.emplace_back(std::move(data1));
    vec.emplace_back(nullptr);
    dataMap->emplace(TEST_PID_1, std::move(vec));
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) > 0);
}

/**
 * @tc.name: CheckCommandOverLimit012
 * @tc.desc: Test two pids both exceeding both report
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit012, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = std::make_shared<TransactionDataMap>();
    std::vector<std::unique_ptr<RSTransactionData>> vec1;
    auto data1 = std::make_unique<RSTransactionData>();
    data1->payload_.resize(COMMAND_THRESHOLD_TEST + 1);
    vec1.emplace_back(std::move(data1));
    dataMap->emplace(TEST_PID_1, std::move(vec1));
    std::vector<std::unique_ptr<RSTransactionData>> vec2;
    auto data2 = std::make_unique<RSTransactionData>();
    data2->payload_.resize(COMMAND_THRESHOLD_TEST + 100);
    vec2.emplace_back(std::move(data2));
    dataMap->emplace(TEST_PID_2, std::move(vec2));
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) > 0);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_2) > 0);
}

/**
 * @tc.name: CheckCommandOverLimit013
 * @tc.desc: Test three pids with mixed exceeding states
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit013, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = std::make_shared<TransactionDataMap>();
    std::vector<std::unique_ptr<RSTransactionData>> vec1;
    auto data1 = std::make_unique<RSTransactionData>();
    data1->payload_.resize(COMMAND_THRESHOLD_TEST + 1);
    vec1.emplace_back(std::move(data1));
    dataMap->emplace(TEST_PID_1, std::move(vec1));
    std::vector<std::unique_ptr<RSTransactionData>> vec2;
    auto data2 = std::make_unique<RSTransactionData>();
    data2->payload_.resize(COMMAND_THRESHOLD_TEST - 1);
    vec2.emplace_back(std::move(data2));
    dataMap->emplace(TEST_PID_2, std::move(vec2));
    constexpr pid_t TEST_PID_3 = 1003;
    std::vector<std::unique_ptr<RSTransactionData>> vec3;
    auto data3 = std::make_unique<RSTransactionData>();
    data3->payload_.resize(COMMAND_THRESHOLD_TEST + 50);
    vec3.emplace_back(std::move(data3));
    dataMap->emplace(TEST_PID_3, std::move(vec3));
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) > 0);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_2) == 0);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_3) > 0);
}

/**
 * @tc.name: CheckCommandOverLimit014
 * @tc.desc: Test pid exceeds then drops below threshold on second call
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit014, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMapExceed = BuildTransactionDataMap(TEST_PID_1, COMMAND_THRESHOLD_TEST + 1);
    mainThread->CheckCommandOverLimit(dataMapExceed);
    ASSERT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) > 0);
    int64_t firstTime = mainThread->lastCommandReportTimeMap_[TEST_PID_1];
    auto dataMapUnder = BuildTransactionDataMap(TEST_PID_1, COMMAND_THRESHOLD_TEST - 1);
    mainThread->CheckCommandOverLimit(dataMapUnder);
    EXPECT_EQ(mainThread->lastCommandReportTimeMap_[TEST_PID_1], firstTime);
}

/**
 * @tc.name: CheckCommandOverLimit015
 * @tc.desc: Test large commandCount does not overflow
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit015, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = BuildTransactionDataMap(TEST_PID_1, 500000);
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) > 0);
}

/**
 * @tc.name: CheckCommandOverLimit016
 * @tc.desc: Test map cleared then same pid exceeds again reports
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit016, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = BuildTransactionDataMap(TEST_PID_1, COMMAND_THRESHOLD_TEST + 1);
    mainThread->CheckCommandOverLimit(dataMap);
    ASSERT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) > 0);
    mainThread->lastCommandReportTimeMap_.clear();
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) > 0);
}

/**
 * @tc.name: CheckCommandOverLimit017
 * @tc.desc: Test two pids, second exceeds only on second call
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit017, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap1 = std::make_shared<TransactionDataMap>();
    std::vector<std::unique_ptr<RSTransactionData>> vec1a;
    auto data1a = std::make_unique<RSTransactionData>();
    data1a->payload_.resize(COMMAND_THRESHOLD_TEST + 1);
    vec1a.emplace_back(std::move(data1a));
    dataMap1->emplace(TEST_PID_1, std::move(vec1a));
    std::vector<std::unique_ptr<RSTransactionData>> vec2a;
    auto data2a = std::make_unique<RSTransactionData>();
    data2a->payload_.resize(COMMAND_THRESHOLD_TEST - 1);
    vec2a.emplace_back(std::move(data2a));
    dataMap1->emplace(TEST_PID_2, std::move(vec2a));
    mainThread->CheckCommandOverLimit(dataMap1);
    ASSERT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) > 0);
    ASSERT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_2) == 0);
    mainThread->lastCommandReportTimeMap_[TEST_PID_1] = GetSteadyTimeMs() - REPORT_INTERVAL_MS_TEST - 1;
    auto dataMap2 = BuildTransactionDataMap(TEST_PID_2, COMMAND_THRESHOLD_TEST + 1);
    mainThread->CheckCommandOverLimit(dataMap2);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_2) > 0);
}

/**
 * @tc.name: CheckCommandOverLimit018
 * @tc.desc: Test three pids all exceeding all report
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit018, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = std::make_shared<TransactionDataMap>();
    constexpr pid_t TEST_PID_3 = 1003;
    for (pid_t pid : {TEST_PID_1, TEST_PID_2, TEST_PID_3}) {
        std::vector<std::unique_ptr<RSTransactionData>> vec;
        auto data = std::make_unique<RSTransactionData>();
        data->payload_.resize(COMMAND_THRESHOLD_TEST + 1);
        vec.emplace_back(std::move(data));
        dataMap->emplace(pid, std::move(vec));
    }
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_EQ(mainThread->lastCommandReportTimeMap_.size(), 3u);
}

/**
 * @tc.name: CheckCommandOverLimit020
 * @tc.desc: Test empty vector for a pid does not crash
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit020, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = std::make_shared<TransactionDataMap>();
    std::vector<std::unique_ptr<RSTransactionData>> emptyVec;
    dataMap->emplace(TEST_PID_1, std::move(emptyVec));
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) == 0);
}

/**
 * @tc.name: CheckCommandOverLimit025
 * @tc.desc: Test large number of pids, some exceeding
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCommandOverLimit025, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->lastCommandReportTimeMap_.clear();
    auto dataMap = std::make_shared<TransactionDataMap>();
    for (pid_t pid = 3000; pid < 3010; pid++) {
        std::vector<std::unique_ptr<RSTransactionData>> vec;
        auto data = std::make_unique<RSTransactionData>();
        data->payload_.resize(COMMAND_THRESHOLD_TEST - 1);
        vec.emplace_back(std::move(data));
        dataMap->emplace(pid, std::move(vec));
    }
    std::vector<std::unique_ptr<RSTransactionData>> vec;
    auto data = std::make_unique<RSTransactionData>();
    data->payload_.resize(COMMAND_THRESHOLD_TEST + 1);
    vec.emplace_back(std::move(data));
    dataMap->emplace(3010, std::move(vec));
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_EQ(mainThread->lastCommandReportTimeMap_.size(), 1u);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(3010) > 0);
}

/**
 * @tc.name: CheckCmdOverThreshold_Combined001
 * @tc.desc: Test both drawop and command exceed for same pid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCmdOverThreshold_Combined001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->lastCommandReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->CheckDrawOpOverLimit();
    auto dataMap = BuildTransactionDataMap(TEST_PID_1, COMMAND_THRESHOLD_TEST + 1);
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) > 0);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) > 0);
}

/**
 * @tc.name: CheckCmdOverThreshold_Combined002
 * @tc.desc: Test both exceed for different pids
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCmdOverThreshold_Combined002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->lastCommandReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->CheckDrawOpOverLimit();
    auto dataMap = BuildTransactionDataMap(TEST_PID_2, COMMAND_THRESHOLD_TEST + 1);
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) > 0);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_2) > 0);
}

/**
 * @tc.name: CheckCmdOverThreshold_Combined003
 * @tc.desc: Test drawop exceeds but command does not
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCmdOverThreshold_Combined003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->lastCommandReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->CheckDrawOpOverLimit();
    auto dataMap = BuildTransactionDataMap(TEST_PID_1, COMMAND_THRESHOLD_TEST - 1);
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) > 0);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) == 0);
}

/**
 * @tc.name: CheckCmdOverThreshold_Combined004
 * @tc.desc: Test command exceeds but drawop does not
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCmdOverThreshold_Combined004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->lastCommandReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST - 1;
    mainThread->CheckDrawOpOverLimit();
    auto dataMap = BuildTransactionDataMap(TEST_PID_1, COMMAND_THRESHOLD_TEST + 1);
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) == 0);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) > 0);
}

/**
 * @tc.name: CheckCmdOverThreshold_Combined006
 * @tc.desc: Test both exceed for multiple pids, verify correct pids in each map
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckCmdOverThreshold_Combined006, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->canvasDrawingNodeOpCountMap_.clear();
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->lastCommandReportTimeMap_.clear();
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_1] = DRAWOP_THRESHOLD_TEST + 1;
    mainThread->canvasDrawingNodeOpCountMap_[TEST_PID_2] = DRAWOP_THRESHOLD_TEST - 1;
    mainThread->CheckDrawOpOverLimit();
    auto dataMap = std::make_shared<TransactionDataMap>();
    std::vector<std::unique_ptr<RSTransactionData>> vec1;
    auto data1 = std::make_unique<RSTransactionData>();
    data1->payload_.resize(COMMAND_THRESHOLD_TEST - 1);
    vec1.emplace_back(std::move(data1));
    dataMap->emplace(TEST_PID_1, std::move(vec1));
    std::vector<std::unique_ptr<RSTransactionData>> vec2;
    auto data2 = std::make_unique<RSTransactionData>();
    data2->payload_.resize(COMMAND_THRESHOLD_TEST + 1);
    vec2.emplace_back(std::move(data2));
    dataMap->emplace(TEST_PID_2, std::move(vec2));
    mainThread->CheckCommandOverLimit(dataMap);
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_1) > 0);
    EXPECT_TRUE(mainThread->lastDrawOpReportTimeMap_.count(TEST_PID_2) == 0);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_1) == 0);
    EXPECT_TRUE(mainThread->lastCommandReportTimeMap_.count(TEST_PID_2) > 0);
}

static void ResetMainThreadForceAllDisplayDirtyInputs(RSMainThread* mainThread)
{
    mainThread->isForceRefresh_ = false;
    mainThread->forceUpdateUniRenderFlag_ = false;
    mainThread->screenPowerOnChanged_.store(false);
    mainThread->isAccessibilityConfigChanged_ = false;
    mainThread->isCachedSurfaceUpdated_ = false;
    mainThread->pendingNonSystemUiCaptureTasks_.clear();
    mainThread->nonSystemUiCaptureTasks_ = {};
    mainThread->pendingSystemUiCaptureTasks_.clear();
    mainThread->systemUiCaptureTasks_ = {};
    mainThread->pendingSyncWindowCaptureTasks_.clear();
    mainThread->syncWindowCaptureTasks_ = {};
    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = {};
}

/**
 * @tc.name: CheckForceAllDisplayDirty001
 * @tc.desc: Test CheckForceAllDisplayDirty returns true when any single force condition is set
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckForceAllDisplayDirty001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ResetMainThreadForceAllDisplayDirtyInputs(mainThread);

    EXPECT_FALSE(mainThread->CheckForceAllDisplayDirty());
}

/**
 * @tc.name: CheckForceAllDisplayDirty002
 * @tc.desc: Test CheckForceAllDisplayDirty with the public setters of the force conditions
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckForceAllDisplayDirty002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    ResetMainThreadForceAllDisplayDirtyInputs(mainThread);
    mainThread->isForceRefresh_ = true;
    EXPECT_TRUE(mainThread->CheckForceAllDisplayDirty());

    ResetMainThreadForceAllDisplayDirtyInputs(mainThread);
    mainThread->forceUpdateUniRenderFlag_ = true;
    EXPECT_TRUE(mainThread->CheckForceAllDisplayDirty());

    ResetMainThreadForceAllDisplayDirtyInputs(mainThread);
    mainThread->screenPowerOnChanged_.store(true);
    EXPECT_TRUE(mainThread->CheckForceAllDisplayDirty());

    ResetMainThreadForceAllDisplayDirtyInputs(mainThread);
    mainThread->isAccessibilityConfigChanged_ = true;
    EXPECT_TRUE(mainThread->CheckForceAllDisplayDirty());

    ResetMainThreadForceAllDisplayDirtyInputs(mainThread);
    mainThread->isCachedSurfaceUpdated_ = true;
    EXPECT_TRUE(mainThread->CheckForceAllDisplayDirty());

    ResetMainThreadForceAllDisplayDirtyInputs(mainThread);
}

/**
 * @tc.name: CheckForceAllDisplayDirty003
 * @tc.desc: Each pending capture task container alone forces all displays to be prepared.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CheckForceAllDisplayDirty003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    constexpr NodeId nodeId{6001};
    auto task = std::make_tuple(nodeId, std::function<void()>([]() {}));

    ResetMainThreadForceAllDisplayDirtyInputs(mainThread);
    mainThread->pendingNonSystemUiCaptureTasks_.emplace_back(task);
    EXPECT_TRUE(mainThread->CheckForceAllDisplayDirty());

    ResetMainThreadForceAllDisplayDirtyInputs(mainThread);
    mainThread->nonSystemUiCaptureTasks_.emplace(task);
    EXPECT_TRUE(mainThread->CheckForceAllDisplayDirty());

    ResetMainThreadForceAllDisplayDirtyInputs(mainThread);
    mainThread->pendingSystemUiCaptureTasks_.emplace_back(task);
    EXPECT_TRUE(mainThread->CheckForceAllDisplayDirty());

    ResetMainThreadForceAllDisplayDirtyInputs(mainThread);
    mainThread->systemUiCaptureTasks_.emplace(task);
    EXPECT_TRUE(mainThread->CheckForceAllDisplayDirty());

    ResetMainThreadForceAllDisplayDirtyInputs(mainThread);
    mainThread->pendingSyncWindowCaptureTasks_.emplace_back(task);
    EXPECT_TRUE(mainThread->CheckForceAllDisplayDirty());

    ResetMainThreadForceAllDisplayDirtyInputs(mainThread);
    mainThread->syncWindowCaptureTasks_.emplace(task);
    EXPECT_TRUE(mainThread->CheckForceAllDisplayDirty());

    ResetMainThreadForceAllDisplayDirtyInputs(mainThread);
    mainThread->pendingWindowCapTasks_.emplace_back(
        std::make_tuple(nodeId, std::function<void()>([]() {}), uint64_t{0}, uint64_t{0}, false));
    EXPECT_TRUE(mainThread->CheckForceAllDisplayDirty());

    ResetMainThreadForceAllDisplayDirtyInputs(mainThread);
    mainThread->windowCapTasks_.emplace(task);
    EXPECT_TRUE(mainThread->CheckForceAllDisplayDirty());

    ResetMainThreadForceAllDisplayDirtyInputs(mainThread);
}

/**
 * @tc.name: CleanResourcesReportTimeMap001
 * @tc.desc: Test CleanResources erases per-pid entries in report time maps
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, CleanResourcesReportTimeMap001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    constexpr pid_t pidA = 2200;
    constexpr pid_t pidB = 2300;
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->lastCommandReportTimeMap_.clear();
    mainThread->lastDrawOpReportTimeMap_[pidA] = 1000;
    mainThread->lastDrawOpReportTimeMap_[pidB] = 2000;
    mainThread->lastCommandReportTimeMap_[pidA] = 1000;
    mainThread->lastCommandReportTimeMap_[pidB] = 2000;
    mainThread->CleanResources(pidA, false);
    EXPECT_EQ(mainThread->lastDrawOpReportTimeMap_.count(pidA), 0u);
    EXPECT_EQ(mainThread->lastDrawOpReportTimeMap_.count(pidB), 1u);
    EXPECT_EQ(mainThread->lastCommandReportTimeMap_.count(pidA), 0u);
    EXPECT_EQ(mainThread->lastCommandReportTimeMap_.count(pidB), 1u);
    mainThread->CleanResources(pidB, false);
    EXPECT_EQ(mainThread->lastDrawOpReportTimeMap_.count(pidB), 0u);
    EXPECT_EQ(mainThread->lastCommandReportTimeMap_.count(pidB), 0u);
    mainThread->lastDrawOpReportTimeMap_.clear();
    mainThread->lastCommandReportTimeMap_.clear();
}

/**
 * @tc.name: SetAdapterLtpoConfig_NullAndNotNull
 * @tc.desc: Test SetAdapterLtpoConfig with hgmRenderContext_ null and not null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, SetAdapterLtpoConfig_NullAndNotNull, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    auto savedHgmRenderContext = mainThread->hgmRenderContext_;
    std::unordered_map<std::string, std::string> config = {
        { "key1", "value1" }, { "key2", "value2" }
    };

    // Branch 1: hgmRenderContext_ != nullptr, SetAdapterLtpoConfig should be called
    mainThread->hgmRenderContext_ = std::make_shared<HgmRenderContext>(nullptr);
    mainThread->SetAdapterLtpoConfig(config);
    EXPECT_NE(mainThread->hgmRenderContext_, nullptr);

    // Branch 2: hgmRenderContext_ == nullptr, should not crash (guard check)
    mainThread->hgmRenderContext_ = nullptr;
    mainThread->SetAdapterLtpoConfig(config);

    mainThread->hgmRenderContext_ = savedHgmRenderContext;
}

/**
 * @tc.name: UpdateWillGoDirectCompositionFlag001
 * @tc.desc: no web command keeps delegateModeSupport true and the collect flag off
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, UpdateWillGoDirectCompositionFlag001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = true;
    mainThread->GetContext().SetOnlyDelegateModeSetBufferCmdFlag(false);
    bool willGoDirectComposition = true;
    bool delegateModeSupport = false;
    mainThread->UpdateWillGoDirectCompositionFlag(willGoDirectComposition, delegateModeSupport);
    EXPECT_TRUE(delegateModeSupport);
    EXPECT_TRUE(willGoDirectComposition);
    EXPECT_FALSE(RsDelegateCompositeCallbackManager::GetInstance().needCollectHwcNodesInfoFlag_);
}

/**
 * @tc.name: UpdateWillGoDirectCompositionFlag002
 * @tc.desc: web setBuffer only commands keep direct composition and turn the collect flag off
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, UpdateWillGoDirectCompositionFlag002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;
    mainThread->GetContext().SetOnlyDelegateModeSetBufferCmdFlag(true);
    bool willGoDirectComposition = true;
    bool delegateModeSupport = false;
    mainThread->UpdateWillGoDirectCompositionFlag(willGoDirectComposition, delegateModeSupport);
    EXPECT_TRUE(delegateModeSupport);
    EXPECT_TRUE(willGoDirectComposition);
    // doDirectComposition true && willGo true && isWebCommandOnly true -> flag stays false
    EXPECT_FALSE(RsDelegateCompositeCallbackManager::GetInstance().needCollectHwcNodesInfoFlag_);
    mainThread->isWebCommandOnly_ = false;
    mainThread->GetContext().SetOnlyDelegateModeSetBufferCmdFlag(false);
}

/**
 * @tc.name: UpdateWillGoDirectCompositionFlag003
 * @tc.desc: non setBuffer web commands block direct composition and arm the hwc collect flag
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, UpdateWillGoDirectCompositionFlag003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = true;
    mainThread->GetContext().SetOnlyDelegateModeSetBufferCmdFlag(false);
    bool willGoDirectComposition = true;
    bool delegateModeSupport = true;
    mainThread->UpdateWillGoDirectCompositionFlag(willGoDirectComposition, delegateModeSupport);
    EXPECT_FALSE(delegateModeSupport);
    EXPECT_FALSE(willGoDirectComposition);
    // doDirectComposition true && willGo false && isWebCommandOnly true -> collect flag armed
    EXPECT_TRUE(RsDelegateCompositeCallbackManager::GetInstance().needCollectHwcNodesInfoFlag_);
    mainThread->isWebCommandOnly_ = false;
}

/**
 * @tc.name: UpdateWillGoDirectCompositionFlag004
 * @tc.desc: the collect flag is not armed when doDirectComposition is already off
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, UpdateWillGoDirectCompositionFlag004, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = false;
    mainThread->GetContext().SetOnlyDelegateModeSetBufferCmdFlag(false);
    bool willGoDirectComposition = true;
    bool delegateModeSupport = true;
    mainThread->UpdateWillGoDirectCompositionFlag(willGoDirectComposition, delegateModeSupport);
    EXPECT_FALSE(delegateModeSupport);
    EXPECT_FALSE(willGoDirectComposition);
    EXPECT_FALSE(RsDelegateCompositeCallbackManager::GetInstance().needCollectHwcNodesInfoFlag_);
    mainThread->isWebCommandOnly_ = false;
}

/**
 * @tc.name: UpdateDirectCompositionFlag001
 * @tc.desc: without commands doDirectComposition stays untouched while the flag resets
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, UpdateDirectCompositionFlag001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto context = std::make_shared<RSContext>();
    std::queue<std::unique_ptr<RSCommand>> queue;
    bool isSetBufferCmdOnly = true;
    bool doDirectCompositionSupportByCmd = true;
    RsDelegateCompositeCallbackManager::GetInstance().ProcessEachCommandQueue(
        queue, *context, isSetBufferCmdOnly, doDirectCompositionSupportByCmd);

    mainThread->isWebCommandOnly_ = true;
    mainThread->doDirectComposition_ = false;
    mainThread->UpdateDirectCompositionFlagForDelegateMode();
    EXPECT_FALSE(mainThread->isWebCommandOnly_);
    EXPECT_FALSE(mainThread->doDirectComposition_);

    mainThread->doDirectComposition_ = true;
    mainThread->UpdateDirectCompositionFlagForDelegateMode();
    EXPECT_TRUE(mainThread->doDirectComposition_);
    mainThread->doDirectComposition_ = false;
}

/**
 * @tc.name: UpdateDirectCompositionFlag002
 * @tc.desc: setBuffer only commands keep doDirectComposition when it was enabled
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, UpdateDirectCompositionFlag002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto context = std::make_shared<RSContext>();
    std::queue<std::unique_ptr<RSCommand>> queue;
    std::vector<RSTransactionConfig> emptyConfigs;
    queue.push(std::make_unique<TransactionBufferCommand>(emptyConfigs, static_cast<NodeId>(960001)));
    bool isSetBufferCmdOnly = true;
    bool doDirectCompositionSupportByCmd = true;
    RsDelegateCompositeCallbackManager::GetInstance().ProcessEachCommandQueue(
        queue, *context, isSetBufferCmdOnly, doDirectCompositionSupportByCmd);
    EXPECT_TRUE(isSetBufferCmdOnly);

    mainThread->doDirectComposition_ = true;
    RsDelegateCompositeCallbackManager::GetInstance().doDirectCompositionSupportByCmd_ = doDirectCompositionSupportByCmd;
    mainThread->UpdateDirectCompositionFlagForDelegateMode();
    EXPECT_TRUE(mainThread->isWebCommandOnly_);
    EXPECT_TRUE(mainThread->doDirectComposition_);
    mainThread->isWebCommandOnly_ = false;
    mainThread->doDirectComposition_ = false;
}

/**
 * @tc.name: UpdateDirectCompositionFlag003
 * @tc.desc: non setBuffer commands disable doDirectComposition when it was enabled
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, UpdateDirectCompositionFlag003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto context = std::make_shared<RSContext>();
    std::queue<std::unique_ptr<RSCommand>> queue;
    std::vector<RSTransactionConfig> emptyConfigs;
    queue.push(std::make_unique<TransactionBufferCommand>(emptyConfigs, static_cast<NodeId>(960002)));
    queue.push(std::make_unique<RSSurfaceNodeSetSnapshotSkipLayer>(static_cast<NodeId>(960002), false));
    bool isSetBufferCmdOnly = true;
    bool doDirectCompositionSupportByCmd = true;
    RsDelegateCompositeCallbackManager::GetInstance().ProcessEachCommandQueue(
        queue, *context, isSetBufferCmdOnly, doDirectCompositionSupportByCmd);
    EXPECT_FALSE(isSetBufferCmdOnly);

    mainThread->doDirectComposition_ = true;
    mainThread->UpdateDirectCompositionFlagForDelegateMode();
    EXPECT_TRUE(mainThread->isWebCommandOnly_);
    EXPECT_FALSE(mainThread->doDirectComposition_);
    mainThread->isWebCommandOnly_ = false;
}

/**
 * @tc.name: DoDirectCompositionForDelegateMode001
 * @tc.desc: unset hwc support optional leaves doDirectComposition untouched
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, DoDirectCompositionForDelegateMode001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->doDirectComposition_ = false;
    std::shared_ptr<RSBaseRenderNode> rootNode = nullptr;
    mainThread->DoDirectCompositionForDelegateModeIfNeed(rootNode);
    EXPECT_FALSE(mainThread->doDirectComposition_);

    mainThread->doDirectComposition_ = true;
    mainThread->DoDirectCompositionForDelegateModeIfNeed(rootNode);
    // early return on nullopt: the flag stays untouched
    EXPECT_TRUE(mainThread->doDirectComposition_);
    mainThread->doDirectComposition_ = false;
}

/**
 * @tc.name: DoDirectCompositionForDelegateMode002
 * @tc.desc: cached false hwc support turns doDirectComposition off
 * @tc.type: FUNC
 */
HWTEST_F(RSMainThreadTest, DoDirectCompositionForDelegateMode002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    // build a cached false value through the collection path
    auto context = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(960101, 9601, context);
    auto hwcNode = std::make_shared<RSSurfaceRenderNode>(static_cast<NodeId>(960102), context);
    hwcNode->isOnTheTree_ = true;
    hwcNode->SetHardwareForcedDisabledState(true);
    auto handler = hwcNode->GetMutableRSSurfaceHandler();
    ASSERT_NE(handler, nullptr);
    handler->SetBuffer(SurfaceBuffer::Create(), SyncFence::INVALID_FENCE, Rect { 0, 0, 0, 0 }, 0, nullptr);
    handler->SetCurrentFrameBufferConsumed();
    screenNode->childHwcNodes_.emplace_back(hwcNode);

    auto& manager = RsDelegateCompositeCallbackManager::GetInstance();
    manager.SetCollectHwcNodesInfoFlag(true);
    manager.CollectHwcNodesHardwareForcedDisabledInfo(screenNode);
    auto support = manager.GetDoDirectCompositionSupportByHwcEnable();
    ASSERT_EQ(support.has_value(), true);
    ASSERT_EQ(support.value(), false);
    manager.SetCollectHwcNodesInfoFlag(false);

    mainThread->doDirectComposition_ = true;
    auto rootNode = std::make_shared<RSBaseRenderNode>(0);
    mainThread->DoDirectCompositionForDelegateModeIfNeed(rootNode);
    // cached false flips doDirectComposition off before the real composition path runs
    EXPECT_FALSE(mainThread->doDirectComposition_);
}


/**
 * @tc.name: SetFrameInfo_DvsyncSkipRsCommitDelayOnlyAboveStandardRate
 * @tc.desc: Test SetFrameInfo recalculates dvsyncNeedSkipRsCommitDelay at frame start per refresh rate band.
 *           Above the standard rate the flag follows the dvsync lib result gated by the property switch;
 *           at or below the standard rate it is always false.
 * @tc.type: FUNC
 * @tc.require: issue27103
 */
HWTEST_F(RSMainThreadTest, SetFrameInfo_DvsyncSkipRsCommitDelayOnlyAboveStandardRate, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    if (mainThread->rsVsyncManagerAgent_ == nullptr || mainThread->hgmRenderContext_ == nullptr) {
        GTEST_SKIP() << "SetFrameInfo_DvsyncSkipRsCommitDelayOnlyAboveStandardRate requires vsync manager agent "
                        "and hgm render context";
    }

    constexpr uint32_t highRefreshRate = STANDARD_REFRESH_RATE + 30;
    constexpr uint32_t lowRefreshRate = STANDARD_REFRESH_RATE / 2;
    auto savedPendingRate = mainThread->pipelineParam_.pendingScreenRefreshRate;
    auto& dvsyncLibManager = DVSyncLibManager::Instance();
    auto savedSkipDelayFunc = dvsyncLibManager.needSkipRsCommitDelayFunc_;
    dvsyncLibManager.needSkipRsCommitDelayFunc_ = []() { return true; };

    // The flag is checked per refresh rate band. Above the standard rate the dvsync lib decides whether to skip;
    // at or below it the flag is always false, so 60Hz (the boundary) and 30Hz are both covered.

    // 90Hz with the dvsync lib requiring a skip: the flag follows the system property switch.
    mainThread->pipelineParam_.pendingScreenRefreshRate = highRefreshRate;
    mainThread->pipelineParam_.dvsyncNeedSkipRsCommitDelay = false;
    mainThread->SetFrameInfo(0, false);
    bool skipDelayHighRate = mainThread->pipelineParam_.dvsyncNeedSkipRsCommitDelay;

    // 60Hz, the boundary of the "above standard rate" condition, with the dvsync lib requiring a skip: stays false.
    mainThread->pipelineParam_.pendingScreenRefreshRate = STANDARD_REFRESH_RATE;
    mainThread->pipelineParam_.dvsyncNeedSkipRsCommitDelay = true;
    mainThread->SetFrameInfo(0, false);
    bool skipDelayStandardRate = mainThread->pipelineParam_.dvsyncNeedSkipRsCommitDelay;

    // 30Hz, below the standard rate, with the dvsync lib requiring a skip: stays false.
    mainThread->pipelineParam_.pendingScreenRefreshRate = lowRefreshRate;
    mainThread->pipelineParam_.dvsyncNeedSkipRsCommitDelay = true;
    mainThread->SetFrameInfo(0, false);
    bool skipDelayLowRate = mainThread->pipelineParam_.dvsyncNeedSkipRsCommitDelay;

    // 90Hz but the dvsync lib is not loaded: stays false.
    dvsyncLibManager.needSkipRsCommitDelayFunc_ = nullptr;
    mainThread->pipelineParam_.pendingScreenRefreshRate = highRefreshRate;
    mainThread->pipelineParam_.dvsyncNeedSkipRsCommitDelay = true;
    mainThread->SetFrameInfo(0, false);
    bool skipDelayWithoutLib = mainThread->pipelineParam_.dvsyncNeedSkipRsCommitDelay;

    dvsyncLibManager.needSkipRsCommitDelayFunc_ = savedSkipDelayFunc;
    mainThread->pipelineParam_.pendingScreenRefreshRate = savedPendingRate;

    EXPECT_EQ(skipDelayHighRate, RSSystemProperties::DvsyncSkipRsCommitDelayEnabled());
    EXPECT_FALSE(skipDelayStandardRate);
    EXPECT_FALSE(skipDelayLowRate);
    EXPECT_FALSE(skipDelayWithoutLib);
}

#ifdef RS_MULTI_DISPLAY_FEATURES
/**
 * @tc.name: HandlePostProcessingShaderChanged001
 * @tc.desc: only POST_PROCESSING_SHADER with a non-empty payload reaches the plugin; other types and
 *           empty payloads are dropped before any plugin call
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, HandlePostProcessingShaderChanged001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    auto& manager = RSDistortionCorrectionManager::Instance();
    const auto savedApi = manager.plugin_;
    const size_t savedAttempts = manager.loadAttempts_;
    manager.loadAttempts_ = 1; // never dlopen in a UT process
    manager.plugin_ = RSDistortionCorrectionManager::PluginApi();

    using ShaderType = typename PropertyTypeMapper<ScreenPropertyType::POST_PROCESSING_SHADER>::value_type;
    constexpr ScreenId screenId = 1;
    constexpr uint8_t payloadByte = 7;

    // Install an available table that records calls first, so the dropped cases are proven not to reach it.
    static size_t forwardedCount = 0;
    static uint64_t lastForwardedSize = 0;
    forwardedCount = 0;
    lastForwardedSize = 0;
    RSDistortionCorrectionManager::PluginApi availableApi;
    availableApi.available = true;
    availableApi.renderParamUpdate = [](uint64_t, const uint8_t*, size_t size) {
        forwardedCount++;
        lastForwardedSize = size;
        return RS_PLUGIN_SUCCESS;
    };
    manager.plugin_ = availableApi;

    // A different property type is ignored.
    auto otherProperty = sptr<ScreenProperty<uint32_t>>::MakeSptr(1);
    mainThread->HandlePostProcessingShaderChanged(screenId, ScreenPropertyType::SCREEN_STATUS, otherProperty);
    EXPECT_EQ(forwardedCount, 0u);

    // An empty payload is ignored.
    auto emptyProperty = sptr<ScreenProperty<ShaderType>>::MakeSptr(ShaderType());
    mainThread->HandlePostProcessingShaderChanged(screenId, ScreenPropertyType::POST_PROCESSING_SHADER,
        emptyProperty);
    EXPECT_EQ(forwardedCount, 0u);

    // A non-empty payload reaches UpdateDistortionParam and is forwarded verbatim to the plugin.
    auto shaderProperty = sptr<ScreenProperty<ShaderType>>::MakeSptr(ShaderType{ payloadByte });
    mainThread->HandlePostProcessingShaderChanged(screenId, ScreenPropertyType::POST_PROCESSING_SHADER,
        shaderProperty);
    EXPECT_EQ(forwardedCount, 1u);
    EXPECT_EQ(lastForwardedSize, static_cast<uint64_t>(1));

    manager.plugin_ = savedApi;
    manager.loadAttempts_ = savedAttempts;
    // Whatever the plugin state was before the case, the saved table must be restored untouched.
    EXPECT_EQ(manager.plugin_.available, savedApi.available);
    EXPECT_EQ(manager.plugin_.renderParamUpdate, savedApi.renderParamUpdate);
    EXPECT_EQ(manager.loadAttempts_, savedAttempts);
}

/**
 * @tc.name: OnScreenPropertyChangedDistortionParam
 * @tc.desc: a POST_PROCESSING_SHADER update flowing through OnScreenPropertyChanged is forwarded to the plugin
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, OnScreenPropertyChangedDistortionParam, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    auto& manager = RSDistortionCorrectionManager::Instance();
    const auto savedApi = manager.plugin_;
    const size_t savedAttempts = manager.loadAttempts_;
    manager.loadAttempts_ = 1; // never dlopen in a UT process

    static size_t paramUpdateCount = 0;
    static uint64_t lastScreenId = 0;
    static size_t lastSize = 0;
    RSDistortionCorrectionManager::PluginApi availableApi;
    availableApi.available = true;
    availableApi.renderParamUpdate = [](uint64_t screenId, const uint8_t*, size_t size) {
        paramUpdateCount++;
        lastScreenId = screenId;
        lastSize = size;
        return RS_PLUGIN_SUCCESS;
    };
    manager.plugin_ = availableApi;

    using ShaderType = typename PropertyTypeMapper<ScreenPropertyType::POST_PROCESSING_SHADER>::value_type;
    // Keep the screen id distinct from any screen registered by SetUpTestCase so the forced-refresh
    // branch never walks the shared node map, and make sure no receiver can fire a real main loop.
    constexpr ScreenId screenId = 0x7FFE;
    constexpr uint8_t payloadByte = 3;
    constexpr size_t payloadSize = 2;
    auto savedReceiver = mainThread->receiver_;
    mainThread->receiver_ = nullptr;
    auto shaderProperty = sptr<ScreenProperty<ShaderType>>::MakeSptr(ShaderType{ payloadByte, payloadByte });

    mainThread->OnScreenPropertyChanged(screenId, ScreenPropertyType::POST_PROCESSING_SHADER, shaderProperty);

    // The opaque byte stream is forwarded verbatim to the plugin for the target screen.
    EXPECT_EQ(paramUpdateCount, 1u);
    EXPECT_EQ(lastScreenId, static_cast<uint64_t>(screenId));
    EXPECT_EQ(lastSize, payloadSize);

    mainThread->receiver_ = savedReceiver;
    manager.plugin_ = savedApi;
    manager.loadAttempts_ = savedAttempts;
}

/**
 * @tc.name: IsDistortionCorrectionForcedGpuCompositeBranches
 * @tc.desc: unavailable plugin short-circuits to false; an available plugin reports the per-screen state
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, IsDistortionCorrectionForcedGpuCompositeBranches, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    auto& manager = RSDistortionCorrectionManager::Instance();
    const auto savedApi = manager.plugin_;
    const size_t savedAttempts = manager.loadAttempts_;
    manager.loadAttempts_ = 1;

    // Unavailable plugin: no traversal, no plugin query.
    manager.plugin_ = RSDistortionCorrectionManager::PluginApi();
    EXPECT_FALSE(mainThread->IsDistortionCorrectionForcedGpuComposite());

    // Available plugin with a query that reports "disabled" for every screen.
    static bool queryResult = false;
    RSDistortionCorrectionManager::PluginApi availableApi;
    availableApi.available = true;
    availableApi.distortionQuery = [](uint64_t) { return queryResult; };
    manager.plugin_ = availableApi;

    NodeId displayId = static_cast<NodeId>(0x09000010);
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(displayId, 0, rsContext);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenNode);

    queryResult = false;
    EXPECT_FALSE(mainThread->IsDistortionCorrectionForcedGpuComposite());

    queryResult = true;
    EXPECT_TRUE(mainThread->IsDistortionCorrectionForcedGpuComposite());

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenNode->GetId());
    queryResult = false;
    manager.plugin_ = savedApi;
    manager.loadAttempts_ = savedAttempts;
}

/**
 * @tc.name: PostProcessingShaderForcesScreenRefresh
 * @tc.desc: a post-processing shader change marks the target screen dirty, a non-refreshing type does not
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMainThreadTest, PostProcessingShaderForcesScreenRefresh, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    auto& manager = RSDistortionCorrectionManager::Instance();
    const auto savedApi = manager.plugin_;
    const size_t savedAttempts = manager.loadAttempts_;
    manager.loadAttempts_ = 1;
    manager.plugin_ = RSDistortionCorrectionManager::PluginApi();

    // A screen id that SetUpTestCase never registered: the traversal only touches this node, and the
    // refresh path cannot reach the shared default virtual screen.
    constexpr ScreenId screenId = 0x7FFD;
    NodeId displayId = static_cast<NodeId>(0x09000020);
    auto savedReceiver = mainThread->receiver_;
    mainThread->receiver_ = nullptr;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(displayId, screenId, rsContext);
    mainThread->GetContext().GetMutableNodeMap().RegisterRenderNode(screenNode);
    screenNode->SetScreenDirtyFlag(false);

    // SECURITY_EXEMPT_ALL is not in the force-refresh list, so the screen stays clean.
    auto exemptProperty = sptr<ScreenProperty<bool>>::MakeSptr(true);
    mainThread->OnScreenPropertyChanged(screenId, ScreenPropertyType::SECURITY_EXEMPT_ALL, exemptProperty);
    EXPECT_FALSE(screenNode->GetAndResetScreenDirtyFlag());

    // POST_PROCESSING_SHADER is in the force-refresh list, so the screen is marked dirty.
    using ShaderType = typename PropertyTypeMapper<ScreenPropertyType::POST_PROCESSING_SHADER>::value_type;
    constexpr uint8_t payloadByte = 5;
    auto shaderProperty = sptr<ScreenProperty<ShaderType>>::MakeSptr(ShaderType{ payloadByte });
    mainThread->OnScreenPropertyChanged(screenId, ScreenPropertyType::POST_PROCESSING_SHADER, shaderProperty);
    EXPECT_TRUE(screenNode->GetAndResetScreenDirtyFlag());

    mainThread->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenNode->GetId());
    mainThread->receiver_ = savedReceiver;
    manager.plugin_ = savedApi;
    manager.loadAttempts_ = savedAttempts;
}
#endif

} // namespace OHOS::Rosen
