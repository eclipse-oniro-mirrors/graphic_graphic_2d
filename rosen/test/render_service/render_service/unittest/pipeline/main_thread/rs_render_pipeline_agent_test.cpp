/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <thread>
#include <unordered_set>
#include <utility>

#include <iremote_stub.h>
#include <message_parcel.h>
#include "gtest/gtest.h"

#include "memory/rs_memory_snapshot.h"

#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
#include "node_mem_release_param.h"
#include "surface_buffer_impl.h"
#include "buffer_handle_utils.h"
#include "platform/common/rs_system_properties.h"
#include "render/rs_image_cache.h"
#endif

#include "common/rs_common_def.h"
#include "common/rs_common_hook.h"
#include "common/rs_special_layer_manager.h"
#include "consumer_surface.h"
#include "display_engine/rs_luminance_control.h"
#include "feature/capture/rs_surface_capture_task_parallel.h"
#include "feature/hyper_graphic_manager/hgm_render_context.h"
#include "ipc_callbacks/brightness_info_change_callback_stub.h"
#include "ipc_callbacks/rs_frame_stability_callback_stub.h"
#include "ipc_callbacks/rs_surface_occlusion_change_callback_stub.h"
#include "ipc_callbacks/rs_transaction_data_callback_stub.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "pipeline/mock/mock_rs_luminance_control.h"
#include "pipeline/render_thread/rs_render_engine.h"
#include "pipeline/render_thread/rs_uni_render_thread.h"
#include "pipeline/rs_uni_render_judgement.h"
#include "pipeline/rs_surface_render_node.h"
#include "rs_render_pipeline_agent.h"
#include "rs_render_pipeline.h"
#include "surface_utils.h"
#include "transaction/rs_client_to_render_connection.h"
#include "transaction/rs_frame_stability_types.h"
#include "transaction/rs_transaction_data_callback_manager.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
constexpr uint32_t DEFAULT_TIME = 100000; // 100ms
constexpr uint64_t DEFAULT_ID = 10;
constexpr FrameStabilityTarget INVALID_TARGET = { .id = 100, .type = FrameStabilityTargetType::SCREEN };
constexpr FrameStabilityTarget VALID_TARGET = { .id = DEFAULT_ID, .type = FrameStabilityTargetType::SCREEN };
constexpr FrameStabilityConfig DEFAULT_CONFIG = { .stableDuration = 200, .changePercent = 0.0f };
constexpr NodeId FORCE_TUNNEL_NODE_ID = 10001;
const std::string FORCE_TUNNEL_BUNDLE_NAME = "com.ohos.force.tunnel";
const std::string FORCE_TUNNEL_SURFACE_NAME = "ForceTunnelSurface";
const std::string FORCE_TUNNEL_CONFIG_KEY = FORCE_TUNNEL_BUNDLE_NAME + "+" + FORCE_TUNNEL_SURFACE_NAME;

RSSurfaceRenderNodeConfig MakeForceTunnelConfig()
{
    return {
        .id = FORCE_TUNNEL_NODE_ID,
        .name = FORCE_TUNNEL_SURFACE_NAME,
        .bundleName = FORCE_TUNNEL_BUNDLE_NAME,
    };
}

void ClearForceTunnelConfig()
{
    auto surfaceUtils = SurfaceUtils::GetInstance();
    ASSERT_NE(surfaceUtils, nullptr);
    surfaceUtils->RemoveTunnelLayerConfig(FORCE_TUNNEL_CONFIG_KEY);
}

void AddForceTunnelConfig()
{
    auto surfaceUtils = SurfaceUtils::GetInstance();
    ASSERT_NE(surfaceUtils, nullptr);
    surfaceUtils->RemoveTunnelLayerConfig(FORCE_TUNNEL_CONFIG_KEY);
    surfaceUtils->AddTunnelLayerConfig(FORCE_TUNNEL_CONFIG_KEY);
}

std::unordered_set<NodeId> GetGlobalBlackListOnMainThread()
{
    std::unordered_set<NodeId> blackList;
    RSMainThread::Instance()->PostSyncTask(
        [&blackList]() { blackList = ScreenSpecialLayerInfo::GetGlobalBlackList(); });
    return blackList;
}

class RSFrameStabilityCallbackStubMock : public RSFrameStabilityCallbackStub {
public:
    RSFrameStabilityCallbackStubMock() = default;
    virtual ~RSFrameStabilityCallbackStubMock() = default;
    void OnFrameStabilityChanged(bool isStable) override {};
};

class RSTransactionDataCallbackStubMock : public RSTransactionDataCallbackStub {
public:
    RSTransactionDataCallbackStubMock() = default;
    virtual ~RSTransactionDataCallbackStubMock() = default;
    void OnAfterProcess(uint64_t token, uint64_t timeStamp) override
    {
        onAfterProcessCount_++;
    }

    int onAfterProcessCount_ = 0;
};

class RSSurfaceOcclusionChangeCallbackStubMock : public RSSurfaceOcclusionChangeCallbackStub {
public:
    RSSurfaceOcclusionChangeCallbackStubMock() = default;
    virtual ~RSSurfaceOcclusionChangeCallbackStubMock() = default;
    void OnSurfaceOcclusionVisibleChanged(float visibleAreaRatio) override {}
};

class RSRenderPipelineAgentTest : public testing::Test {
public:
    static inline RSMainThread* mainThread_ = nullptr;
    static inline std::shared_ptr<RSScreenRenderNode> screenNode_ = nullptr;
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override
    {
        RSMainThread::Instance()->PostSyncTask(
            []() { ScreenSpecialLayerInfo::SetGlobalBlackList({}); });
    }
    void TearDown() override
    {
        ClearForceTunnelConfig();
    }
};

void RSRenderPipelineAgentTest::SetUpTestCase()
{
    mainThread_ = RSMainThread::Instance();
    ASSERT_NE(mainThread_, nullptr);
    mainThread_->handler_ =
        std::make_shared<OHOS::AppExecFwk::EventHandler>(OHOS::AppExecFwk::EventRunner::Create(true));
    mainThread_->handler_->eventRunner_->Run();
    auto context = mainThread_->context_;
    ASSERT_NE(context, nullptr);
    screenNode_ = std::make_shared<RSScreenRenderNode>(DEFAULT_ID, DEFAULT_ID, context);
    ASSERT_NE(screenNode_, nullptr);
    context->nodeMap.RegisterRenderNode(screenNode_);
}

void RSRenderPipelineAgentTest::TearDownTestCase()
{
    usleep(DEFAULT_TIME);
    auto& nodeMap = RSMainThread::Instance()->GetContext().nodeMap;
    nodeMap.UnregisterRenderNode(DEFAULT_ID);
    mainThread_->handler_->RemoveAllEvents();
    mainThread_->handler_->eventRunner_->Stop();
    mainThread_->handler_->eventRunner_ = nullptr;
    mainThread_->handler_ = nullptr;
    mainThread_->context_ = nullptr;
    screenNode_ = nullptr;
}

/**
 * @tc.name: SetGlobalDarkColorMode_NullPipeline_ReturnInvalidValue
 * @tc.desc: Verify SetGlobalDarkColorMode returns ERR_INVALID_VALUE when pipeline is null.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SetGlobalDarkColorMode_NullPipeline_ReturnInvalidValue, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    ErrCode ret = agent->SetGlobalDarkColorMode(true);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetGlobalDarkColorMode_ValidPipeline_ReturnOk
 * @tc.desc: Verify SetGlobalDarkColorMode returns ERR_OK when pipeline exists.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SetGlobalDarkColorMode_ValidPipeline_ReturnOk, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    ErrCode retDark = agent->SetGlobalDarkColorMode(true);
    ErrCode retLight = agent->SetGlobalDarkColorMode(false);
    EXPECT_EQ(retDark, ERR_OK);
    EXPECT_EQ(retLight, ERR_OK);
}

/**
 * @tc.name: ConfigureForceTunnelLayer_NoConfig_ReturnsWithoutSettingInfo
 * @tc.desc: Verify ConfigureForceTunnelLayer returns early when SurfaceUtils has no matching config.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, ConfigureForceTunnelLayer_NoConfig_ReturnsWithoutSettingInfo, TestSize.Level1)
{
    ClearForceTunnelConfig();

    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    sptr<IConsumerSurface> surface = IConsumerSurface::Create(FORCE_TUNNEL_SURFACE_NAME);
    ASSERT_NE(surface, nullptr);

    agent->ConfigureForceTunnelLayer(MakeForceTunnelConfig(), surface);
    TunnelLayerState state;
    ASSERT_EQ(surface->GetTunnelLayerInfo(state), GSERROR_OK);
    EXPECT_EQ(state.tunnelLayerInfo.tunnelTypeMask, TUNNEL_TYPE_NONE);
}

/**
 * @tc.name: ConfigureForceTunnelLayer_NullUtils_ReturnsWithoutSettingInfo
 * @tc.desc: Verify ConfigureForceTunnelLayer returns early when SurfaceUtils is null.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, ConfigureForceTunnelLayer_NullUtils_ReturnsWithoutSettingInfo, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    sptr<IConsumerSurface> surface = IConsumerSurface::Create(FORCE_TUNNEL_SURFACE_NAME);
    ASSERT_NE(surface, nullptr);

    agent->ConfigureForceTunnelLayer(MakeForceTunnelConfig(), surface, nullptr);
    TunnelLayerState state;
    ASSERT_EQ(surface->GetTunnelLayerInfo(state), GSERROR_OK);
    EXPECT_EQ(state.tunnelLayerInfo.tunnelTypeMask, TUNNEL_TYPE_NONE);
}

/**
 * @tc.name: ConfigureForceTunnelLayer_SetTunnelInfoFailed_Returns
 * @tc.desc: Verify ConfigureForceTunnelLayer handles SetTunnelLayerInfo failure after config match.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, ConfigureForceTunnelLayer_SetTunnelInfoFailed_Returns, TestSize.Level1)
{
    AddForceTunnelConfig();

    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    sptr<IConsumerSurface> surface = new ConsumerSurface(FORCE_TUNNEL_SURFACE_NAME);
    ASSERT_NE(surface, nullptr);

    agent->ConfigureForceTunnelLayer(MakeForceTunnelConfig(), surface);
    ClearForceTunnelConfig();
}

/**
 * @tc.name: ConfigureForceTunnelLayer_SetTunnelInfoSucceed
 * @tc.desc: Verify ConfigureForceTunnelLayer sets VIDEO tunnel info when config matches.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, ConfigureForceTunnelLayer_SetTunnelInfoSucceed, TestSize.Level1)
{
    AddForceTunnelConfig();

    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    sptr<IConsumerSurface> surface = IConsumerSurface::Create(FORCE_TUNNEL_SURFACE_NAME);
    ASSERT_NE(surface, nullptr);

    agent->ConfigureForceTunnelLayer(MakeForceTunnelConfig(), surface);
    TunnelLayerState state;
    ASSERT_EQ(surface->GetTunnelLayerInfo(state), GSERROR_OK);
    EXPECT_EQ(state.tunnelLayerInfo.tunnelTypeMask, TUNNEL_TYPE_VIDEO);
    ClearForceTunnelConfig();
}

/**
 * @tc.name: DropFrameByPid_NullPipeline_ReturnInvalidValue
 * @tc.desc: Verify DropFrameByPid returns ERR_INVALID_VALUE when pipeline is null.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, DropFrameByPid_NullPipeline_ReturnInvalidValue, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::vector<int32_t> pidList = { 1001, 1002 };
    constexpr int32_t dropFrameLevel = 1;
    ErrCode ret = agent->DropFrameByPid(pidList, dropFrameLevel);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: DropFrameByPid_ValidPipeline_ReturnOk
 * @tc.desc: Verify DropFrameByPid returns ERR_OK when pipeline exists.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, DropFrameByPid_ValidPipeline_ReturnOk, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    RSMainThread* mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    std::vector<int32_t> pidList = { 1001, 1002 };
    constexpr int32_t dropFrameLevel = 1;

    ErrCode ret = agent->DropFrameByPid(pidList, dropFrameLevel);
    EXPECT_EQ(ret, ERR_OK);

}

/**
 * @tc.name: GetScreenHdrStatusTest001
 * @tc.desc: Verify GetScreenHdrStatus.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, GetScreenHdrStatusTest001, TestSize.Level1)
{
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    auto mainThread = RSMainThread::Instance();
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();

    auto pipeline = std::make_shared<RSRenderPipeline>();
    pipeline->mainThread_ = mainThread;
    auto agent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);

    ScreenId screenId = 0;
    HdrStatus hdrStatus = HdrStatus::HDR_EFFECT;
    int32_t resCode = 0;
    EXPECT_EQ(agent->GetScreenHDRStatus(screenId, hdrStatus, resCode), ERR_OK);
    EXPECT_EQ(resCode, SCREEN_NOT_FOUND);
    EXPECT_EQ(hdrStatus, HdrStatus::NO_HDR);
}

/**
 * @tc.name: GetScreenHdrStatusTest002
 * @tc.desc: Verify GetScreenHdrStatus.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, GetScreenHdrStatusTest002, TestSize.Level1)
{
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    auto mainThread = RSMainThread::Instance();
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    NodeId nodeId = 1001;
    ScreenId screenId = 1005;
    auto screenNode = std::make_shared<RSScreenRenderNode>(nodeId, screenId);
    auto& nodeMap = mainThread->GetContext().GetMutableNodeMap();
    nodeMap.screenNodeMap_[nodeId] = screenNode;

    auto pipeline = std::make_shared<RSRenderPipeline>();
    pipeline->mainThread_ = mainThread;
    auto agent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);

    HdrStatus hdrStatus = HdrStatus::HDR_EFFECT;
    int32_t resCode = 1;
    EXPECT_EQ(agent->GetScreenHDRStatus(screenId, hdrStatus, resCode), ERR_OK);
    EXPECT_EQ(resCode, SUCCESS);
    EXPECT_EQ(hdrStatus, HdrStatus::NO_HDR);
    nodeMap.screenNodeMap_.erase(nodeId);
}

/**
 * @tc.name: GetMaxGpuBufferSize_NullPipeline
 * @tc.desc: Verify GetMaxGpuBufferSize returns ERR_INVALID_VALUE when pipeline is null
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, GetMaxGpuBufferSize_NullPipeline, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    uint32_t maxWidth = 0;
    uint32_t maxHeight = 0;
    ErrCode ret = agent->GetMaxGpuBufferSize(maxWidth, maxHeight);
    EXPECT_EQ(ret, INVALID_ARGUMENTS);
}

/**
 * @tc.name: GetMaxGpuBufferSize_Pipeline
 * @tc.desc:
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, GetMaxGpuBufferSize_Pipeline, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    uint32_t maxWidth = 0;
    uint32_t maxHeight = 0;
    agent->GetMaxGpuBufferSize(maxWidth, maxHeight);
}

/**
 * @tc.name: RegisterFrameStabilityDetection001
 * @tc.desc: Verify RegisterFrameStabilityDetection returns error when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterFrameStabilityDetection001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    sptr<RSFrameStabilityCallbackStubMock> callback = new RSFrameStabilityCallbackStubMock();
    int32_t ret = agent->RegisterFrameStabilityDetection(1000, INVALID_TARGET, DEFAULT_CONFIG, callback);
    EXPECT_NE(ret, 0);
}

/**
 * @tc.name: RegisterFrameStabilityDetection002
 * @tc.desc: Verify RegisterFrameFrameStabilityDetection returns error with invalid ID
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterFrameStabilityDetection002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    renderPipeline->mainThread_ = mainThread_;

    sptr<RSFrameStabilityCallbackStubMock> callback = new RSFrameStabilityCallbackStubMock();
    int32_t ret = agent->RegisterFrameStabilityDetection(1000, INVALID_TARGET, DEFAULT_CONFIG, callback);
    EXPECT_EQ(ret, static_cast<int32_t>(FrameStabilityErrorCode::INVALID_ID));
}

/**
 * @tc.name: RegisterFrameStabilityDetection003
 * @tc.desc: Verify RegisterFrameFrameStabilityDetection returns error with valid ID
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterFrameStabilityDetection003, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    renderPipeline->mainThread_ = mainThread_;

    sptr<RSFrameStabilityCallbackStubMock> callback = new RSFrameStabilityCallbackStubMock();
    int32_t ret = agent->RegisterFrameStabilityDetection(1000, VALID_TARGET, DEFAULT_CONFIG, callback);
    EXPECT_NE(ret, static_cast<int32_t>(FrameStabilityErrorCode::INVALID_ID));
}

/**
 * @tc.name: UnregisterFrameStabilityDetection001
 * @tc.desc: Verify UnregisterFrameStabilityDetection returns error when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, UnregisterFrameStabilityDetection001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    int32_t ret = agent->UnregisterFrameStabilityDetection(1000, INVALID_TARGET);
    EXPECT_NE(ret, 0);
}

/**
 * @tc.name: UnregisterFrameStabilityDetection002
 * @tc.desc: Verify UnregisterFrameStabilityDetection returns error with valid ID
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, UnregisterFrameStabilityDetection002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    renderPipeline->mainThread_ = mainThread_;

    int32_t ret = agent->UnregisterFrameStabilityDetection(1000, VALID_TARGET);
    EXPECT_NE(ret, static_cast<int32_t>(FrameStabilityErrorCode::INVALID_ID));
}

/**
 * @tc.name: StartFrameStabilityCollection001
 * @tc.desc: Verify StartFrameStabilityCollection returns error when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, StartFrameStabilityCollection001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    int32_t ret = agent->StartFrameStabilityCollection(1000, INVALID_TARGET, DEFAULT_CONFIG);
    EXPECT_NE(ret, 0);
}

/**
 * @tc.name: StartFrameStabilityCollection002
 * @tc.desc: Verify StartFrameStabilityCollection returns error with invalid ID
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, StartFrameStabilityCollection002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    renderPipeline->mainThread_ = mainThread_;

    int32_t ret = agent->StartFrameStabilityCollection(1000, INVALID_TARGET, DEFAULT_CONFIG);
    EXPECT_EQ(ret, static_cast<int32_t>(FrameStabilityErrorCode::INVALID_ID));
}

/**
 * @tc.name: StartFrameStabilityCollection003
 * @tc.desc: Verify StartFrameStabilityCollection returns error with valid ID
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, StartFrameStabilityCollection003, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    renderPipeline->mainThread_ = mainThread_;

    int32_t ret = agent->StartFrameStabilityCollection(1000, VALID_TARGET, DEFAULT_CONFIG);
    EXPECT_NE(ret, static_cast<int32_t>(FrameStabilityErrorCode::INVALID_ID));
}

/**
 * @tc.name: TakeSurfaceCaptureWindowSync001
 * @tc.desc: Test TakeSurfaceCapture with windowSync enabled
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, TakeSurfaceCaptureWindowSync001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingWindowCapTasks_.clear();

    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    NodeId nodeId = 1000300;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(nodeId);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->nodeType_ = RSSurfaceNodeType::APP_WINDOW_NODE;

    auto& nodeMap = mainThread->GetContext().GetMutableNodeMap();
    nodeMap.RegisterRenderNode(surfaceNode);

    RSSurfaceCaptureConfig captureConfig;
    captureConfig.windowSync = true;
    captureConfig.scaleX = 1.0f;
    captureConfig.scaleY = 1.0f;
    RSSurfaceCaptureBlurParam blurParam;
    Drawing::Rect specifiedAreaRect;
    RSSurfaceCapturePermissions permissions;
    permissions.isSystemCalling = true;

    sptr<RSISurfaceCaptureCallback> callback = nullptr;
    agent->TakeSurfaceCapture(nodeId, callback, captureConfig, blurParam, specifiedAreaRect, permissions);
#if defined(RS_ENABLE_UNI_RENDER)
    ASSERT_GE(mainThread->pendingWindowCapTasks_.size(), 0u);
#endif
    nodeMap.UnregisterRenderNode(nodeId);
    mainThread->pendingWindowCapTasks_.clear();
}

/**
 * @tc.name: TakeSurfaceCaptureWindowSync002
 * @tc.desc: Test TakeSurfaceCapture with windowSync disabled
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, TakeSurfaceCaptureWindowSync002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingWindowCapTasks_.clear();

    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    NodeId nodeId = 1000301;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(nodeId);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->nodeType_ = RSSurfaceNodeType::APP_WINDOW_NODE;

    auto& nodeMap = mainThread->GetContext().GetMutableNodeMap();
    nodeMap.RegisterRenderNode(surfaceNode);

    RSSurfaceCaptureConfig captureConfig;
    captureConfig.windowSync = false;
    captureConfig.scaleX = 1.0f;
    captureConfig.scaleY = 1.0f;
    RSSurfaceCaptureBlurParam blurParam;
    Drawing::Rect specifiedAreaRect;
    RSSurfaceCapturePermissions permissions;
    permissions.isSystemCalling = true;

    sptr<RSISurfaceCaptureCallback> callback = nullptr;
    agent->TakeSurfaceCapture(nodeId, callback, captureConfig, blurParam, specifiedAreaRect, permissions);
#if defined(RS_ENABLE_UNI_RENDER)
    ASSERT_TRUE(mainThread->pendingWindowCapTasks_.empty());
#endif
    nodeMap.UnregisterRenderNode(nodeId);
    mainThread->pendingWindowCapTasks_.clear();
}

/**
 * @tc.name: TakeSurfaceCaptureIsSync001
 * @tc.desc: Test TakeSurfaceCapture with isSync enabled posts sync window capture task
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, TakeSurfaceCaptureIsSync001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    mainThread->pendingSyncWindowCaptureTasks_.clear();
    while (!mainThread->syncWindowCaptureTasks_.empty()) {
        mainThread->syncWindowCaptureTasks_.pop();
    }

    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    NodeId nodeId = 1000310;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(nodeId);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->nodeType_ = RSSurfaceNodeType::APP_WINDOW_NODE;
    auto& nodeMap = mainThread->GetContext().GetMutableNodeMap();
    nodeMap.RegisterRenderNode(surfaceNode);

    RSSurfaceCaptureConfig captureConfig;
    captureConfig.captureType = SurfaceCaptureType::DEFAULT_CAPTURE;
    captureConfig.isSync = true;
    captureConfig.isSyncRender = false;
    captureConfig.scaleX = 1.0f;
    captureConfig.scaleY = 1.0f;
    RSSurfaceCaptureBlurParam blurParam;
    Drawing::Rect specifiedAreaRect;
    RSSurfaceCapturePermissions permissions;
    permissions.isSystemCalling = true;
    permissions.selfCapture = true;

    sptr<RSISurfaceCaptureCallback> callback = nullptr;
    agent->TakeSurfaceCapture(nodeId, callback, captureConfig, blurParam, specifiedAreaRect, permissions);
    usleep(DEFAULT_TIME);
    EXPECT_FALSE(mainThread->pendingSyncWindowCaptureTasks_.empty());

    nodeMap.UnregisterRenderNode(nodeId);
    mainThread->pendingSyncWindowCaptureTasks_.clear();
}

/**
 * @tc.name: GetFrameStabilityResult_NullPipeline
 * @tc.desc: Verify GetFrameStabilityResult returns error when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, GetFrameStabilityResult001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    bool result = false;
    int32_t ret = agent->GetFrameStabilityResult(1000, INVALID_TARGET, result);
    EXPECT_NE(ret, 0);
}

/**
 * @tc.name: GetFrameStabilityResult002
 * @tc.desc: Verify GetFrameStabilityResult returns error with valid ID
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, GetFrameStabilityResult002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    renderPipeline->mainThread_ = mainThread_;

    bool result = false;
    int32_t ret = agent->GetFrameStabilityResult(1000, VALID_TARGET, result);
    EXPECT_NE(ret, static_cast<int32_t>(FrameStabilityErrorCode::INVALID_ID));
}

/**
 * @tc.name: UpdateFrameStabilityDetection001
 * @tc.desc: Verify UpdateFrameStabilityDetection returns error when pipeline is null
 * @tc.type: FUNC
 * @tc.require: issue22896
 */
HWTEST_F(RSRenderPipelineAgentTest, UpdateFrameStabilityDetection001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    FrameStabilityTarget oldTarget = { .id = 100, .type = FrameStabilityTargetType::SCREEN };
    FrameStabilityTarget newTarget = { .id = 200, .type = FrameStabilityTargetType::WINDOW };
    int32_t ret = agent->UpdateFrameStabilityDetection(1000, oldTarget, newTarget);
    EXPECT_EQ(ret, RENDER_SERVICE_NULL);
}

/**
 * @tc.name: UpdateFrameStabilityDetection002
 * @tc.desc: Verify UpdateFrameStabilityDetection returns error with invalid newTarget ID
 * @tc.type: FUNC
 * @tc.require: issue22896
 */
HWTEST_F(RSRenderPipelineAgentTest, UpdateFrameStabilityDetection002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    renderPipeline->mainThread_ = mainThread_;

    FrameStabilityTarget oldTarget = VALID_TARGET;
    FrameStabilityTarget newTarget = INVALID_TARGET;
    int32_t ret = agent->UpdateFrameStabilityDetection(1000, oldTarget, newTarget);
    EXPECT_EQ(ret, static_cast<int32_t>(FrameStabilityErrorCode::INVALID_ID));
}

/**
 * @tc.name: CleanTest_NullPipeline
 * @tc.desc: Verify Clean returns early when rsRenderPipeline_ is nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, CleanTest_NullPipeline, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    ASSERT_EQ(agent->rsRenderPipeline_.lock(), nullptr);

    pid_t testPid = 12345;
    // Should return early without crash when rsRenderPipeline_ is nullptr
    agent->Clean(testPid, false);
    agent->Clean(testPid, true);
    // Verify agent state remains unchanged after Clean
    EXPECT_EQ(agent->rsRenderPipeline_.lock(), nullptr);
}

/**
 * @tc.name: CleanTest_ForRefreshFalse
 * @tc.desc: Verify Clean with forRefresh=false schedules CleanResources correctly
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, CleanTest_ForRefreshFalse, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    ASSERT_NE(mainThread_, nullptr);
    renderPipeline->mainThread_ = mainThread_;

    pid_t testPid = 12345;
    ASSERT_NE(agent->rsRenderPipeline_.lock(), nullptr);
    ASSERT_NE(agent->rsRenderPipeline_.lock()->mainThread_, nullptr);

    // Execute Clean with forRefresh=false
    agent->Clean(testPid, false);
    // Verify agent and pipeline remain valid after Clean
    EXPECT_NE(agent->rsRenderPipeline_.lock(), nullptr);
    EXPECT_NE(agent->rsRenderPipeline_.lock()->mainThread_, nullptr);
}

/**
 * @tc.name: CleanTest_ForRefreshTrue
 * @tc.desc: Verify Clean with forRefresh=true schedules CleanResources correctly
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, CleanTest_ForRefreshTrue, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    ASSERT_NE(mainThread_, nullptr);
    renderPipeline->mainThread_ = mainThread_;

    pid_t testPid = 12345;
    ASSERT_NE(agent->rsRenderPipeline_.lock(), nullptr);
    ASSERT_NE(agent->rsRenderPipeline_.lock()->mainThread_, nullptr);

    // Execute Clean with forRefresh=true
    agent->Clean(testPid, true);
    // Verify agent and pipeline remain valid after Clean
    EXPECT_NE(agent->rsRenderPipeline_.lock(), nullptr);
    ASSERT_NE(agent->rsRenderPipeline_.lock()->mainThread_, nullptr);
}

/**
 * @tc.name: RemoveConnection001
 * @tc.desc: Verify RemoveConnection when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, RemoveConnection001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    auto token = sptr<RSIConnectionToken>();
    auto ret = agent->RemoveConnection(getpid(), token);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.name: RemoveConnection002
 * @tc.desc: Verify RemoveConnection when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, RemoveConnection002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto token = sptr<RSIConnectionToken>();
    auto ret = agent->RemoveConnection(getpid(), token);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.name: CommitTransaction001
 * @tc.desc: Verify CommitTransaction when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, CommitTransaction001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto data = std::make_unique<RSTransactionData>();
    agent->CommitTransaction(0, false, false, data);
}

/**
 * @tc.name: CommitTransaction002
 * @tc.desc: Verify CommitTransaction when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, CommitTransaction002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto data = std::make_unique<RSTransactionData>();
    agent->CommitTransaction(0, false, false, data);
}

/**
 * @tc.name: UnRegisterApplicationAgent001
 * @tc.desc: Verify UnRegisterApplicationAgent when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, UnRegisterApplicationAgent001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    auto app = sptr<IApplicationAgent>();
    agent->UnRegisterApplicationAgent(app);
}

/**
 * @tc.name: UnRegisterApplicationAgent002
 * @tc.desc: Verify UnRegisterApplicationAgent when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, UnRegisterApplicationAgent002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto app = sptr<IApplicationAgent>();
    agent->UnRegisterApplicationAgent(app);
}

// Test implementation of RSSyncTask for fuzzing
class RSSyncTaskMock : public RSSyncTask {
public:
    explicit RSSyncTaskMock(uint64_t timeoutNS) : RSSyncTask(timeoutNS) {}
    bool CheckHeader(Parcel& parcel) const override { return true; }
    bool ReadFromParcel(Parcel& parcel) override { return true; }
    bool Marshalling(Parcel& parcel) const override { return true; }
    void Process(RSContext& context) override {}
};

/**
 * @tc.name: CreateDisplayNode001
 * @tc.desc: Verify CreateDisplayNode when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, CreateDisplayNode001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    RSDisplayNodeConfig displayNodeConfig;
    bool success = true;
    auto ret = agent->CreateDisplayNode(displayNodeConfig, 0, success);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: CreateDisplayNode002
 * @tc.desc: Verify CreateDisplayNode when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, CreateDisplayNode002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    RSDisplayNodeConfig displayNodeConfig;
    bool success = true;
    agent->CreateDisplayNode(displayNodeConfig, 0, success);
}

/**
 * @tc.name: CreateNode001
 * @tc.desc: Verify CreateNode when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, CreateNode001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    RSSurfaceRenderNodeConfig config;
    bool success = true;
    auto ret = agent->CreateNode(config, success);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: CreateNode002
 * @tc.desc: Verify CreateNode when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, CreateNode002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    RSSurfaceRenderNodeConfig config;
    bool success = true;
    agent->CreateNode(config, success);
}

/**
 * @tc.name: ForceRefreshOneFrameWithNextVSync001
 * @tc.desc: Verify ForceRefreshOneFrameWithNextVSync when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, ForceRefreshOneFrameWithNextVSync001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    agent->ForceRefreshOneFrameWithNextVSync();
}

/**
 * @tc.name: RegisterApplicationAgent001
 * @tc.desc: Verify RegisterApplicationAgent when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterApplicationAgent001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto app = sptr<IApplicationAgent>();
    agent->RegisterApplicationAgent(0, app);
}

/**
 * @tc.name: RegisterApplicationAgent002
 * @tc.desc: Verify RegisterApplicationAgent when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterApplicationAgent002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto app = sptr<IApplicationAgent>();
    agent->RegisterApplicationAgent(0, app);
}

/**
 * @tc.name: RegisterBufferClearListener001
 * @tc.desc: Verify RegisterBufferClearListener when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterBufferClearListener001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto callback = sptr<RSIBufferClearCallback>();
    agent->RegisterBufferClearListener(0, callback);
}

/**
 * @tc.name: RegisterBufferClearListener002
 * @tc.desc: Verify RegisterBufferClearListener when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterBufferClearListener002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto callback = sptr<RSIBufferClearCallback>();
    agent->RegisterBufferClearListener(0, callback);
}

/**
 * @tc.name: RegisterBufferAvailableListener001
 * @tc.desc: Verify RegisterBufferAvailableListener when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterBufferAvailableListener001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto callback = sptr<RSIBufferAvailableCallback>();
    auto ret = agent->RegisterBufferAvailableListener(0, callback, true);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: RegisterBufferAvailableListener002
 * @tc.desc: Verify RegisterBufferAvailableListener when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterBufferAvailableListener002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto callback = sptr<RSIBufferAvailableCallback>();
    auto ret = agent->RegisterBufferAvailableListener(0, callback, true);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetSystemAnimatedScenes001
 * @tc.desc: Verify SetSystemAnimatedScenes when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetSystemAnimatedScenes001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto systemAnimatedScenes = SystemAnimatedScenes();
    bool success = true;
    auto ret = agent->SetSystemAnimatedScenes(systemAnimatedScenes, true, success);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetSystemAnimatedScenes002
 * @tc.desc: Verify SetSystemAnimatedScenes when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetSystemAnimatedScenes002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    renderPipeline->mainThread_ = mainThread;

    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto systemAnimatedScenes = SystemAnimatedScenes();
    bool success = true;
    agent->SetSystemAnimatedScenes(systemAnimatedScenes, true, success);
}

/**
 * @tc.name: SetHardwareEnabled001
 * @tc.desc: Verify SetHardwareEnabled when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetHardwareEnabled001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto selfDrawingType = SelfDrawingNodeType();
    auto ret = agent->SetHardwareEnabled(0, true, selfDrawingType, true);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetHardwareEnabled002
 * @tc.desc: Verify SetHardwareEnabled when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetHardwareEnabled002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto selfDrawingType = SelfDrawingNodeType();
    auto ret = agent->SetHardwareEnabled(0, true, selfDrawingType, true);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetHidePrivacyContent001
 * @tc.desc: Verify SetHidePrivacyContent when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetHidePrivacyContent001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    uint32_t resCode = 0;
    auto ret = agent->SetHidePrivacyContent(0, true, resCode);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetHidePrivacyContent002
 * @tc.desc: Verify SetHidePrivacyContent when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetHidePrivacyContent002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    uint32_t resCode = 0;
    auto ret = agent->SetHidePrivacyContent(0, true, resCode);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetFocusAppInfo001
 * @tc.desc: Verify SetFocusAppInfo when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetFocusAppInfo001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    FocusAppInfo info;
    int32_t repCode = 0;
    auto ret = agent->SetFocusAppInfo(info, repCode);
    EXPECT_EQ(ret, INVALID_ARGUMENTS);
}

/**
 * @tc.name: SetFocusAppInfo002
 * @tc.desc: Verify SetFocusAppInfo when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetFocusAppInfo002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    FocusAppInfo info;
    int32_t repCode = 0;
    auto ret = agent->SetFocusAppInfo(info, repCode);
    EXPECT_EQ(ret, SUCCESS);
}

/**
 * @tc.name: TakeSurfaceCapture001
 * @tc.desc: Verify TakeSurfaceCapture when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, TakeSurfaceCapture001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto callback = sptr<RSISurfaceCaptureCallback>();
    RSSurfaceCaptureConfig captureConfig;
    RSSurfaceCaptureBlurParam blurParam;
    Drawing::Rect specifiedAreaRect;
    RSSurfaceCapturePermissions permissions;
    agent->TakeSurfaceCapture(0, callback, captureConfig, blurParam, specifiedAreaRect, permissions);
}

/**
 * @tc.name: TakeSurfaceCapture002
 * @tc.desc: Verify TakeSurfaceCapture when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, TakeSurfaceCapture002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto callback = sptr<RSISurfaceCaptureCallback>();
    RSSurfaceCaptureConfig captureConfig;
    RSSurfaceCaptureBlurParam blurParam;
    Drawing::Rect specifiedAreaRect;
    RSSurfaceCapturePermissions permissions;
    agent->TakeSurfaceCapture(0, callback, captureConfig, blurParam, specifiedAreaRect, permissions);
}

/**
 * @tc.name: TakeSelfSurfaceCapture001
 * @tc.desc: Verify TakeSelfSurfaceCapture when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, TakeSelfSurfaceCapture001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto callback = sptr<RSISurfaceCaptureCallback>();
    RSSurfaceCaptureConfig captureConfig;
    agent->TakeSelfSurfaceCapture(0, callback, captureConfig, true);
}

/**
 * @tc.name: TakeSelfSurfaceCapture002
 * @tc.desc: Verify TakeSelfSurfaceCapture when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, TakeSelfSurfaceCapture002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto callback = sptr<RSISurfaceCaptureCallback>();
    RSSurfaceCaptureConfig captureConfig;
    agent->TakeSelfSurfaceCapture(0, callback, captureConfig, true);
}

/**
 * @tc.name: TakeSurfaceCaptureWithAllWindows001
 * @tc.desc: Verify TakeSurfaceCaptureWithAllWindows when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, TakeSurfaceCaptureWithAllWindows001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto callback = sptr<RSISurfaceCaptureCallback>();
    RSSurfaceCaptureConfig captureConfig;
    RSSurfaceCapturePermissions permissions;
    auto ret = agent->TakeSurfaceCaptureWithAllWindows(0, callback, captureConfig, true, permissions);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: TakeSurfaceCaptureWithAllWindows002
 * @tc.desc: Verify TakeSurfaceCaptureWithAllWindows when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, TakeSurfaceCaptureWithAllWindows002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto callback = sptr<RSISurfaceCaptureCallback>();
    RSSurfaceCaptureConfig captureConfig;
    RSSurfaceCapturePermissions permissions;
    auto ret = agent->TakeSurfaceCaptureWithAllWindows(0, callback, captureConfig, true, permissions);
    ASSERT_EQ(ret, ERR_PERMISSION_DENIED);
}

/**
 * @tc.name: FreezeScreen001
 * @tc.desc: Verify FreezeScreen when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, FreezeScreen001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto ret = agent->FreezeScreen(0, true, true);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: FreezeScreen002
 * @tc.desc: Verify FreezeScreen when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, FreezeScreen002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto ret = agent->FreezeScreen(0, true, true);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetWindowFreezeImmediately001
 * @tc.desc: Verify SetWindowFreezeImmediately when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetWindowFreezeImmediately001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto callback = sptr<RSISurfaceCaptureCallback>();
    RSSurfaceCaptureConfig captureConfig;
    RSSurfaceCaptureBlurParam blurParam;
    agent->SetWindowFreezeImmediately(0, true, callback, captureConfig, blurParam, true);
}

/**
 * @tc.name: SetWindowFreezeImmediately002
 * @tc.desc: Verify SetWindowFreezeImmediately when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetWindowFreezeImmediately002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto callback = sptr<RSISurfaceCaptureCallback>();
    RSSurfaceCaptureConfig captureConfig;
    RSSurfaceCaptureBlurParam blurParam;
    agent->SetWindowFreezeImmediately(0, true, callback, captureConfig, blurParam, true);
}

/**
 * @tc.name: TakeUICaptureInRange001
 * @tc.desc: Verify TakeUICaptureInRange when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, TakeUICaptureInRange001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto callback = sptr<RSISurfaceCaptureCallback>();
    RSSurfaceCaptureConfig captureConfig;
    RSSurfaceCapturePermissions permissions;
    agent->TakeUICaptureInRange(0, callback, captureConfig, permissions);
}

/**
 * @tc.name: TakeUICaptureInRange002
 * @tc.desc: Verify TakeUICaptureInRange when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, TakeUICaptureInRange002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto callback = sptr<RSISurfaceCaptureCallback>();
    RSSurfaceCaptureConfig captureConfig;
    RSSurfaceCapturePermissions permissions;
    agent->TakeUICaptureInRange(0, callback, captureConfig, permissions);
}

/**
 * @tc.name: SetHwcNodeBounds001
 * @tc.desc: Verify SetHwcNodeBounds when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetHwcNodeBounds001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto ret = agent->SetHwcNodeBounds(0, 0, 0, 0, 0);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetHwcNodeBounds002
 * @tc.desc: Verify SetHwcNodeBounds when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetHwcNodeBounds002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto ret = agent->SetHwcNodeBounds(0, 0, 0, 0, 0);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: GetScreenHDRStatus001
 * @tc.desc: Verify GetScreenHDRStatus when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, GetScreenHDRStatus001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    HdrStatus hdrStatus;
    int32_t resCode = 0;
    auto ret = agent->GetScreenHDRStatus(0, hdrStatus, resCode);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetAncoForceDoDirect001
 * @tc.desc: Verify SetAncoForceDoDirect when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetAncoForceDoDirect001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    bool res = true;
    auto ret = agent->SetAncoForceDoDirect(true, res);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetAncoForceDoDirect002
 * @tc.desc: Verify SetAncoForceDoDirect when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetAncoForceDoDirect002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    bool res = true;
    auto ret = agent->SetAncoForceDoDirect(true, res);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetLayerTopForHWC001
 * @tc.desc: Verify SetLayerTopForHWC when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetLayerTopForHWC001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto ret = agent->SetLayerTopForHWC(0, true, 0);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetLayerTopForHWC002
 * @tc.desc: Verify SetLayerTopForHWC when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetLayerTopForHWC002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto ret = agent->SetLayerTopForHWC(0, true, 0);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetWindowContainer001
 * @tc.desc: Verify SetWindowContainer when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetWindowContainer001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    agent->SetWindowContainer(0, true);
}

/**
 * @tc.name: SetWindowContainer002
 * @tc.desc: Verify SetWindowContainer when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetWindowContainer002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    agent->SetWindowContainer(0, true);
}

/**
 * @tc.name: ClearUifirstCache001
 * @tc.desc: Verify ClearUifirstCache when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, ClearUifirstCache001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    agent->ClearUifirstCache(0);
}

/**
 * @tc.name: ClearUifirstCache002
 * @tc.desc: Verify ClearUifirstCache when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, ClearUifirstCache002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    agent->ClearUifirstCache(0);
}

/**
 * @tc.name: SetLogicalCameraRotationCorrection001
 * @tc.desc: Verify SetLogicalCameraRotationCorrection when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetLogicalCameraRotationCorrection001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto ret = agent->SetLogicalCameraRotationCorrection(0, ScreenRotation::ROTATION_0);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetLogicalCameraRotationCorrection002
 * @tc.desc: Verify SetLogicalCameraRotationCorrection when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetLogicalCameraRotationCorrection002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto ret = agent->SetLogicalCameraRotationCorrection(0, ScreenRotation::ROTATION_0);
    EXPECT_EQ(ret, ERR_OK);
}

#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
/**
 * @tc.name: SubmitCanvasPreAllocatedBuffer001
 * @tc.desc: Verify SubmitCanvasPreAllocatedBuffer when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SubmitCanvasPreAllocatedBuffer001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto buffer = sptr<SurfaceBuffer>();
    auto ret = agent->SubmitCanvasPreAllocatedBuffer(0, buffer, 0);
    ASSERT_EQ(ret, INVALID_ARGUMENTS);
}

/**
 * @tc.name: SubmitCanvasPreAllocatedBuffer002
 * @tc.desc: Verify SubmitCanvasPreAllocatedBuffer when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SubmitCanvasPreAllocatedBuffer002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto buffer = sptr<SurfaceBuffer>();
    agent->SubmitCanvasPreAllocatedBuffer(0, buffer, 0);
}
#endif

/**
 * @tc.name: SetCurtainScreenUsingStatus001
 * @tc.desc: Verify SetCurtainScreenUsingStatus when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetCurtainScreenUsingStatus001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto ret = agent->SetCurtainScreenUsingStatus(false);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: GetBitmap001
 * @tc.desc: Verify GetBitmap when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, GetBitmap001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    Drawing::Bitmap bitmap;
    bool success = false;
    auto ret = agent->GetBitmap(0, bitmap, success);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: GetBitmap002
 * @tc.desc: Verify GetBitmap when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, GetBitmap002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    Drawing::Bitmap bitmap;
    bool success = false;
    auto ret = agent->GetBitmap(0, bitmap, success);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: GetPixelmap001
 * @tc.desc: Verify GetPixelmap when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, GetPixelmap001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto pixelMap = std::make_shared<Media::PixelMap>();
    Drawing::Rect rect;
    bool success = false;
    auto ret = agent->GetPixelmap(0, pixelMap, &rect, nullptr, success);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: BlurPixelMap001
 * @tc.desc: Verify BlurPixelMap returns ERR_INVALID_VALUE when pixelMap is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, BlurPixelMap001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::shared_ptr<Media::PixelMap> pixelMap = nullptr;
    std::shared_ptr<Media::PixelMap> blurredPixelMap;
    bool success = true;
    auto ret = agent->BlurPixelMap(pixelMap, 1.0f, blurredPixelMap, success);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
    ASSERT_FALSE(success);
}

/**
 * @tc.name: BlurPixelMap002
 * @tc.desc: Verify BlurPixelMap returns ERR_INVALID_VALUE when pipeline is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, BlurPixelMap002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto pixelMap = std::make_shared<Media::PixelMap>();
    std::shared_ptr<Media::PixelMap> blurredPixelMap;
    bool success = true;
    auto ret = agent->BlurPixelMap(pixelMap, 1.0f, blurredPixelMap, success);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
    ASSERT_FALSE(success);
}

/**
 * @tc.name: BlurPixelMap003
 * @tc.desc: Verify BlurPixelMap posts task to render thread and returns ERR_OK
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, BlurPixelMap003, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    renderPipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    RSUniRenderThread::Instance().uniRenderEngine_ = nullptr;
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    auto handler = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    runner->Run();
    RSUniRenderThread::Instance().handler_ = handler;
    RSUniRenderThread::Instance().runner_ = runner;

    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    Media::InitializationOptions opts;
    opts.size.width = 10;
    opts.size.height = 10;
    opts.pixelFormat = Media::PixelFormat::RGBA_8888;
    opts.alphaType = Media::AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    std::shared_ptr<Media::PixelMap> blurredPixelMap;
    bool success = false;
    auto ret = agent->BlurPixelMap(pixelMap, 5.0f, blurredPixelMap, success);
    ASSERT_EQ(ret, ERR_OK);
    // In test env, renderEngine is null so BlurPixelMapOnRenderThread returns false
    ASSERT_FALSE(success);

    RSUniRenderThread::Instance().handler_->RemoveAllEvents();
    runner->Stop();
    RSUniRenderThread::Instance().handler_ = nullptr;
    RSUniRenderThread::Instance().runner_ = nullptr;
}

/**
 * @tc.name: BlurPixelMap004
 * @tc.desc: Verify BlurPixelMap with zero blurRadius (too small, skip blur)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, BlurPixelMap004, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    renderPipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    RSUniRenderThread::Instance().uniRenderEngine_ = nullptr;
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    auto handler = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    runner->Run();
    RSUniRenderThread::Instance().handler_ = handler;
    RSUniRenderThread::Instance().runner_ = runner;

    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    Media::InitializationOptions opts;
    opts.size.width = 10;
    opts.size.height = 10;
    opts.pixelFormat = Media::PixelFormat::RGBA_8888;
    opts.alphaType = Media::AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    std::shared_ptr<Media::PixelMap> blurredPixelMap;
    bool success = false;
    auto ret = agent->BlurPixelMap(pixelMap, 0.0f, blurredPixelMap, success);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_FALSE(success);

    RSUniRenderThread::Instance().handler_->RemoveAllEvents();
    runner->Stop();
    RSUniRenderThread::Instance().handler_ = nullptr;
    RSUniRenderThread::Instance().runner_ = nullptr;
}

/**
 * @tc.name: BlurPixelMap005
 * @tc.desc: Verify BlurPixelMap with negative blurRadius
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, BlurPixelMap005, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    renderPipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    RSUniRenderThread::Instance().uniRenderEngine_ = nullptr;
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    auto handler = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    runner->Run();
    RSUniRenderThread::Instance().handler_ = handler;
    RSUniRenderThread::Instance().runner_ = runner;

    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    Media::InitializationOptions opts;
    opts.size.width = 10;
    opts.size.height = 10;
    opts.pixelFormat = Media::PixelFormat::RGBA_8888;
    opts.alphaType = Media::AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    std::shared_ptr<Media::PixelMap> blurredPixelMap;
    bool success = false;
    auto ret = agent->BlurPixelMap(pixelMap, -5.0f, blurredPixelMap, success);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_FALSE(success);

    RSUniRenderThread::Instance().handler_->RemoveAllEvents();
    runner->Stop();
    RSUniRenderThread::Instance().handler_ = nullptr;
    RSUniRenderThread::Instance().runner_ = nullptr;
}

/**
 * @tc.name: ReportJankStats001
 * @tc.desc: Verify ReportJankStats when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, ReportJankStats001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto ret = agent->ReportJankStats();
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: ReportEventResponse001
 * @tc.desc: Verify ReportEventResponse when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, ReportEventResponse001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    DataBaseRs info;
    auto ret = agent->ReportEventResponse(info);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: ReportEventComplete001
 * @tc.desc: Verify ReportEventComplete when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, ReportEventComplete001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    DataBaseRs info;
    auto ret = agent->ReportEventComplete(info);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: ReportEventJankFrame001
 * @tc.desc: Verify ReportEventJankFrame when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, ReportEventJankFrame001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    DataBaseRs info;
    auto ret = agent->ReportEventJankFrame(info);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: UpdateAnimationOcclusionStatus001
 * @tc.desc: Verify UpdateAnimationOcclusionStatus when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, UpdateAnimationOcclusionStatus001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::string sceneId = "0";
    agent->UpdateAnimationOcclusionStatus(sceneId, false);
}

/**
 * @tc.name: ReportRsSceneJankStart001
 * @tc.desc: Verify ReportRsSceneJankStart when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, ReportRsSceneJankStart001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    AppInfo info;
    auto ret = agent->ReportRsSceneJankStart(info);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetUIMode3D_001
 * @tc.desc: Verify SetUIMode3D returns ERR_INVALID_VALUE when pipeline is null
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SetUIMode3D_001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    ErrCode ret = agent->SetUIMode3D(UIMode3D::MODE_SHUTTER_3D);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetUIMode3D_002
 * @tc.desc: Verify SetUIMode3D returns ERR_OK when pipeline exists
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SetUIMode3D_002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    ErrCode ret2D = agent->SetUIMode3D(UIMode3D::MODE_2D);
    ErrCode retShutter = agent->SetUIMode3D(UIMode3D::MODE_SHUTTER_3D);
    ErrCode retGlassesFree = agent->SetUIMode3D(UIMode3D::MODE_GLASSESFREE_3D);
    EXPECT_EQ(ret2D, ERR_OK);
    EXPECT_EQ(retShutter, ERR_OK);
    EXPECT_EQ(retGlassesFree, ERR_OK);
}

/**
 * @tc.name: ReportRsSceneJankEnd001
 * @tc.desc: Verify ReportRsSceneJankEnd when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, ReportRsSceneJankEnd001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    AppInfo info;
    auto ret = agent->ReportRsSceneJankEnd(info);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: AvcodecVideoStop001
 * @tc.desc: Verify AvcodecVideoStop when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, AvcodecVideoStop001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::vector<uint64_t> uniqueIdList;
    std::vector<std::string> surfaceNameList;
    auto ret = agent->AvcodecVideoStop(uniqueIdList, surfaceNameList, 0);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: AvcodecVideoStart001
 * @tc.desc: Verify AvcodecVideoStart when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, AvcodecVideoStart001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::vector<uint64_t> uniqueIdList;
    std::vector<std::string> surfaceNameList;
    auto ret = agent->AvcodecVideoStart(uniqueIdList, surfaceNameList, 0, 0);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: AvcodecVideoGet001
 * @tc.desc: Verify AvcodecVideoGet when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, AvcodecVideoGet001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto ret = agent->AvcodecVideoGet(0);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: AvcodecVideoGetRecent001
 * @tc.desc: Verify AvcodecVideoGetRecent when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, AvcodecVideoGetRecent001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto ret = agent->AvcodecVideoGetRecent();
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: CreateNodeAndSurface001
 * @tc.desc: Verify CreateNodeAndSurface when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, CreateNodeAndSurface001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    RSSurfaceRenderNodeConfig config;
    sptr<Surface> sfc;
    auto ret = agent->CreateNodeAndSurface(config, sfc, false);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetBrightnessInfoChangeCallback001
 * @tc.desc: Verify SetBrightnessInfoChangeCallback when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetBrightnessInfoChangeCallback001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto callback = sptr<RSIBrightnessInfoChangeCallback>();
    auto ret = agent->SetBrightnessInfoChangeCallback(0, callback);
    ASSERT_EQ(ret, StatusCode::INVALID_ARGUMENTS);
}

/**
 * @tc.name: OnScreenBacklightChanged_NotifyBrightnessInfo001
 * @tc.desc: Verify a pure backlight change notifies the registered brightnessInfo change callback once,
 *     and dedupes when the info is unchanged.
 * @tc.type: FUNC
 * @tc.require: issue27130
 */
HWTEST_F(RSRenderPipelineAgentTest, OnScreenBacklightChanged_NotifyBrightnessInfo001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    constexpr ScreenId screenId = 0;
    constexpr uint32_t brightnessLevel = 100;
    constexpr pid_t callbackPid = 1001;

    class TestBrightnessInfoChangeCallback : public RSBrightnessInfoChangeCallbackStub {
    public:
        void OnBrightnessInfoChange(ScreenId screenId, const BrightnessInfo& brightnessInfo) override
        {
            callbackCount_++;
            notifiedScreenId_ = screenId;
            notifiedInfo_ = brightnessInfo;
        }

        std::atomic<uint32_t> callbackCount_ = 0;
        ScreenId notifiedScreenId_ = INVALID_SCREEN_ID;
        BrightnessInfo notifiedInfo_;
    };

    BrightnessInfo expectedInfo;
    expectedInfo.currentHeadroom = 2.0f;
    Mock::RSLuminanceControlInterfaceMock mockInterface;
    mockInterface.isHdrOn_ = false;
    EXPECT_CALL(mockInterface, SetSdrLuminance(_)).Times(AtLeast(1));
    EXPECT_CALL(mockInterface, IsBrightnessInfoChanged(screenId)).WillOnce(Return(true)).WillOnce(Return(false));
    EXPECT_CALL(mockInterface, GetBrightnessInfo(screenId)).WillOnce(Return(expectedInfo));

    sptr<TestBrightnessInfoChangeCallback> callback = new TestBrightnessInfoChangeCallback();
    mainThread->GetContext().SetBrightnessInfoChangeCallback(callbackPid, callback);
    auto savedInterface = std::exchange(RSLuminanceControl::Get().rSLuminanceControlInterface_, &mockInterface);
    // Restore the luminance interface and unregister the callback when this guard goes out of scope
    std::shared_ptr<void> cleanUpGuard(nullptr, [mainThread, savedInterface](void*) {
        RSLuminanceControl::Get().rSLuminanceControlInterface_ = savedInterface;
        mainThread->GetContext().SetBrightnessInfoChangeCallback(callbackPid, nullptr);
    });

    auto pipeline = std::make_shared<RSRenderPipeline>();
    pipeline->mainThread_ = mainThread;
    pipeline->composerClientManager_ = std::make_shared<RSComposerClientManager>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);

    // case 1: pure SDR backlight change notifies the registered callback once
    agent->OnScreenBacklightChanged(RsScreenBrightnessData(screenId, brightnessLevel));
    ASSERT_TRUE(mainThread->PostSyncTask([]() {}));
    EXPECT_EQ(callback->callbackCount_.load(), 1u);
    EXPECT_EQ(callback->notifiedScreenId_, screenId);
    EXPECT_EQ(callback->notifiedInfo_, expectedInfo);

    // case 2: unchanged brightness info is deduped, callback is not notified again
    agent->OnScreenBacklightChanged(RsScreenBrightnessData(screenId, brightnessLevel));
    ASSERT_TRUE(mainThread->PostSyncTask([]() {}));
    EXPECT_EQ(callback->callbackCount_.load(), 1u);
}

/**
 * @tc.name: RegisterOcclusionChangeCallback001
 * @tc.desc: Verify RegisterOcclusionChangeCallback when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterOcclusionChangeCallback001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto callback = sptr<RSIOcclusionChangeCallback>();
    auto ret = agent->RegisterOcclusionChangeCallback(0, callback);
    ASSERT_EQ(ret, StatusCode::INVALID_ARGUMENTS);
}

/**
 * @tc.name: RegisterOcclusionChangeCallback002
 * @tc.desc: Verify RegisterOcclusionChangeCallback when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterOcclusionChangeCallback002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto callback = sptr<RSIOcclusionChangeCallback>();
    agent->RegisterOcclusionChangeCallback(0, callback);
}

/**
 * @tc.name: RegisterSurfaceOcclusionChangeCallback001
 * @tc.desc: Verify RegisterSurfaceOcclusionChangeCallback when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterSurfaceOcclusionChangeCallback001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::vector<float> points;
    auto ret = agent->RegisterSurfaceOcclusionChangeCallback(0, 0, nullptr, points);
    ASSERT_EQ(ret, StatusCode::INVALID_ARGUMENTS);
}

/**
 * @tc.name: RegisterSurfaceOcclusionChangeCallback002
 * @tc.desc: Verify RegisterSurfaceOcclusionChangeCallback when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterSurfaceOcclusionChangeCallback002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::vector<float> points;
    agent->RegisterSurfaceOcclusionChangeCallback(0, 0, nullptr, points);
}

/**
 * @tc.name: UnRegisterSurfaceOcclusionChangeCallback001
 * @tc.desc: Verify UnRegisterSurfaceOcclusionChangeCallback when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, UnRegisterSurfaceOcclusionChangeCallback001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto ret = agent->UnRegisterSurfaceOcclusionChangeCallback(0);
    ASSERT_EQ(ret, StatusCode::INVALID_ARGUMENTS);
}

/**
 * @tc.name: UnRegisterSurfaceOcclusionChangeCallback002
 * @tc.desc: Verify UnRegisterSurfaceOcclusionChangeCallback when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, UnRegisterSurfaceOcclusionChangeCallback002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto ret = agent->UnRegisterSurfaceOcclusionChangeCallback(0);
    ASSERT_EQ(ret, StatusCode::SUCCESS);
}

/**
 * @tc.name: CreatePixelMapFromSurfaceBuffer001
 * @tc.desc: Verify CreatePixelMapFromSurfaceBuffer when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, CreatePixelMapFromSurfaceBuffer001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    Rect rect;
    std::shared_ptr<Media::PixelMap> pixelMap = nullptr;
    auto ret = agent->CreatePixelMapFromSurfaceBuffer(nullptr, rect, GRAPHIC_ROTATE_NONE, false, pixelMap);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: CreatePixelMapFromSurfaceBuffer002
 * @tc.desc: Verify CreatePixelMapFromSurfaceBuffer with null buffer when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, CreatePixelMapFromSurfaceBuffer002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    Rect rect;
    std::shared_ptr<Media::PixelMap> pixelMap = nullptr;
    auto ret = agent->CreatePixelMapFromSurfaceBuffer(nullptr, rect, GRAPHIC_ROTATE_NONE, false, pixelMap);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: GetMemoryGraphic
 * @tc.desc: Verify GetMemoryGraphic when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, GetMemoryGraphic, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    MemoryGraphic memoryGraphic;
    agent->GetMemoryGraphic(0, memoryGraphic);
}

/**
 * @tc.name: NotifyPackageEvent
 * @tc.desc: Verify NotifyPackageEvent when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, NotifyPackageEvent, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::vector<std::string> packages;
    agent->NotifyPackageEvent(packages);
}

/**
 * @tc.name: SetLayerTop
 * @tc.desc: Verify SetLayerTop when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetLayerTop, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::string str;
    agent->SetLayerTop(str, false);
}

/**
 * @tc.name: GetTotalAppMemSize
 * @tc.desc: Verify GetTotalAppMemSize when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, GetTotalAppMemSize, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    float cpuMemSize = 0.f;
    float gpuMemSize = 0.f;
    agent->GetTotalAppMemSize(cpuMemSize, gpuMemSize);
}

/**
 * @tc.name: GetMemoryGraphics
 * @tc.desc: Verify GetMemoryGraphics when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, GetMemoryGraphics, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::vector<MemoryGraphic> memoryGraphics;
    agent->GetMemoryGraphics(memoryGraphics);
}

/**
 * @tc.name: GetMemoryGraphics_NullRenderEngine_ReturnInvalidValue
 * @tc.desc: Verify GetMemoryGraphics returns ERR_INVALID_VALUE when the render engine of the
 *     unified render thread is null, even though the pipeline is valid.
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, GetMemoryGraphics_NullRenderEngine_ReturnInvalidValue, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    renderPipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    // Keep uniRenderEngine_ null so GetRenderEngine() returns nullptr and the function bails out.
    RSUniRenderThread::Instance().uniRenderEngine_ = nullptr;

    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::vector<MemoryGraphic> memoryGraphics;
    ErrCode ret = agent->GetMemoryGraphics(memoryGraphics);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: GetMemoryGraphics_NullRenderContext_ReturnInvalidValue
 * @tc.desc: Verify GetMemoryGraphics returns ERR_INVALID_VALUE when the render engine exists but
 *     its render context is null.
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, GetMemoryGraphics_NullRenderContext_ReturnInvalidValue, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    renderPipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    // Provide a render engine whose render context is null.
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();
    ASSERT_NE(RSUniRenderThread::Instance().uniRenderEngine_, nullptr);
    RSUniRenderThread::Instance().uniRenderEngine_->renderContext_ = nullptr;

    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::vector<MemoryGraphic> memoryGraphics;
    ErrCode ret = agent->GetMemoryGraphics(memoryGraphics);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);

    // Clean up the engine so it does not leak into other tests sharing the singleton.
    RSUniRenderThread::Instance().uniRenderEngine_ = nullptr;
}

/**
 * @tc.name: GetMemoryGraphics_WithRenderContext_DependsOnUniRender
 * @tc.desc: Verify GetMemoryGraphics honors the unified-render switch once both the render engine
 *     and the render context are available. It returns ERR_OK under unified rendering, otherwise
 *     ERR_INVALID_VALUE.
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, GetMemoryGraphics_WithRenderContext_DependsOnUniRender, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(renderPipeline, nullptr);
    renderPipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    // Provide a render engine with a render context so the null-check passes.
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();
    ASSERT_NE(RSUniRenderThread::Instance().uniRenderEngine_, nullptr);
    RSUniRenderThread::Instance().uniRenderEngine_->renderContext_ = RenderContext::Create();

    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::vector<MemoryGraphic> memoryGraphics;
    ErrCode ret = agent->GetMemoryGraphics(memoryGraphics);
    if (RSUniRenderJudgement::IsUniRender()) {
        EXPECT_EQ(ret, ERR_OK);
    } else {
        EXPECT_EQ(ret, ERR_INVALID_VALUE);
    }

    // Clean up the engine so it does not leak into other tests sharing the singleton.
    RSUniRenderThread::Instance().uniRenderEngine_->renderContext_ = nullptr;
    RSUniRenderThread::Instance().uniRenderEngine_ = nullptr;
}

/**
 * @tc.name: CollectSurfaceBuffersByProcessId
 * @tc.desc: Verify CollectSurfaceBuffersByProcessId when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, CollectSurfaceBuffersByProcessId, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::vector<std::tuple<sptr<SurfaceBuffer>, std::string, RectI>> vec;
    agent->CollectSurfaceBuffersByProcessId(vec, 0);
}

/**
 * @tc.name: GetPixelMapByProcessId
 * @tc.desc: Verify GetPixelMapByProcessId when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, GetPixelMapByProcessId, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::vector<PixelMapInfo> vec;
    int32_t repCode;
    agent->GetPixelMapByProcessId(vec, 0, repCode);
}

/**
 * @tc.name: SetWatermark
 * @tc.desc: Verify SetWatermark when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetWatermark, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::string name;
    bool succ;
    agent->SetWatermark(0, name, nullptr, succ);
}

/**
 * @tc.name: ShowWatermark
 * @tc.desc: Verify ShowWatermark when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, ShowWatermark, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto img = std::make_shared<Media::PixelMap>();
    agent->ShowWatermark(img, false);
}

/**
 * @tc.name: SetForceRefresh
 * @tc.desc: Verify SetForceRefresh when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetForceRefresh, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::string str;
    agent->SetForceRefresh(str, false);
}

/**
 * @tc.name: NotifyScreenRefresh
 * @tc.desc: Verify NotifyScreenRefresh when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, NotifyScreenRefresh, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    agent->NotifyScreenRefresh(0);
}

/**
 * @tc.name: DoDump001
 * @tc.desc: Verify DoDump when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, DoDump001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::unordered_set<std::u16string> set;
    agent->DoDump(set, nullptr);
}

/**
 * @tc.name: DoDump002
 * @tc.desc: Verify DoDump when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, DoDump002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::unordered_set<std::u16string> set;
    agent->DoDump(set, nullptr);
}

/**
 * @tc.name: NotifyHwcEventToRender001
 * @tc.desc: Verify NotifyHwcEventToRender when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, NotifyHwcEventToRender001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::vector<int32_t> data;
    agent->NotifyHwcEventToRender(0, 0, data);
}

/**
 * @tc.name: NotifyHwcEventToRender002
 * @tc.desc: Verify NotifyHwcEventToRender when pipeline isn't null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, NotifyHwcEventToRender002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::vector<int32_t> data;
    agent->NotifyHwcEventToRender(0, 0, data);
}

/**
 * @tc.name: SetVmaCacheStatus
 * @tc.desc: Verify SetVmaCacheStatus when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetVmaCacheStatus, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    agent->SetVmaCacheStatus(false);
}

/**
 * @tc.name: SetBehindWindowFilterEnabled
 * @tc.desc: Verify SetBehindWindowFilterEnabled when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetBehindWindowFilterEnabled, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    agent->SetBehindWindowFilterEnabled(false);
}

/**
 * @tc.name: GetBehindWindowFilterEnabled
 * @tc.desc: Verify GetBehindWindowFilterEnabled when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, GetBehindWindowFilterEnabled, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    agent->GetBehindWindowFilterEnabled();
}

/**
 * @tc.name: SetApsConfigParams
 * @tc.desc: Verify SetApsConfigParams when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, SetApsConfigParams, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::unordered_map<std::string, std::string> params;
    for (uint32_t i = 0; i < 129; i++) {
        params["key" + std::to_string(i)] = "value" + std::to_string(i);
    }

    // null pipeline now returns INVALID_ARGUMENTS for all events
    EXPECT_EQ(agent->SetApsConfigParams(ApsEventType::HVE, params),
        static_cast<ErrCode>(StatusCode::INVALID_ARGUMENTS));
    EXPECT_EQ(agent->SetApsConfigParams(ApsEventType::SPLIT_LAYER, params),
        static_cast<ErrCode>(StatusCode::INVALID_ARGUMENTS));
}

/**
 * @tc.name: SetApsConfigParamsFilterCacheFrame001
 * @tc.desc: Verify SetApsConfigParams with FILTER_CACHE_FRAME event when pipeline is null or has no main thread
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, SetApsConfigParamsFilterCacheFrame001, TestSize.Level1)
{
    std::unordered_map<std::string, std::string> params = { { "BUNDLE_NAME", "com.test.demo" },
        { "FRAME_RATE", "30" } };
 
    std::shared_ptr<RSRenderPipeline> nullPipeline = nullptr;
    sptr<RSRenderPipelineAgent> nullAgent = sptr<RSRenderPipelineAgent>::MakeSptr(nullPipeline);
    ASSERT_NE(nullAgent, nullptr);
    EXPECT_EQ(nullAgent->SetApsConfigParams(ApsEventType::FILTER_CACHE_FRAME, params),
        static_cast<ErrCode>(StatusCode::INVALID_ARGUMENTS));
 
    // pipeline without main thread should return ERR_OK and not crash
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    std::unordered_map<std::string, std::string> emptyParams;
    EXPECT_EQ(agent->SetApsConfigParams(ApsEventType::FILTER_CACHE_FRAME, emptyParams), ERR_OK);
    EXPECT_EQ(agent->SetApsConfigParams(ApsEventType::FILTER_CACHE_FRAME, params), ERR_OK);
    // event that is neither HVE, SPLIT_LAYER nor FILTER_CACHE_FRAME falls through to the common ERR_OK return
    EXPECT_EQ(agent->SetApsConfigParams(ApsEventType::SWIPER_BOOST_OFF, params), ERR_OK);
}
 
/**
 * @tc.name: SetApsConfigParamsFilterCacheFrame002
 * @tc.desc: Verify SetApsConfigParams with FILTER_CACHE_FRAME event dispatches to real main thread
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, SetApsConfigParamsFilterCacheFrame002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = RSMainThread::Instance();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
 
    std::unordered_map<std::string, std::string> params = { { "BUNDLE_NAME", "com.test.demo" },
        { "FRAME_RATE", "30" } };
    EXPECT_EQ(agent->SetApsConfigParams(ApsEventType::FILTER_CACHE_FRAME, params), ERR_OK);
 
    // param without dot separator should also be handled
    std::unordered_map<std::string, std::string> noDotParams = { { "BUNDLE_NAME", "nodotparam" },
        { "FRAME_RATE", "60" } };
    EXPECT_EQ(agent->SetApsConfigParams(ApsEventType::FILTER_CACHE_FRAME, noDotParams), ERR_OK);
 
    renderPipeline->mainThread_ = nullptr;
}

/**
 * @tc.name: RegisterUIExtensionCallback
 * @tc.desc: Verify RegisterUIExtensionCallback when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterUIExtensionCallback, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    agent->RegisterUIExtensionCallback(0, 0, nullptr, 0);
}

/**
 * @tc.name: RegisterTypeface
 * @tc.desc: Verify RegisterTypeface when pipeline is null
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterTypeface, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::shared_ptr<Drawing::Typeface> typeface;
    agent->RegisterTypeface(0, typeface);
}

#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
/**
 * @tc.name: SubmitCanvasPreAllocatedBufferTest
 * @tc.desc: SubmitCanvasPreAllocatedBuffer Test
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SubmitCanvasPreAllocatedBufferTest, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    ASSERT_NE(mainThread_, nullptr);
    renderPipeline->mainThread_ = mainThread_;
    // nullptr buffer is valid (used for clearing pending buffer), should succeed
    auto ret = agent->SubmitCanvasPreAllocatedBuffer(1, nullptr, 1);
    EXPECT_EQ(ret, 0);
    // Duplicate nodeId + resetSurfaceIndex causes AddPendingBuffer to fail
    ret = agent->SubmitCanvasPreAllocatedBuffer(1, nullptr, 1);
    ASSERT_NE(ret, 0);
}

/**
 * @tc.name: SubmitCanvasPreAllocatedBuffer_NodeTypeCheck
 * @tc.desc: Verify SubmitCanvasPreAllocatedBuffer rejects non-CANVAS_DRAWING_NODE type
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SubmitCanvasPreAllocatedBuffer_NodeTypeCheck, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    ASSERT_NE(mainThread_, nullptr);
    renderPipeline->mainThread_ = mainThread_;
    // Register a non-CANVAS_DRAWING_NODE (SURFACE_NODE) in the node map
    pid_t pid = 1;
    NodeId surfaceNodeId = static_cast<NodeId>(pid) << 32 | 100;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceNodeId);
    mainThread_->GetContext().GetMutableNodeMap().RegisterRenderNode(surfaceNode);
    // nullptr buffer passes IsBufferConfigValid, execution reaches node type check
    auto ret = agent->SubmitCanvasPreAllocatedBuffer(surfaceNodeId, nullptr, 1);
    ASSERT_EQ(ret, INVALID_ARGUMENTS);
    mainThread_->GetContext().GetMutableNodeMap().UnregisterRenderNode(surfaceNodeId);
}

/**
 * @tc.name: SubmitCanvasPreAllocatedBuffer_InvalidBufferConfig
 * @tc.desc: Verify SubmitCanvasPreAllocatedBuffer rejects buffer with invalid config
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SubmitCanvasPreAllocatedBuffer_InvalidBufferConfig, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    ASSERT_NE(mainThread_, nullptr);
    renderPipeline->mainThread_ = mainThread_;
    // SurfaceBuffer::Create() has no handle, GetWidth()/GetHeight() return -1 -> IsBufferConfigValid fails
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    auto ret = agent->SubmitCanvasPreAllocatedBuffer(1, buffer, 1);
    ASSERT_EQ(ret, INVALID_ARGUMENTS);
}

/**
 * @tc.name: IsBufferConfigValid001
 * @tc.desc: Verify IsBufferConfigValid returns true for nullptr buffer
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, IsBufferConfigValid001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = nullptr;
    bool ret = RSRenderPipelineAgent::IsBufferConfigValid(buffer);
    EXPECT_TRUE(ret);
    ret = RSRenderPipelineAgent::IsBufferConfigValid(buffer);
    ASSERT_TRUE(ret);
}

/**
 * @tc.name: IsBufferConfigValid002
 * @tc.desc: Verify IsBufferConfigValid rejects buffer with invalid dimensions
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, IsBufferConfigValid002, TestSize.Level1)
{
    // SurfaceBuffer::Create() has no handle, GetWidth/Height return -1
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    EXPECT_LT(buffer->GetWidth(), 1);
    bool ret = RSRenderPipelineAgent::IsBufferConfigValid(buffer);
    ASSERT_FALSE(ret);
}

/**
 * @tc.name: IsBufferConfigValid003
 * @tc.desc: Verify IsBufferConfigValid rejects buffer with non-RGBA_8888 format
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, IsBufferConfigValid003, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    BufferHandle* handle = AllocateBufferHandle(0, 0);
    ASSERT_NE(handle, nullptr);
    handle->width = 100;
    handle->height = 100;
    handle->stride = 400;
    handle->size = 40000;
    handle->format = GRAPHIC_PIXEL_FMT_RGB_565;
    auto* impl = static_cast<SurfaceBufferImpl*>(buffer.GetRefPtr());
    impl->handle_ = handle;
    EXPECT_NE(buffer->GetFormat(), GRAPHIC_PIXEL_FMT_RGBA_8888);
    bool ret = RSRenderPipelineAgent::IsBufferConfigValid(buffer);
    impl->handle_ = nullptr;
    FreeBufferHandle(handle);
    ASSERT_FALSE(ret);
}

/**
 * @tc.name: IsBufferConfigValid004
 * @tc.desc: Verify IsBufferConfigValid rejects buffer with stride less than width * bpp
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, IsBufferConfigValid004, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    BufferHandle* handle = AllocateBufferHandle(0, 0);
    ASSERT_NE(handle, nullptr);
    handle->width = 100;
    handle->height = 100;
    handle->stride = 100; // stride < width * 4 = 400
    handle->size = 10000;
    handle->format = GRAPHIC_PIXEL_FMT_RGBA_8888;
    auto* impl = static_cast<SurfaceBufferImpl*>(buffer.GetRefPtr());
    impl->handle_ = handle;
    EXPECT_LT(buffer->GetStride(), buffer->GetWidth() * 4);
    bool ret = RSRenderPipelineAgent::IsBufferConfigValid(buffer);
    impl->handle_ = nullptr;
    FreeBufferHandle(handle);
    ASSERT_FALSE(ret);
}

/**
 * @tc.name: IsBufferConfigValid005
 * @tc.desc: Verify IsBufferConfigValid rejects buffer with size less than stride * height
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, IsBufferConfigValid005, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    BufferHandle* handle = AllocateBufferHandle(0, 0);
    ASSERT_NE(handle, nullptr);
    handle->width = 100;
    handle->height = 100;
    handle->stride = 400;
    handle->size = 100; // size < stride * height = 40000
    handle->format = GRAPHIC_PIXEL_FMT_RGBA_8888;
    auto* impl = static_cast<SurfaceBufferImpl*>(buffer.GetRefPtr());
    impl->handle_ = handle;
    uint64_t minSize = static_cast<uint64_t>(buffer->GetStride()) * static_cast<uint64_t>(buffer->GetHeight());
    EXPECT_LT(static_cast<uint64_t>(buffer->GetSize()), minSize);
    bool ret = RSRenderPipelineAgent::IsBufferConfigValid(buffer);
    impl->handle_ = nullptr;
    FreeBufferHandle(handle);
    ASSERT_FALSE(ret);
}

/**
 * @tc.name: IsBufferConfigValid006
 * @tc.desc: Verify IsBufferConfigValid accepts valid RGBA_8888 buffer
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, IsBufferConfigValid006, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    BufferHandle* handle = AllocateBufferHandle(0, 0);
    ASSERT_NE(handle, nullptr);
    handle->width = 100;
    handle->height = 100;
    handle->stride = 400;
    handle->size = 40000;
    handle->format = GRAPHIC_PIXEL_FMT_RGBA_8888;
    auto* impl = static_cast<SurfaceBufferImpl*>(buffer.GetRefPtr());
    impl->handle_ = handle;
    EXPECT_EQ(buffer->GetFormat(), GRAPHIC_PIXEL_FMT_RGBA_8888);
    bool ret = RSRenderPipelineAgent::IsBufferConfigValid(buffer);
    impl->handle_ = nullptr;
    FreeBufferHandle(handle);
    ASSERT_TRUE(ret);
}
#endif

/**
 * @tc.name: NotifyWindowModeTypeEvent001
 * @tc.desc: Verify NotifyWindowModeTypeEvent when pipeline is valid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, NotifyWindowModeTypeEvent001, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
 
    uint8_t windowModeType = 1;
    agent->NotifyWindowModeTypeEvent(windowModeType);
}
 
/**
 * @tc.name: NotifyWindowModeTypeEvent002
 * @tc.desc: Verify NotifyWindowModeTypeEvent when pipeline is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, NotifyWindowModeTypeEvent002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
 
    uint8_t windowModeType = 0;
    agent->NotifyWindowModeTypeEvent(windowModeType);
}

/**
 * @tc.name: SetHdrForceHwcEnabled_NullPipeline
 * @tc.desc: Test SetHdrForceHwcEnabled when rsRenderPipeline_ is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, SetHdrForceHwcEnabled_NullPipeline, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::string nodeIdStr = "test_node";
    ErrCode ret = agent->SetHdrForceHwcEnabled(nodeIdStr, true);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetHdrForceHwcEnabled_NullMainThread
 * @tc.desc: Test SetHdrForceHwcEnabled when GetMainThread() returns nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, SetHdrForceHwcEnabled_NullMainThread, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::string nodeIdStr = "test_node";
    ErrCode ret = agent->SetHdrForceHwcEnabled(nodeIdStr, true);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetHdrForceHwcEnabled_NormalCase
 * @tc.desc: Test SetHdrForceHwcEnabled
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, SetHdrForceHwcEnabled_NormalCase, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::string nodeIdStr = "test_node";
    ErrCode ret = agent->SetHdrForceHwcEnabled(nodeIdStr, true);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TriggerImmediateCleanup_NullPipeline_ReturnInvalidValue
 * @tc.desc: Verify TriggerImmediateCleanup returns ERR_INVALID_VALUE when pipeline is null.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, TriggerImmediateCleanup_NullPipeline_ReturnInvalidValue, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    ErrCode ret = agent->TriggerImmediateCleanup(1234);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetUifirstScale_NullPipeline_ReturnInvalidValue
 * @tc.desc: Verify SetUifirstScale returns ERR_INVALID_VALUE when pipeline is null.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SetUifirstScale_NullPipeline_ReturnInvalidValue, TestSize.Level1)

{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    constexpr float scaleFactor = 1.0f;
    ErrCode ret = agent->SetUifirstScale(scaleFactor);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetUifirstScale_InvalidScaleFactor_ReturnInvalidValue
 * @tc.desc: Verify SetUifirstScale returns ERR_INVALID_VALUE when scaleFactor is out of (0, 1] range.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SetUifirstScale_InvalidScaleFactor_ReturnInvalidValue, TestSize.Level1)

{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    constexpr float invalidScaleFactor = 1.5f;
    ErrCode ret = agent->SetUifirstScale(invalidScaleFactor);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetUifirstScale_ZeroScaleFactor_ReturnInvalidValue
 * @tc.desc: Verify SetUifirstScale returns ERR_INVALID_VALUE when scaleFactor is 0.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SetUifirstScale_ZeroScaleFactor_ReturnInvalidValue, TestSize.Level1)

{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    constexpr float scaleFactor = 0.0f;
    ErrCode ret = agent->SetUifirstScale(scaleFactor);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetUifirstScale_ValidPipeline_ReturnOk
 * @tc.desc: Verify SetUifirstScale returns ERR_OK when pipeline and mainThread exist.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SetUifirstScale_ValidPipeline_ReturnOk, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    constexpr float scaleFactor = 1.0f;
    ErrCode ret = agent->SetUifirstScale(scaleFactor);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetDelegateMode001
 * @tc.desc: Test SetDelegateMode when pipeline is null
 *           Branch: if (!pipeline) -> true
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SetDelegateMode001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    NodeId nodeId = 1000;
    bool result = agent->SetDelegateMode(nodeId, true, 1);
    EXPECT_FALSE(result);
}

/**
 * @tc.name: SetDelegateMode002
 * @tc.desc: Test SetDelegateMode when node is null
 *           Branch: if (!node || !node->GetRSSurfaceHandler()) -> true (node null)
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SetDelegateMode002, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    ASSERT_NE(mainThread_, nullptr);
    renderPipeline->mainThread_ = mainThread_;
    NodeId nonExistentNodeId = 99999;
    bool result = agent->SetDelegateMode(nonExistentNodeId, true, 1);
    EXPECT_TRUE(result);
}

/**
 * @tc.name: SetDelegateMode003
 * @tc.desc: Test SetDelegateMode when node->GetRSSurfaceHandler() is null
 *           Branch: if (!node || !node->GetRSSurfaceHandler()) -> true (GetRSSurfaceHandler null)
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SetDelegateMode003, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    ASSERT_NE(mainThread_, nullptr);
    renderPipeline->mainThread_ = mainThread_;
    NodeId nodeId = 1001;
    auto node = std::make_shared<RSSurfaceRenderNode>(nodeId);
    mainThread_->GetContext().nodeMap.RegisterRenderNode(node);
    node->surfaceHandler_ = nullptr;
    bool result = agent->SetDelegateMode(nodeId, true, 1);
    EXPECT_TRUE(result);
    mainThread_->GetContext().nodeMap.UnregisterRenderNode(nodeId);
}

/**
 * @tc.name: SetDelegateMode004
 * @tc.desc: Test SetDelegateMode when consumer is not null
 *           Branch: if (consumer) -> true
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SetDelegateMode004, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    ASSERT_NE(mainThread_, nullptr);
    renderPipeline->mainThread_ = mainThread_;
    NodeId nodeId = 1002;
    auto node = std::make_shared<RSSurfaceRenderNode>(nodeId);
    node->surfaceHandler_ = std::make_shared<RSSurfaceHandler>(nodeId);
    sptr<IConsumerSurface> consumer = IConsumerSurface::Create();
    node->surfaceHandler_->SetConsumer(consumer);
    mainThread_->GetContext().nodeMap.RegisterRenderNode(node);
    bool result = agent->SetDelegateMode(nodeId, true, 1);
    EXPECT_TRUE(result);
    mainThread_->GetContext().nodeMap.UnregisterRenderNode(nodeId);
}

/**
 * @tc.name: SetDelegateMode005
 * @tc.desc: Test SetDelegateMode when consumer is null
 *           Branch: if (consumer) -> false
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SetDelegateMode005, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    ASSERT_NE(mainThread_, nullptr);
    renderPipeline->mainThread_ = mainThread_;
    NodeId nodeId = 1003;
    auto node = std::make_shared<RSSurfaceRenderNode>(nodeId);
    node->surfaceHandler_ = std::make_shared<RSSurfaceHandler>(nodeId);
    node->surfaceHandler_->SetConsumer(nullptr);
    mainThread_->GetContext().nodeMap.RegisterRenderNode(node);
    bool result = agent->SetDelegateMode(nodeId, true, 1);
    EXPECT_TRUE(result);
    mainThread_->GetContext().nodeMap.UnregisterRenderNode(nodeId);
}

/**
 * @tc.name: SetDelegateMode006
 * @tc.desc: Test SetDelegateMode with valid node after task execution
 *           Branch: if (node && node->GetRSSurfaceHandler()) -> true, if (consumer) -> true
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SetDelegateMode006, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    ASSERT_NE(mainThread_, nullptr);
    renderPipeline->mainThread_ = mainThread_;
    NodeId nodeId = 1004;
    auto node = std::make_shared<RSSurfaceRenderNode>(nodeId);
    node->surfaceHandler_ = std::make_shared<RSSurfaceHandler>(nodeId);
    sptr<IConsumerSurface> consumer = IConsumerSurface::Create();
    node->surfaceHandler_->SetConsumer(consumer);
    mainThread_->GetContext().nodeMap.RegisterRenderNode(node);
    bool result = agent->SetDelegateMode(nodeId, true, 1);
    EXPECT_TRUE(result);
    mainThread_->GetContext().nodeMap.UnregisterRenderNode(nodeId);
}

/**
 * @tc.name: RegisterSurfaceTransactionListener001
 * @tc.desc: Test RegisterSurfaceTransactionListener basic function
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterSurfaceTransactionListener001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    sptr<RSISurfaceTransactionListener> listener = nullptr;
    uint64_t listenerId = 1;
    uint32_t pid = 1;
    uint32_t tid = 1;
    bool result = agent->RegisterSurfaceTransactionListener(listener, listenerId, pid, tid);
    EXPECT_FALSE(result);
}

/**
 * @tc.name: UnregisterSurfaceTransactionListener001
 * @tc.desc: Test UnregisterSurfaceTransactionListener basic function
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, UnregisterSurfaceTransactionListener001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    uint64_t listenerId = 1;
    bool result = agent->UnRegisterSurfaceTransactionListener(listenerId);
    EXPECT_FALSE(result);
}

/**
 * @tc.name: RegisterSurfaceNodeBufferReleaseListener001
 * @tc.desc: Test RegisterSurfaceNodeBufferReleaseListener basic function
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterSurfaceNodeBufferReleaseListener001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    pid_t pid = 1;
    sptr<RSISurfaceNodeBufferReleaseCallback> listener = nullptr;
    bool result = agent->RegisterSurfaceNodeBufferReleaseListener(pid, listener);
    EXPECT_FALSE(result);
}

/**
 * @tc.name: UnRegisterSurfaceNodeBufferReleaseListener001
 * @tc.desc: Test UnRegisterSurfaceNodeBufferReleaseListener basic function
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, UnRegisterSurfaceNodeBufferReleaseListener001, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    pid_t pid = 1;
    bool result = agent->UnRegisterSurfaceNodeBufferReleaseListener(pid);
    EXPECT_FALSE(result);
}

/**
 * @tc.name: RegisterTransactionDataCallback001
 * @tc.desc: Verify RegisterTransactionDataCallback binds callback to callingPid, trigger succeeds only
 *           when the trigger pid matches the registered callingPid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterTransactionDataCallback001, TestSize.Level1)
{
    constexpr uint64_t token = 0xABCD01;
    constexpr uint64_t timeStamp = 0x123401;
    constexpr pid_t registerPid = 4321;
    constexpr pid_t otherPid = 9876;
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = RSMainThread::Instance();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    sptr<RSTransactionDataCallbackStubMock> callback = sptr<RSTransactionDataCallbackStubMock>::MakeSptr();
    ASSERT_NE(callback, nullptr);
    agent->RegisterTransactionDataCallback(token, timeStamp, callback, registerPid);

    auto& manager = RSTransactionDataCallbackManager::Instance();
    // mismatched pid must not trigger the callback and the entry must be kept
    manager.TriggerTransactionDataCallback(token, timeStamp, otherPid);
    EXPECT_EQ(callback->onAfterProcessCount_, 0);
    {
        std::lock_guard<std::mutex> lock(manager.transactionDataCbMutex_);
        EXPECT_EQ(manager.transactionDataCallbacks_.count(std::make_pair(token, timeStamp)), 1u);
    }

    // matched pid triggers the callback and pops the entry
    manager.TriggerTransactionDataCallback(token, timeStamp, registerPid);
    EXPECT_EQ(callback->onAfterProcessCount_, 1);
    {
        std::lock_guard<std::mutex> lock(manager.transactionDataCbMutex_);
        EXPECT_EQ(manager.transactionDataCallbacks_.count(std::make_pair(token, timeStamp)), 0u);
    }
}

/**
 * @tc.name: SetRogScreenResolution_NullPipeline_ReturnInvalidValue
 * @tc.desc: Verify SetRogScreenResolution returns ERR_INVALID_VALUE when pipeline is null.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SetRogScreenResolution_NullPipeline_ReturnInvalidValue, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
 
    ScreenId screenId = 0;
    constexpr uint32_t width = 1080;
    constexpr uint32_t height = 1920;
    ErrCode ret = agent->SetRogScreenResolution(screenId, width, height, ScreenSamplingMode::DEVICE_DSS);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}
 
/**
 * @tc.name: SetRogScreenResolution_ValidPipeline_ReturnOk
 * @tc.desc: Verify SetRogScreenResolution returns ERR_OK when pipeline exists.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SetRogScreenResolution_ValidPipeline_ReturnOk, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    mainThread->handler_->eventRunner_->Run();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
 
    auto context = mainThread->context_;
    ASSERT_NE(context, nullptr);
    constexpr ScreenId testScreenId = 0xFFFF;
    std::shared_ptr<RSScreenRenderNode> testScreenNode =
        std::make_shared<RSScreenRenderNode>(DEFAULT_ID, testScreenId, context);
    context->nodeMap.RegisterRenderNode(testScreenNode);
 
    ScreenId screenId = testScreenId;
    constexpr uint32_t width = 1080;
    constexpr uint32_t height = 1920;
    ErrCode ret = agent->SetRogScreenResolution(screenId, width, height, ScreenSamplingMode::DEVICE_DSS);
    EXPECT_EQ(ret, ERR_OK);
 
    while (!mainThread->handler_->IsIdle()) {
        usleep(1000);
    }
 
    context->nodeMap.UnregisterRenderNode(DEFAULT_ID);
    mainThread->handler_->RemoveAllEvents();
    mainThread->handler_->eventRunner_->Stop();
}
 
/**
 * @tc.name: UpdateScreenNodesResolution_MatchingScreenId
 * @tc.desc: Verify UpdateScreenNodesResolution updates screen node when screenId matches.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, UpdateScreenNodesResolution_MatchingScreenId, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    auto context = mainThread->context_;
    ASSERT_NE(context, nullptr);
 
    constexpr ScreenId testScreenId = 0xFFFF;
    std::shared_ptr<RSScreenRenderNode> testScreenNode =
        std::make_shared<RSScreenRenderNode>(DEFAULT_ID, testScreenId, context);
    context->nodeMap.RegisterRenderNode(testScreenNode);
 
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
 
    auto& nodeMap = context->GetMutableNodeMap();
    constexpr uint32_t width = 1920;
    constexpr uint32_t height = 1080;
    agent->UpdateScreenNodesResolution(nodeMap, testScreenId, width, height, ScreenSamplingMode::DEVICE_DSS);
 
    context->nodeMap.UnregisterRenderNode(DEFAULT_ID);
}
 
/**
 * @tc.name: UpdateScreenNodesResolution_NonMatchingScreenId
 * @tc.desc: Verify UpdateScreenNodesResolution does nothing when screenId does not match.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, UpdateScreenNodesResolution_NonMatchingScreenId, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    auto context = mainThread->context_;
    ASSERT_NE(context, nullptr);
 
    constexpr ScreenId testScreenId = 0xFFFF;
    std::shared_ptr<RSScreenRenderNode> testScreenNode =
        std::make_shared<RSScreenRenderNode>(DEFAULT_ID, testScreenId, context);
    context->nodeMap.RegisterRenderNode(testScreenNode);
 
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
 
    auto& nodeMap = context->GetMutableNodeMap();
    constexpr ScreenId differentScreenId = 0x0000;
    constexpr uint32_t width = 1920;
    constexpr uint32_t height = 1080;
    agent->UpdateScreenNodesResolution(nodeMap, differentScreenId, width, height, ScreenSamplingMode::DEVICE_DSS);
 
    context->nodeMap.UnregisterRenderNode(DEFAULT_ID);
}
 
/**
 * @tc.name: AdjustBootAnimationBounds_NullNode
 * @tc.desc: Verify AdjustBootAnimationBounds returns early when node is null.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, AdjustBootAnimationBounds_NullNode, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    auto context = mainThread->context_;
    ASSERT_NE(context, nullptr);
 
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
 
    auto& nodeMap = context->GetMutableNodeMap();
    constexpr uint32_t width = 1920;
    constexpr uint32_t height = 1080;
    agent->AdjustBootAnimationBounds(nodeMap, width, height);
}
 
/**
 * @tc.name: SetBootAnimationBounds_NullNode
 * @tc.desc: Verify SetBootAnimationBounds returns early when node is null.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, SetBootAnimationBounds_NullNode, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
 
    constexpr uint32_t width = 1920;
    constexpr uint32_t height = 1080;
    agent->SetBootAnimationBounds(nullptr, width, height);
}
 
/**
 * @tc.name: AdjustBootAnimationBounds_WithBootAnimationNode
 * @tc.desc: Verify AdjustBootAnimationBounds processes node with boot animation.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, AdjustBootAnimationBounds_WithBootAnimationNode, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    auto context = mainThread->context_;
    ASSERT_NE(context, nullptr);
 
    constexpr NodeId surfaceNodeId = 200;
    RSSurfaceRenderNodeConfig config = {
        .id = surfaceNodeId,
        .name = "BootAnimationSurface",
        .bundleName = "boot.animation",
    };
    std::shared_ptr<RSSurfaceRenderNode> bootAnimNode =
        std::make_shared<RSSurfaceRenderNode>(config, context);
    ASSERT_NE(bootAnimNode, nullptr);
    bootAnimNode->SetBootAnimation(true);
    context->nodeMap.RegisterRenderNode(bootAnimNode);
 
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
 
    auto& nodeMap = context->GetMutableNodeMap();
    constexpr uint32_t width = 1920;
    constexpr uint32_t height = 1080;
    agent->AdjustBootAnimationBounds(nodeMap, width, height);
 
    context->nodeMap.UnregisterRenderNode(surfaceNodeId);
}

/**
 * @tc.name: OnGlobalBlacklistChangedWithValidPipeline
 * @tc.desc: Test OnGlobalBlacklistChanged with valid pipeline and ScreenSpecialLayerParam
 * @tc.type: FUNC
 * @tc.require: issue25079
 */
HWTEST_F(RSRenderPipelineAgentTest, OnGlobalBlacklistChangedWithValidPipeline, TestSize.Level2)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    if (mainThread_->renderThreadParams_ == nullptr) {
        mainThread_->renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    }
 
    agent->OnGlobalBlacklistChanged({});
    ASSERT_EQ(GetGlobalBlackListOnMainThread().size(), 0);
}

/**
 * @tc.name: GlobalBlackList_NullPipeline_ReturnInvalidValue
 * @tc.desc: Verify Set/Add/RemoveGlobalBlackList return ERR_INVALID_VALUE when pipeline is null
 * @tc.type: FUNC
 * @tc.require: issue26140
 */
HWTEST_F(RSRenderPipelineAgentTest, GlobalBlackList_NullPipeline_ReturnInvalidValue, TestSize.Level2)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::vector<NodeId> blackList = {DEFAULT_ID};
    ASSERT_EQ(agent->SetGlobalBlackList(blackList), ERR_INVALID_VALUE);
    ASSERT_EQ(agent->AddGlobalBlackList(blackList), ERR_INVALID_VALUE);
    ASSERT_EQ(agent->RemoveGlobalBlackList(blackList), ERR_INVALID_VALUE);
}

/**
 * @tc.name: GlobalBlackList_ValidPipeline_SetAddRemove
 * @tc.desc: Verify Set/Add/RemoveGlobalBlackList update the render-side global blacklist with valid pipeline
 * @tc.type: FUNC
 * @tc.require: issue26140
 */
HWTEST_F(RSRenderPipelineAgentTest, GlobalBlackList_ValidPipeline_SetAddRemove, TestSize.Level2)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    if (mainThread_->renderThreadParams_ == nullptr) {
        mainThread_->renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    }

    ASSERT_EQ(agent->SetGlobalBlackList({DEFAULT_ID}), ERR_OK);

    ASSERT_EQ(agent->AddGlobalBlackList({DEFAULT_ID + 1}), ERR_OK);

    ASSERT_EQ(agent->RemoveGlobalBlackList({DEFAULT_ID, DEFAULT_ID + 1}), ERR_OK);
}

/**
 * @tc.name: GlobalBlackList_OverMaxInputSize_ReturnInvalidValue
 * @tc.desc: Verify Set/Add/RemoveGlobalBlackList reject input larger than MAX_SPECIAL_LAYER_NUM
 * @tc.type: FUNC
 * @tc.require: issue26140
 */
HWTEST_F(RSRenderPipelineAgentTest, GlobalBlackList_OverMaxInputSize_ReturnInvalidValue, TestSize.Level2)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::vector<NodeId> overSizedBlackList;
    for (NodeId nodeId = 0; nodeId <= MAX_SPECIAL_LAYER_NUM; nodeId++) {
        overSizedBlackList.push_back(nodeId + 1);
    }
    ASSERT_EQ(agent->SetGlobalBlackList(overSizedBlackList), ERR_INVALID_VALUE);
    ASSERT_EQ(agent->AddGlobalBlackList(overSizedBlackList), ERR_INVALID_VALUE);
    ASSERT_EQ(agent->RemoveGlobalBlackList(overSizedBlackList), ERR_INVALID_VALUE);
}

/**
 * @tc.name: AddGlobalBlackList_AccumulatedOverMaxSize_NotInserted
 * @tc.desc: Verify AddGlobalBlackList skips insertion when accumulated size exceeds MAX_SPECIAL_LAYER_NUM
 * @tc.type: FUNC
 * @tc.require: issue26140
 */
HWTEST_F(RSRenderPipelineAgentTest, AddGlobalBlackList_AccumulatedOverMaxSize_NotInserted, TestSize.Level2)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);
    if (mainThread_->renderThreadParams_ == nullptr) {
        mainThread_->renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    }

    std::vector<NodeId> fullBlackList;
    for (NodeId nodeId = 0; nodeId < MAX_SPECIAL_LAYER_NUM; nodeId++) {
        fullBlackList.push_back(nodeId + 1);
    }
    ASSERT_EQ(agent->SetGlobalBlackList(fullBlackList), ERR_OK);

    constexpr NodeId extraNodeId = 90003;
    ASSERT_EQ(agent->AddGlobalBlackList({extraNodeId}), ERR_OK);
    ASSERT_EQ(GetGlobalBlackListOnMainThread().size(), MAX_SPECIAL_LAYER_NUM);
}

/**
 * @tc.name: AuthorizeUIExtensionPidNullPipeline
 * @tc.desc: Verify AuthorizeUIExtensionPid returns ERR_INVALID_VALUE when pipeline is null.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, AuthorizeUIExtensionPidNullPipeline, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    constexpr pid_t hostPid = 6100;
    constexpr pid_t guestPid = 6200;
    NodeId nodeId = (static_cast<NodeId>(hostPid) << 32) | 1;
    EXPECT_EQ(agent->AuthorizeUIExtensionPid(nodeId, guestPid, true, true, false), ERR_INVALID_VALUE);
}

/**
 * @tc.name: AuthorizeUIExtensionPidSingleProcessNoGuestConnection
 * @tc.desc: Verify authorize/revoke succeed without any guest client-to-render connection when the
 *           guest-connection check is disabled (single-process pipeline, e.g. divided render where
 *           clients never call CreateRenderConnection).
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, AuthorizeUIExtensionPidSingleProcessNoGuestConnection, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    constexpr pid_t hostPid = 6101;
    constexpr pid_t guestPid = 6201;
    NodeId nodeId = (static_cast<NodeId>(hostPid) << 32) | 1;
    auto& nodeMap = mainThread_->GetContext().GetMutableNodeMap();

    EXPECT_EQ(agent->AuthorizeUIExtensionPid(nodeId, guestPid, true, true, false), ERR_OK);
    EXPECT_TRUE(nodeMap.IsUIExtensionAuthorized(nodeId, guestPid));
    EXPECT_EQ(agent->AuthorizeUIExtensionPid(nodeId, guestPid, false, true, false), ERR_OK);
    EXPECT_FALSE(nodeMap.IsUIExtensionAuthorized(nodeId, guestPid));
}

/**
 * @tc.name: AuthorizeUIExtensionPidMultiProcessGuestConnectionRequired
 * @tc.desc: Verify authorize is skipped when the guest has no client-to-render connection in this
 *           process while the guest-connection check is enabled (multi-process render subprocess),
 *           and takes effect once the guest connection is added.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, AuthorizeUIExtensionPidMultiProcessGuestConnectionRequired, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    constexpr pid_t hostPid = 6102;
    constexpr pid_t guestPid = 6202;
    constexpr uint64_t tokenMaskId = 1;
    NodeId nodeId = (static_cast<NodeId>(hostPid) << 32) | 1;
    auto& nodeMap = mainThread_->GetContext().GetMutableNodeMap();

    // guest has no client-to-render connection: authorize is skipped without failing
    EXPECT_EQ(agent->AuthorizeUIExtensionPid(nodeId, guestPid, true, true, true), ERR_OK);
    EXPECT_FALSE(nodeMap.IsUIExtensionAuthorized(nodeId, guestPid));

    // after the guest establishes its connection, authorize takes effect
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    sptr<IRemoteObject> tokenObj = token->AsObject();
    sptr<RSIClientToRenderConnection> guestConn =
        new RSClientToRenderConnection(guestPid, nullptr, tokenObj);
    auto addResult = agent->AddConnection(guestPid, tokenMaskId, tokenObj, guestConn);
    EXPECT_NE(addResult.first, nullptr);

    EXPECT_EQ(agent->AuthorizeUIExtensionPid(nodeId, guestPid, true, true, true), ERR_OK);
    EXPECT_TRUE(nodeMap.IsUIExtensionAuthorized(nodeId, guestPid));
    EXPECT_EQ(agent->AuthorizeUIExtensionPid(nodeId, guestPid, false, true, true), ERR_OK);
    EXPECT_FALSE(nodeMap.IsUIExtensionAuthorized(nodeId, guestPid));

    EXPECT_TRUE(agent->RemoveConnection(guestPid, token));
}

class MockSyncTask : public RSSyncTask {
public:
    explicit MockSyncTask(uint64_t timeoutNS) : RSSyncTask(timeoutNS) {}
    bool Marshalling(Parcel&) const override { return true; }
    bool CheckHeader(Parcel&) const override { return true; }
    bool ReadFromParcel(Parcel&) override { return true; }
    void Process(RSContext&) override { success_ = true; }
};

class MockSyncTaskWithReply : public RSSyncTask {
public:
    explicit MockSyncTaskWithReply(uint64_t timeoutNS) : RSSyncTask(timeoutNS) {}
    bool Marshalling(Parcel& parcel) const override { return parcel.WriteInt32(magicValue); }
    bool CheckHeader(Parcel&) const override { return true; }
    bool ReadFromParcel(Parcel&) override { return true; }
    void Process(RSContext&) override { success_ = true; }
    static constexpr int32_t magicValue = 42;
};

class MockSyncTaskMarshalFail : public RSSyncTask {
public:
    explicit MockSyncTaskMarshalFail(uint64_t timeoutNS) : RSSyncTask(timeoutNS) {}
    bool Marshalling(Parcel&) const override { return false; }
    bool CheckHeader(Parcel&) const override { return true; }
    bool ReadFromParcel(Parcel&) override { return true; }
    void Process(RSContext&) override { success_ = true; }
};

class MockSyncTaskGated : public RSSyncTask {
public:
    explicit MockSyncTaskGated(uint64_t timeoutNS) : RSSyncTask(timeoutNS) {}
    bool Marshalling(Parcel& parcel) const override { return parcel.WriteInt32(magicValue); }
    bool CheckHeader(Parcel&) const override { return true; }
    bool ReadFromParcel(Parcel&) override { return true; }
    void Process(RSContext&) override
    {
        started_.store(true, std::memory_order_release);
        gate_->get_future().wait();
        success_ = true;
        finished_.store(true, std::memory_order_release);
    }
    static constexpr int32_t magicValue = 42;
    std::atomic<bool> started_{false};
    std::atomic<bool> finished_{false};
    std::shared_ptr<std::promise<void>> gate_ = std::make_shared<std::promise<void>>();
};

/**
 * @tc.name: ExecuteSynchronousTask_NullTask_NoCrash
 * @tc.desc: Verify ExecuteSynchronousTask does not crash when task is null
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, ExecuteSynchronousTask_NullTask_NoCrash, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    agent->ExecuteSynchronousTask(nullptr, nullptr);
}

/**
 * @tc.name: ExecuteSynchronousTask_NullPipeline_TaskNotExecuted
 * @tc.desc: Verify ExecuteSynchronousTask does not execute task when pipeline is null
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, ExecuteSynchronousTask_NullPipeline_TaskNotExecuted, TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto task = std::make_shared<MockSyncTask>(1000000000);
    agent->ExecuteSynchronousTask(task, nullptr);
    EXPECT_FALSE(task->IsSuccess());
}

/**
 * @tc.name: ExecuteSynchronousTask_NormalPath_TaskExecuted
 * @tc.desc: Verify ExecuteSynchronousTask executes task when it completes before timeout
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, ExecuteSynchronousTask_NormalPath_TaskExecuted, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto task = std::make_shared<MockSyncTask>(1000000000);
    agent->ExecuteSynchronousTask(task, nullptr);
    EXPECT_TRUE(task->IsSuccess());
}

/**
 * @tc.name: ExecuteSynchronousTask_Timeout_TaskNotExecuted
 * @tc.desc: Verify ExecuteSynchronousTask skips Process() when timeout occurs
 *           before the task is picked up by the main thread, and returns ERR_TIMED_OUT
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, ExecuteSynchronousTask_Timeout_TaskNotExecuted, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto blockDone = std::make_shared<std::promise<void>>();
    auto blockFuture = blockDone->get_future();
    mainThread_->handler_->PostTask([blockDone]() {
        blockDone->set_value();
        usleep(200000);
    });
    blockFuture.wait();

    auto task = std::make_shared<MockSyncTask>(1000000);
    auto ret = agent->ExecuteSynchronousTask(task, nullptr);
    EXPECT_EQ(ret, ERR_TIMED_OUT);
    EXPECT_FALSE(task->IsSuccess());
}

/**
 * @tc.name: ExecuteSynchronousTask_NullMainThread_TaskNotExecuted
 * @tc.desc: Verify ExecuteSynchronousTask returns ERR_INVALID_VALUE when mainThread is null
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, ExecuteSynchronousTask_NullMainThread_TaskNotExecuted, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto task = std::make_shared<MockSyncTask>(1000000000);
    auto ret = agent->ExecuteSynchronousTask(task, nullptr);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
    EXPECT_FALSE(task->IsSuccess());
}

/**
 * @tc.name: ExecuteSynchronousTask_WithReplyParcel_MarshallingSucceeds
 * @tc.desc: Verify Marshalling runs on the main thread and reply parcel has data
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, ExecuteSynchronousTask_WithReplyParcel_MarshallingSucceeds, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto replyParcel = std::make_shared<Parcel>();
    auto task = std::make_shared<MockSyncTaskWithReply>(1000000000);
    auto ret = agent->ExecuteSynchronousTask(task, replyParcel);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(task->IsSuccess());
    EXPECT_GT(replyParcel->GetDataSize(), 0);
    replyParcel->RewindRead(0);
    EXPECT_EQ(replyParcel->ReadInt32(), MockSyncTaskWithReply::magicValue);
}

/**
 * @tc.name: ExecuteSynchronousTask_WithReplyParcel_MarshallingFails
 * @tc.desc: Verify ExecuteSynchronousTask returns ERR_INVALID_STATE when Marshalling fails
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, ExecuteSynchronousTask_WithReplyParcel_MarshallingFails, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto replyParcel = std::make_shared<Parcel>();
    auto task = std::make_shared<MockSyncTaskMarshalFail>(1000000000);
    auto ret = agent->ExecuteSynchronousTask(task, replyParcel);
    EXPECT_EQ(ret, ERR_INVALID_STATE);
    EXPECT_TRUE(task->IsSuccess());
}

/**
 * @tc.name: ExecuteSynchronousTask_WithReplyParcel_Timeout_NoCrash
 * @tc.desc: Verify no crash when reply parcel is set and timeout occurs before main thread starts
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, ExecuteSynchronousTask_WithReplyParcel_Timeout_NoCrash, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto blockDone = std::make_shared<std::promise<void>>();
    auto blockFuture = blockDone->get_future();
    mainThread_->handler_->PostTask([blockDone]() {
        blockDone->set_value();
        usleep(200000);
    });
    blockFuture.wait();

    auto replyParcel = std::make_shared<Parcel>();
    auto task = std::make_shared<MockSyncTaskWithReply>(1000000);
    auto ret = agent->ExecuteSynchronousTask(task, replyParcel);
    EXPECT_EQ(ret, ERR_TIMED_OUT);
    EXPECT_FALSE(task->IsSuccess());
}

/**
 * @tc.name: ExecuteSynchronousTask_WithReplyParcel_TimeoutMainThreadStarted_NoCrash
 * @tc.desc: Verify no UAF when timeout occurs after main thread started;
 *           shared_ptr keeps Parcel alive, Marshalling completes safely
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, ExecuteSynchronousTask_WithReplyParcel_TimeoutMainThreadStarted_NoCrash,
    TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    auto replyParcel = std::make_shared<Parcel>();
    auto task = std::make_shared<MockSyncTaskGated>(200000000);
    auto ret = agent->ExecuteSynchronousTask(task, replyParcel);
    EXPECT_EQ(ret, ERR_TIMED_OUT);
    EXPECT_TRUE(task->started_.load(std::memory_order_acquire));
    EXPECT_FALSE(task->finished_.load(std::memory_order_acquire));

    // Release gate; main thread finishes Process + Marshalling while IPC thread
    // has already returned. shared_ptr keeps Parcel alive — verify data is valid.
    task->gate_->set_value();
    for (int i = 0; i < 100 && !task->finished_.load(std::memory_order_acquire); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    ASSERT_TRUE(task->finished_.load(std::memory_order_acquire));
    EXPECT_GT(replyParcel->GetDataSize(), 0);
    replyParcel->RewindRead(0);
    EXPECT_EQ(replyParcel->ReadInt32(), MockSyncTaskGated::magicValue);
}

/**
 * @tc.name: GetMemoryGraphics_FiltersPid0AndSelfPid
 * @tc.desc: Verify GetMemoryGraphics filters pid=0 and self pid from snapshot without crash.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineAgentTest, GetMemoryGraphics_FiltersPid0AndSelfPid, TestSize.Level1)
{
    pid_t selfPid = getpid();
    pid_t normalPid = 99001;
    size_t testSize = 1024;

    MemorySnapshot::Instance().AddCpuMemory(0, testSize);
    MemorySnapshot::Instance().AddCpuMemory(selfPid, testSize);
    MemorySnapshot::Instance().AddCpuMemory(normalPid, testSize);

    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::vector<MemoryGraphic> memoryGraphics;
    ErrCode ret = agent->GetMemoryGraphics(memoryGraphics);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);

    std::unordered_map<pid_t, MemorySnapshotInfo> snapshotMap;
    MemorySnapshot::Instance().GetMemorySnapshot(snapshotMap);
    EXPECT_TRUE(snapshotMap.find(0) != snapshotMap.end());
    EXPECT_TRUE(snapshotMap.find(selfPid) != snapshotMap.end());
    EXPECT_TRUE(snapshotMap.find(normalPid) != snapshotMap.end());

    std::set<pid_t> exitedPids = {0, selfPid, normalPid};
    MemorySnapshot::Instance().EraseSnapshotInfoByPid(exitedPids);
}

/**
 * @tc.name: RegisterSurfaceOcclusionChangeCallback003
 * @tc.desc: Verify RegisterSurfaceOcclusionChangeCallback rejects invalid arguments
 * @tc.type: FUNC
 * @tc.require: issue26722
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterSurfaceOcclusionChangeCallback003, TestSize.Level1)
{
    constexpr pid_t pid = 2001;
    NodeId id = 0;
    sptr<RSISurfaceOcclusionChangeCallback> callback = new RSSurfaceOcclusionChangeCallbackStubMock();
    std::vector<float> partitionPoints;

    std::shared_ptr<RSRenderPipeline> nullPipeline = nullptr;
    sptr<RSRenderPipelineAgent> nullAgent = sptr<RSRenderPipelineAgent>::MakeSptr(nullPipeline);
    ASSERT_NE(nullAgent, nullptr);
    EXPECT_EQ(nullAgent->RegisterSurfaceOcclusionChangeCallback(id, pid, callback, partitionPoints),
        static_cast<int32_t>(StatusCode::INVALID_ARGUMENTS));

    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    sptr<RSISurfaceOcclusionChangeCallback> nullCallback = nullptr;
    EXPECT_EQ(agent->RegisterSurfaceOcclusionChangeCallback(id, pid, nullCallback, partitionPoints),
        static_cast<int32_t>(StatusCode::INVALID_ARGUMENTS));

    std::vector<float> tooManyPoints(MAX_PARTITION_POINTS + 1, 0.5f);
    EXPECT_EQ(agent->RegisterSurfaceOcclusionChangeCallback(id, pid, callback, tooManyPoints),
        static_cast<int32_t>(StatusCode::INVALID_ARGUMENTS));
    EXPECT_EQ(mainThread_->surfaceOcclusionListeners_.size(), 0);
}

/**
 * @tc.name: RegisterSurfaceOcclusionChangeCallback004
 * @tc.desc: Verify RegisterSurfaceOcclusionChangeCallback reports the per-pid quota to IPC callers
 * @tc.type: FUNC
 * @tc.require: issue26722
 */
HWTEST_F(RSRenderPipelineAgentTest, RegisterSurfaceOcclusionChangeCallback004, TestSize.Level1)
{
    constexpr pid_t fullPid = 2002;
    constexpr pid_t otherPid = 2003;
    constexpr size_t perPidLimit = 256;
    NodeId id = 0;
    sptr<RSISurfaceOcclusionChangeCallback> callback = new RSSurfaceOcclusionChangeCallbackStubMock();
    std::vector<float> partitionPoints;

    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    for (size_t i = 0; i < perPidLimit; ++i) {
        EXPECT_EQ(agent->RegisterSurfaceOcclusionChangeCallback(id++, fullPid, callback, partitionPoints),
            static_cast<int32_t>(StatusCode::SUCCESS));
    }
    EXPECT_EQ(agent->RegisterSurfaceOcclusionChangeCallback(id++, fullPid, callback, partitionPoints),
        static_cast<int32_t>(StatusCode::INVALID_ARGUMENTS));
    EXPECT_EQ(agent->RegisterSurfaceOcclusionChangeCallback(id++, otherPid, callback, partitionPoints),
        static_cast<int32_t>(StatusCode::SUCCESS));

    mainThread_->ClearSurfaceOcclusionChangeCallback(fullPid);
    mainThread_->ClearSurfaceOcclusionChangeCallback(otherPid);
    EXPECT_EQ(mainThread_->surfaceOcclusionListeners_.size(), 0);
    EXPECT_TRUE(mainThread_->surfaceOcclusionListenerCount_.empty());
}

/**
 * @tc.name: SetApsConfigParams_LTPO_InvalidEnum
 * @tc.desc: Test SetApsConfigParams covers: (1) ApsEventType::SELF_DRAWING_LTPO; (2) invalid enum value
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, SetApsConfigParams_LTPO_InvalidEnum, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    std::unordered_map<std::string, std::string> params = { { "key", "value" } };

    // Branch 1: event == ApsEventType::SELF_DRAWING_LTPO, triggers SetAdapterLtpoConfig
    renderPipeline->mainThread_ = mainThread_;
    auto ret1 = agent->SetApsConfigParams(ApsEventType::SELF_DRAWING_LTPO, params);
    EXPECT_EQ(ret1, ERR_OK);
    usleep(DEFAULT_TIME);

    // Branch 2: invalid enum value (100), falls through to return ERR_OK
    auto ret2 = agent->SetApsConfigParams(static_cast<ApsEventType>(100), params);
    EXPECT_EQ(ret2, ERR_OK);
}

/**
 * @tc.name: SetApsConfigParams_VCLD_SetSurfaceOpaqueType
 * @tc.desc: Verify SetApsConfigParams with ApsEventType::VCLD posts a task that stores the
 *           surface opaque type in RsCommonHook when FF_SURF exists in params
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, SetApsConfigParams_VCLD_SetSurfaceOpaqueType, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    RsCommonHook::Instance().SetSurfaceOpaqueType("");
    std::unordered_map<std::string, std::string> params = { { "FF_SURF", "video" } };
    ErrCode ret = agent->SetApsConfigParams(ApsEventType::VCLD, params);
    EXPECT_EQ(ret, ERR_OK);

    // Flush the main thread queue so the posted task has run before asserting
    RSMainThread::Instance()->PostSyncTask([]() {});
    EXPECT_FALSE(RsCommonHook::Instance().GetSurfaceOpaqueType().empty());
    RsCommonHook::Instance().SetSurfaceOpaqueType("");
}

#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
/**
 * @tc.name: ReleaseGpuMemory_NullPipeline
 * @tc.desc: Verify ReleaseGpuMemory returns safely when the pipeline is null.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, ReleaseGpuMemory_NullPipeline, TestSize.Level2)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    EXPECT_NO_FATAL_FAILURE(agent->ReleaseGpuMemory(DEFAULT_ID, GpuMemoryType::MIPMAP_AND_IMAGE_GPU));
}

/**
 * @tc.name: ReleaseGpuMemory_ValidPipeline
 * @tc.desc: Verify ReleaseGpuMemory posts a main thread task that exits safely when the node is missing.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, ReleaseGpuMemory_ValidPipeline, TestSize.Level2)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    constexpr NodeId unregisteredNodeId = 1000401;
    EXPECT_NO_FATAL_FAILURE(agent->ReleaseGpuMemory(unregisteredNodeId, GpuMemoryType::MIPMAP_AND_IMAGE_GPU));
    RSMainThread::Instance()->PostSyncTask([]() {});
}

/**
 * @tc.name: ReleaseGpuMemory_NonScbWindow_NoCleanup
 * @tc.desc: Verify ReleaseGpuMemory does not clean image info for a non-SCB window node.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, ReleaseGpuMemory_NonScbWindow_NoCleanup, TestSize.Level2)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    constexpr NodeId nodeId = 1000402;
    RSSurfaceRenderNodeConfig config = {
        .id = nodeId,
        .surfaceWindowType = SurfaceWindowType::DEFAULT_WINDOW,
    };
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, mainThread_->context_);
    ASSERT_NE(surfaceNode, nullptr);
    auto& nodeMap = mainThread_->GetContext().GetMutableNodeMap();
    ASSERT_TRUE(nodeMap.RegisterRenderNode(surfaceNode));

    auto& imageCache = RSImageCache::Instance();
    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        imageCache.rsImageInfoMap[nodeId] = {};
    }

    agent->ReleaseGpuMemory(nodeId, GpuMemoryType::MIPMAP_AND_IMAGE_GPU);
    RSMainThread::Instance()->PostSyncTask([]() {});

    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        EXPECT_EQ(imageCache.rsImageInfoMap.count(nodeId), 1u);
        imageCache.rsImageInfoMap.erase(nodeId);
    }
    nodeMap.UnregisterRenderNode(nodeId);
}
#endif

/**
 * @tc.name: SetApsConfigParams_VCLD_NoFFSurf_KeepOpaqueType
 * @tc.desc: Verify SetApsConfigParams with ApsEventType::VCLD does not change the stored
 *           opaque type when FF_SURF is absent from params
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, SetApsConfigParams_VCLD_NoFFSurf_KeepOpaqueType, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    RsCommonHook::Instance().SetSurfaceOpaqueType("video");
    std::unordered_map<std::string, std::string> params = { { "OTHER_KEY", "value" } };
    ErrCode ret = agent->SetApsConfigParams(ApsEventType::VCLD, params);
    EXPECT_EQ(ret, ERR_OK);

    RSMainThread::Instance()->PostSyncTask([]() {});
    EXPECT_EQ(RsCommonHook::Instance().GetSurfaceOpaqueType(), "video");
    RsCommonHook::Instance().SetSurfaceOpaqueType("");
}

/**
 * @tc.name: SetApsConfigParams_VCLD_EmptyParams_KeepOpaqueType
 * @tc.desc: Verify SetApsConfigParams with ApsEventType::VCLD and empty params returns ERR_OK
 *           without touching the stored opaque type
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, SetApsConfigParams_VCLD_EmptyParams_KeepOpaqueType, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    RsCommonHook::Instance().SetSurfaceOpaqueType("audio");
    std::unordered_map<std::string, std::string> params;
    ErrCode ret = agent->SetApsConfigParams(ApsEventType::VCLD, params);
    EXPECT_EQ(ret, ERR_OK);

    RSMainThread::Instance()->PostSyncTask([]() {});
    EXPECT_EQ(RsCommonHook::Instance().GetSurfaceOpaqueType(), "audio");
    RsCommonHook::Instance().SetSurfaceOpaqueType("");
}

/**
 * @tc.name: SetApsConfigParams_NonVCLD_KeepOpaqueType
 * @tc.desc: Verify SetApsConfigParams with a non-VCLD event does not change the stored
 *           opaque type even when FF_SURF is present
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, SetApsConfigParams_NonVCLD_KeepOpaqueType, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    RsCommonHook::Instance().SetSurfaceOpaqueType("audio");
    std::unordered_map<std::string, std::string> params = { { "FF_SURF", "video" } };
    ErrCode ret = agent->SetApsConfigParams(ApsEventType::HVE, params);
    EXPECT_EQ(ret, ERR_OK);

    RSMainThread::Instance()->PostSyncTask([]() {});
    EXPECT_EQ(RsCommonHook::Instance().GetSurfaceOpaqueType(), "audio");
    RsCommonHook::Instance().SetSurfaceOpaqueType("");
}

#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
/**
 * @tc.name: ReleaseGpuMemory_NullPipeline
 * @tc.desc: Verify ReleaseGpuMemory returns safely when the pipeline is null.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, ReleaseGpuMemory_NullPipeline, TestSize.Level2)
{
    std::shared_ptr<RSRenderPipeline> renderPipeline = nullptr;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    EXPECT_NO_FATAL_FAILURE(agent->ReleaseGpuMemory(DEFAULT_ID, GpuMemoryType::MIPMAP_AND_IMAGE_GPU));
}

/**
 * @tc.name: ReleaseGpuMemory_ValidPipeline
 * @tc.desc: Verify ReleaseGpuMemory posts a main thread task that exits safely when the node is missing.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, ReleaseGpuMemory_ValidPipeline, TestSize.Level2)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    constexpr NodeId unregisteredNodeId = 1000401;
    EXPECT_NO_FATAL_FAILURE(agent->ReleaseGpuMemory(unregisteredNodeId, GpuMemoryType::MIPMAP_AND_IMAGE_GPU));
    RSMainThread::Instance()->PostSyncTask([]() {});
}

/**
 * @tc.name: ReleaseGpuMemory_NonScbWindow_NoCleanup
 * @tc.desc: Verify ReleaseGpuMemory does not clean image info for a non-SCB window node.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, ReleaseGpuMemory_NonScbWindow_NoCleanup, TestSize.Level2)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    constexpr NodeId nodeId = 1000402;
    RSSurfaceRenderNodeConfig config = {
        .id = nodeId,
        .surfaceWindowType = SurfaceWindowType::DEFAULT_WINDOW,
    };
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, mainThread_->context_);
    ASSERT_NE(surfaceNode, nullptr);
    auto& nodeMap = mainThread_->GetContext().GetMutableNodeMap();
    ASSERT_TRUE(nodeMap.RegisterRenderNode(surfaceNode));

    auto& imageCache = RSImageCache::Instance();
    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        imageCache.rsImageInfoMap[nodeId] = {};
    }

    agent->ReleaseGpuMemory(nodeId, GpuMemoryType::MIPMAP_AND_IMAGE_GPU);
    RSMainThread::Instance()->PostSyncTask([]() {});

    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        EXPECT_EQ(imageCache.rsImageInfoMap.count(nodeId), 1u);
        imageCache.rsImageInfoMap.erase(nodeId);
    }
    nodeMap.UnregisterRenderNode(nodeId);
}

/**
 * @tc.name: ReleaseGpuMemory_UnsupportedType_NoCleanup
 * @tc.desc: Verify ReleaseGpuMemory does not clean image info for an unsupported GPU memory type.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, ReleaseGpuMemory_UnsupportedType_NoCleanup, TestSize.Level2)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    constexpr NodeId nodeId = 1000403;
    RSSurfaceRenderNodeConfig config = {
        .id = nodeId,
        .surfaceWindowType = SurfaceWindowType::SYSTEM_SCB_WINDOW,
    };
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, mainThread_->context_);
    ASSERT_NE(surfaceNode, nullptr);
    auto& nodeMap = mainThread_->GetContext().GetMutableNodeMap();
    ASSERT_TRUE(nodeMap.RegisterRenderNode(surfaceNode));

    auto& imageCache = RSImageCache::Instance();
    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        imageCache.rsImageInfoMap[nodeId] = {};
    }

    agent->ReleaseGpuMemory(nodeId, GpuMemoryType::MAX);
    RSMainThread::Instance()->PostSyncTask([]() {});

    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        EXPECT_EQ(imageCache.rsImageInfoMap.count(nodeId), 1u);
        imageCache.rsImageInfoMap.erase(nodeId);
    }
    nodeMap.UnregisterRenderNode(nodeId);
}

/**
 * @tc.name: ReleaseGpuMemory_ScbWindowMipmapType
 * @tc.desc: Verify ReleaseGpuMemory cleans image info of an SCB window only on the DDGR backend.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, ReleaseGpuMemory_ScbWindowMipmapType, TestSize.Level1)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    renderPipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    auto handler = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    runner->Run();
    RSUniRenderThread::Instance().handler_ = handler;
    RSUniRenderThread::Instance().runner_ = runner;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    constexpr NodeId nodeId = 1000404;
    RSSurfaceRenderNodeConfig config = {
        .id = nodeId,
        .surfaceWindowType = SurfaceWindowType::SYSTEM_SCB_WINDOW,
    };
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, mainThread_->context_);
    ASSERT_NE(surfaceNode, nullptr);
    auto& nodeMap = mainThread_->GetContext().GetMutableNodeMap();
    ASSERT_TRUE(nodeMap.RegisterRenderNode(surfaceNode));

    auto& imageCache = RSImageCache::Instance();
    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        imageCache.rsImageInfoMap[nodeId] = {};
    }

    agent->ReleaseGpuMemory(nodeId, GpuMemoryType::MIPMAP_AND_IMAGE_GPU);
    RSMainThread::Instance()->PostSyncTask([]() {});
    RSUniRenderThread::Instance().PostSyncTask([]() {});

    bool expectRemoved = RSSystemProperties::GetGpuApiType() == GpuApiType::DDGR &&
        RSSystemProperties::GetDefaultMemClearEnabled();
    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        EXPECT_EQ(imageCache.rsImageInfoMap.count(nodeId), expectRemoved ? 0u : 1u);
        imageCache.rsImageInfoMap.erase(nodeId);
    }
    nodeMap.UnregisterRenderNode(nodeId);

    RSUniRenderThread::Instance().handler_->RemoveAllEvents();
    runner->Stop();
    RSUniRenderThread::Instance().handler_ = nullptr;
    RSUniRenderThread::Instance().runner_ = nullptr;
}
#else
/**
 * @tc.name: ReleaseGpuMemory_FeatureDisabled
 * @tc.desc: Verify ReleaseGpuMemory returns safely when ROSEN_OHOS or RS_ENABLE_VK is not defined.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineAgentTest, ReleaseGpuMemory_FeatureDisabled, TestSize.Level3)
{
    auto renderPipeline = std::make_shared<RSRenderPipeline>();
    renderPipeline->mainThread_ = mainThread_;
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline);
    ASSERT_NE(agent, nullptr);

    EXPECT_NO_FATAL_FAILURE(agent->ReleaseGpuMemory(DEFAULT_ID, GpuMemoryType::MIPMAP_AND_IMAGE_GPU));
}
#endif

} // namespace OHOS::Rosen
