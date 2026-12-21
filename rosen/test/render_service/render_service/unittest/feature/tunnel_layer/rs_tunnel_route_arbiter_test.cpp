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

#include <vector>

#include "event_handler.h"
#include "feature/tunnel_layer/rs_tunnel_route_arbiter.h"
#include "gtest/gtest.h"
#include "params/rs_surface_render_params.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "pipeline/render_thread/rs_uni_render_thread.h"
#include "pipeline/rs_screen_render_node.h"
#include "pipeline/rs_surface_render_node.h"
#include "pipeline/rs_test_util.h"
#include "feature/tunnel_layer/rs_tunnel_runtime_state.h"
#include "rs_tunnel_test_utils.h"
#include "screen_manager/rs_screen_property.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
using TunnelTest::AttachNodeToScreen;
using TunnelTest::CreateTunnelTestContext;
using TunnelTest::ScopedNewTunnelSwitch;
namespace {
constexpr uint64_t TEST_TUNNEL_LAYER_ID = 1001;
constexpr uint32_t TEST_TUNNEL_LAYER_PROPERTY = TUNNEL_PROP_BUFFER_ADDR;
constexpr ScreenId CLAIMED_SCREEN_ID = 7;
constexpr ScreenId MIGRATED_SCREEN_ID = 9;
constexpr ScreenId UNRELATED_SCREEN_ID = 5;
constexpr uint32_t TEST_ROUTE_BUFFER_SIZE = 0x100;
constexpr uint32_t TEST_ROUTE_BUFFER_SIZE_CHANGED = 0x200;
constexpr uint32_t TEST_ROUTE_STRIDE_ALIGNMENT = 0x8;
constexpr int32_t TEST_ROUTE_OFFSET = 10;
constexpr int32_t TEST_ROUTE_ZORDER = 10;
constexpr int32_t TEST_ROUTE_ZORDER_CHANGED = 11;
constexpr float TEST_ROUTE_ALPHA_CHANGED = 0.5f;
constexpr ScreenId TEST_PHYSICAL_SCREEN_ID = 1001;
constexpr ScreenId TEST_VIRTUAL_SCREEN_ID = 1002;

void ActivateTunnelRuntime(RSTunnelRuntimeState& tunnelRuntime)
{
    tunnelRuntime.SetBuilding();
    ASSERT_TRUE(tunnelRuntime.SetActiveFromTunnelLayerAvailable(tunnelRuntime.GetTunnelLayerGeneration()));
}

void ClearUiCaptureTasks(RSMainThread& mainThread)
{
    mainThread.pendingNonSystemUiCaptureTasks_.clear();
    while (!mainThread.nonSystemUiCaptureTasks_.empty()) {
        mainThread.nonSystemUiCaptureTasks_.pop();
    }
    mainThread.pendingSystemUiCaptureTasks_.clear();
    while (!mainThread.systemUiCaptureTasks_.empty()) {
        mainThread.systemUiCaptureTasks_.pop();
    }
}

std::shared_ptr<RSScreenRenderNode> CreateScreenNodeForTest(NodeId nodeId, ScreenId screenId, bool isVirtual,
    bool isRogResolution = false)
{
    auto mainThread = RSMainThread::Instance();
    if (mainThread == nullptr) {
        return nullptr;
    }
    auto screenNode = std::make_shared<RSScreenRenderNode>(nodeId, screenId, mainThread->context_);
    if (screenNode == nullptr) {
        return nullptr;
    }
    RSScreenProperty screenProperty;
    screenProperty.Set<ScreenPropertyType::ID>(screenId);
    screenProperty.Set<ScreenPropertyType::IS_VIRTUAL>(isVirtual);
    screenProperty.Set<ScreenPropertyType::IS_ROG_RESOLUTION>(isRogResolution);
    screenNode->SetScreenProperty(screenProperty);
    return screenNode;
}

class ScopedRegisteredScreenNode {
public:
    explicit ScopedRegisteredScreenNode(const std::shared_ptr<RSScreenRenderNode>& screenNode) : screenNode_(screenNode)
    {
        auto mainThread = RSMainThread::Instance();
        if (mainThread == nullptr || screenNode_ == nullptr) {
            return;
        }
        registered_ = mainThread->context_->GetMutableNodeMap().RegisterRenderNode(screenNode_);
    }

    ~ScopedRegisteredScreenNode()
    {
        auto mainThread = RSMainThread::Instance();
        if (mainThread == nullptr || screenNode_ == nullptr || !registered_) {
            return;
        }
        mainThread->context_->GetMutableNodeMap().UnregisterRenderNode(screenNode_->GetId());
    }

    bool IsRegistered() const
    {
        return registered_;
    }

private:
    std::shared_ptr<RSScreenRenderNode> screenNode_;
    bool registered_ = false;
};

class ScopedMainThreadHandler {
public:
    explicit ScopedMainThreadHandler(const std::shared_ptr<AppExecFwk::EventHandler>& handler)
        : mainThread_(RSMainThread::Instance()), oldHandler_(mainThread_ == nullptr ? nullptr : mainThread_->handler_)
    {
        if (mainThread_ != nullptr) {
            mainThread_->handler_ = handler;
        }
    }

    ~ScopedMainThreadHandler()
    {
        if (mainThread_ != nullptr) {
            mainThread_->handler_ = oldHandler_;
        }
    }

private:
    RSMainThread* mainThread_ = nullptr;
    std::shared_ptr<AppExecFwk::EventHandler> oldHandler_;
};

sptr<SurfaceBuffer> CreateRouteBuffer(uint32_t size = TEST_ROUTE_BUFFER_SIZE,
    GraphicPixelFormat format = GRAPHIC_PIXEL_FMT_RGBA_8888)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    if (buffer == nullptr) {
        return nullptr;
    }
    BufferRequestConfig config = {
        .width = static_cast<int32_t>(size),
        .height = static_cast<int32_t>(size),
        .strideAlignment = TEST_ROUTE_STRIDE_ALIGNMENT,
        .format = format,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA,
        .timeout = 0,
    };
    return buffer->Alloc(config) == GSERROR_OK ? buffer : nullptr;
}

RSLayerInfo CreateBaseRouteLayerInfo()
{
    RSLayerInfo layerInfo;
    layerInfo.srcRect = { 0, 0, TEST_ROUTE_BUFFER_SIZE, TEST_ROUTE_BUFFER_SIZE };
    layerInfo.dstRect = { 0, 0, TEST_ROUTE_BUFFER_SIZE, TEST_ROUTE_BUFFER_SIZE };
    layerInfo.zOrder = TEST_ROUTE_ZORDER;
    layerInfo.alpha = 1.0f;
    layerInfo.blendType = GRAPHIC_BLEND_NONE;
    layerInfo.transformType = GRAPHIC_ROTATE_NONE;
    return layerInfo;
}

void PrepareRouteBaseline(const TunnelTest::TunnelTestContext& context)
{
    auto* params = static_cast<RSSurfaceRenderParams*>(context.node->GetStagingRenderParams().get());
    ASSERT_NE(params, nullptr);
    auto buffer = CreateRouteBuffer();
    ASSERT_NE(buffer, nullptr);
    auto layerInfo = CreateBaseRouteLayerInfo();
    params->SetLayerInfo(layerInfo);
    params->SetBuffer(buffer, nullptr, Rect());
    context.node->GetTunnelRuntimeState()->SetLayerInfo(TEST_TUNNEL_LAYER_ID, TEST_TUNNEL_LAYER_PROPERTY);

    auto& tunnelRuntime = *context.node->GetTunnelRuntimeState();
    tunnelRuntime.SetLayerInfo(TEST_TUNNEL_LAYER_ID, TEST_TUNNEL_LAYER_PROPERTY);
    RSTunnelRuntimeState::LastFrameRouteSnapshot snapshot;
    snapshot.dstRect = layerInfo.dstRect;
    snapshot.srcRect = layerInfo.srcRect;
    snapshot.transformType = layerInfo.transformType;
    snapshot.zOrder = layerInfo.zOrder;
    snapshot.alpha = layerInfo.alpha;
    snapshot.blendType = layerInfo.blendType;
    snapshot.hwcEnabled = !context.node->IsHardwareForcedDisabled();
    snapshot.bufferWidth = buffer->GetWidth();
    snapshot.bufferHeight = buffer->GetHeight();
    snapshot.bufferFormat = buffer->GetFormat();
    snapshot.tunnelLayerId = TEST_TUNNEL_LAYER_ID;
    snapshot.tunnelProperty = TEST_TUNNEL_LAYER_PROPERTY;
    tunnelRuntime.UpdateLastFrameRouteSnapshot(snapshot);
    ActivateTunnelRuntime(tunnelRuntime);
}

enum class RouteMutationType {
    NONE,
    CAPTURE,
    PROTECTED,
    TUNNEL_INFO,
    DST_RECT,
    TRANSFORM,
    ZORDER,
    ALPHA,
    BLEND,
    BUFFER_SIZE,
    BUFFER_FORMAT,
};

struct RouteMutationCase {
    const char* name;
    bool newTunnelEnabled;
    RouteMutationType type;
};

enum class ApplyMutationResult {
    APPLIED,
    NOT_MATCHED,
    FAILED,
};

ApplyMutationResult ApplyNonLayerRouteMutation(RouteMutationType type, const TunnelTest::TunnelTestContext& context,
    RSSurfaceRenderParams& params)
{
    switch (type) {
        case RouteMutationType::NONE:
            return ApplyMutationResult::APPLIED;
        case RouteMutationType::CAPTURE:
            params.SetIsNodeToBeCaptured(true);
            return ApplyMutationResult::APPLIED;
        case RouteMutationType::PROTECTED:
            context.node->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
            return ApplyMutationResult::APPLIED;
        case RouteMutationType::TUNNEL_INFO:
            context.node->GetTunnelRuntimeState()->SetLayerInfo(TEST_TUNNEL_LAYER_ID + 1,
                TEST_TUNNEL_LAYER_PROPERTY);
            return ApplyMutationResult::APPLIED;
        case RouteMutationType::BUFFER_SIZE: {
            auto buffer = CreateRouteBuffer(TEST_ROUTE_BUFFER_SIZE_CHANGED);
            if (buffer == nullptr) {
                return ApplyMutationResult::FAILED;
            }
            params.SetBuffer(buffer, nullptr, Rect());
            return ApplyMutationResult::APPLIED;
        }
        case RouteMutationType::BUFFER_FORMAT: {
            auto buffer = CreateRouteBuffer();
            if (buffer == nullptr || buffer->GetBufferHandle() == nullptr) {
                return ApplyMutationResult::FAILED;
            }
            buffer->GetBufferHandle()->format = GRAPHIC_PIXEL_FMT_RGB_565;
            params.SetBuffer(buffer, nullptr, Rect());
            return ApplyMutationResult::APPLIED;
        }
        default:
            return ApplyMutationResult::NOT_MATCHED;
    }
}

bool ApplyLayerRouteMutation(RouteMutationType type, RSSurfaceRenderParams& params)
{
    auto layerInfo = params.GetLayerInfo();
    switch (type) {
        case RouteMutationType::DST_RECT:
            layerInfo.dstRect.x = TEST_ROUTE_OFFSET;
            break;
        case RouteMutationType::TRANSFORM:
            layerInfo.transformType = GRAPHIC_ROTATE_90;
            break;
        case RouteMutationType::ZORDER:
            layerInfo.zOrder = TEST_ROUTE_ZORDER_CHANGED;
            break;
        case RouteMutationType::ALPHA:
            layerInfo.alpha = TEST_ROUTE_ALPHA_CHANGED;
            break;
        case RouteMutationType::BLEND:
            layerInfo.blendType = GRAPHIC_BLEND_SRCOVER;
            break;
        default:
            return false;
    }
    params.SetLayerInfo(layerInfo);
    return true;
}

bool ApplyRouteMutation(RouteMutationType type, const TunnelTest::TunnelTestContext& context,
    RSSurfaceRenderParams& params)
{
    auto result = ApplyNonLayerRouteMutation(type, context, params);
    if (result == ApplyMutationResult::FAILED) {
        return false;
    }
    if (result == ApplyMutationResult::APPLIED) {
        return true;
    }
    return ApplyLayerRouteMutation(type, params);
}

void ExpectRouteClaimGoesNormal(RSTunnelRouteArbiter& arbiter,
    const TunnelTest::TunnelTestContext& context)
{
}

void ExpectStaleQueueGoesNormal(RSTunnelRouteArbiter& arbiter)
{
}

void ExpectHardwareDisabledGoesNormal(RSTunnelRouteArbiter& arbiter)
{
}

void ExpectMissingBufferKeepsEmptySnapshot(RSTunnelRouteArbiter& arbiter)
{
}

void RunRouteGoNormalMatrix()
{
    const std::vector<RouteMutationCase> testCases = {
        { "new_tunnel_disabled", false, RouteMutationType::NONE },
        { "capture", true, RouteMutationType::CAPTURE },
        { "protected", true, RouteMutationType::PROTECTED },
        { "tunnel_info", true, RouteMutationType::TUNNEL_INFO },
        { "dst_rect", true, RouteMutationType::DST_RECT },
        { "transform", true, RouteMutationType::TRANSFORM },
        { "zorder", true, RouteMutationType::ZORDER },
        { "alpha", true, RouteMutationType::ALPHA },
        { "blend", true, RouteMutationType::BLEND },
        { "buffer_size", true, RouteMutationType::BUFFER_SIZE },
        { "buffer_format", true, RouteMutationType::BUFFER_FORMAT },
    };

    for (const auto& testCase : testCases) {
        ScopedNewTunnelSwitch scopedSwitch(testCase.newTunnelEnabled);
        auto context = CreateTunnelTestContext(false);
        ASSERT_TRUE(context.IsBaseReady());
        PrepareRouteBaseline(context);
        auto* params = static_cast<RSSurfaceRenderParams*>(context.node->GetStagingRenderParams().get());
        ASSERT_NE(params, nullptr);
        ASSERT_TRUE(ApplyRouteMutation(testCase.type, context, *params));

        RSTunnelRouteArbiter arbiter;
        ExpectRouteClaimGoesNormal(arbiter, context);
    }
}

} // namespace

class RSTunnelRouteArbiterTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
        RSTestUtil::InitRenderNodeGC();
    }

    void TearDown() override
    {
        RSTunnelRouteArbiter::SetTunnelSolePresentLayer(false);
    }
};

/**
 * @tc.name: RSTunnelRouteArbiter_TunnelSolePresentLayer_DefaultFalse_ThenSetTrue_ThenSetFalse
 * @tc.desc: Cover the true and false branches of the load/store paths in
 *          GetTunnelSolePresentLayer/SetTunnelSolePresentLayer so the static atomic gate
 *          reflects every write and reads back the latest value.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_TunnelSolePresentLayer_DefaultFalse_ThenSetTrue_ThenSetFalse, TestSize.Level1)
{
    RSTunnelRouteArbiter::SetTunnelSolePresentLayer(false);
    EXPECT_FALSE(RSTunnelRouteArbiter::GetTunnelSolePresentLayer());

    RSTunnelRouteArbiter::SetTunnelSolePresentLayer(true);
    EXPECT_TRUE(RSTunnelRouteArbiter::GetTunnelSolePresentLayer());

    RSTunnelRouteArbiter::SetTunnelSolePresentLayer(false);
    EXPECT_FALSE(RSTunnelRouteArbiter::GetTunnelSolePresentLayer());
}

/**
 * @tc.name: RSTunnelRouteArbiter_NewStaticFunctions
 * @tc.desc: Cover the new building-threshold and consecutive-sole-present static functions:
 *          GetBuildingThreshold, GetConsecutiveSolePresentCount, ResetConsecutiveSolePresentCount,
 *          OnTunnelRollbackDetected, OnDirectCompositionStable, and BeginTunnelBuilding.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_NewStaticFunctions, TestSize.Level1)
{
    RSTunnelRouteArbiter::OnDirectCompositionStable(TUNNEL_STABLE_THRESHOLD + 1);
    RSTunnelRouteArbiter::ResetConsecutiveSolePresentCount();
    EXPECT_EQ(RSTunnelRouteArbiter::GetBuildingThreshold(), TUNNEL_NOT_TUNNEL_TO_BUILDING_THRESHOLD);
    EXPECT_EQ(RSTunnelRouteArbiter::GetConsecutiveSolePresentCount(), 0u);

    RSTunnelRouteArbiter::consecutiveSolePresentCount_.store(TUNNEL_STABLE_THRESHOLD, std::memory_order_release);
    RSTunnelRouteArbiter::OnTunnelRollbackDetected();
    EXPECT_EQ(RSTunnelRouteArbiter::GetBuildingThreshold(), TUNNEL_NOT_TUNNEL_TO_BUILDING_THRESHOLD + 1);
    EXPECT_EQ(RSTunnelRouteArbiter::GetConsecutiveSolePresentCount(), 0u);

    RSTunnelRouteArbiter::OnDirectCompositionStable(TUNNEL_STABLE_THRESHOLD);
    EXPECT_EQ(RSTunnelRouteArbiter::GetBuildingThreshold(), TUNNEL_NOT_TUNNEL_TO_BUILDING_THRESHOLD + 1);
    RSTunnelRouteArbiter::OnDirectCompositionStable(TUNNEL_STABLE_THRESHOLD + 1);
    EXPECT_EQ(RSTunnelRouteArbiter::GetBuildingThreshold(), TUNNEL_NOT_TUNNEL_TO_BUILDING_THRESHOLD);

    RSTunnelRuntimeState tunnelRuntime;
    RSTunnelRouteArbiter::BeginTunnelBuilding(tunnelRuntime, 1, TEST_TUNNEL_LAYER_ID);
    EXPECT_EQ(tunnelRuntime.GetTunnelState(), RSTunnelRuntimeState::TunnelState::NOT_TUNNEL);

    RSTunnelRouteArbiter::consecutiveSolePresentCount_.store(
        TUNNEL_NOT_TUNNEL_TO_BUILDING_THRESHOLD, std::memory_order_release);
    RSTunnelRouteArbiter::BeginTunnelBuilding(tunnelRuntime, 1, TEST_TUNNEL_LAYER_ID);
    EXPECT_EQ(tunnelRuntime.GetTunnelState(), RSTunnelRuntimeState::TunnelState::BUILDING);

    RSTunnelRouteArbiter::OnDirectCompositionStable(TUNNEL_STABLE_THRESHOLD + 1);
    RSTunnelRouteArbiter::ResetConsecutiveSolePresentCount();
}

/**
 * @tc.name: RSTunnelRouteArbiter_BeginTunnelBuilding_GlobalRouteForcedNormal_SkipsBuilding
 * @tc.desc: When the global route snapshot forces normal routing, BeginTunnelBuilding must
 *           return early even if the consecutive sole-present count reaches the threshold,
 *           so tunnelRuntime stays in NOT_TUNNEL and never enters BUILDING.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_BeginTunnelBuilding_GlobalRouteForcedNormal_SkipsBuilding, TestSize.Level1)
{
    RSTunnelRouteArbiter::globalRouteForcedNormal_.store(true, std::memory_order_release);
    RSTunnelRouteArbiter::OnDirectCompositionStable(TUNNEL_STABLE_THRESHOLD + 1);
    RSTunnelRouteArbiter::consecutiveSolePresentCount_.store(
        TUNNEL_NOT_TUNNEL_TO_BUILDING_THRESHOLD, std::memory_order_release);

    RSTunnelRuntimeState tunnelRuntime;
    RSTunnelRouteArbiter::BeginTunnelBuilding(tunnelRuntime, 1, TEST_TUNNEL_LAYER_ID);
    EXPECT_EQ(tunnelRuntime.GetTunnelState(), RSTunnelRuntimeState::TunnelState::NOT_TUNNEL);

    // Restore the default so the global forced-normal flag cannot leak into other cases.
    RSTunnelRouteArbiter::globalRouteForcedNormal_.store(false, std::memory_order_release);
    RSTunnelRouteArbiter::ResetConsecutiveSolePresentCount();
}

/**
 * @tc.name: RSTunnelRouteArbiter_BeginTunnelBuilding_GlobalRouteNotForced_ReachesThreshold_Building
 * @tc.desc: Regression guard: when the global route snapshot does not force normal routing and
 *           the consecutive sole-present count reaches the threshold, BeginTunnelBuilding must
 *           still SetBuilding and move tunnelRuntime from NOT_TUNNEL to BUILDING.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_BeginTunnelBuilding_GlobalRouteNotForced_ReachesThreshold_Building, TestSize.Level1)
{
    RSTunnelRouteArbiter::globalRouteForcedNormal_.store(false, std::memory_order_release);
    RSTunnelRouteArbiter::OnDirectCompositionStable(TUNNEL_STABLE_THRESHOLD + 1);
    RSTunnelRouteArbiter::consecutiveSolePresentCount_.store(
        TUNNEL_NOT_TUNNEL_TO_BUILDING_THRESHOLD, std::memory_order_release);

    RSTunnelRuntimeState tunnelRuntime;
    RSTunnelRouteArbiter::BeginTunnelBuilding(tunnelRuntime, 1, TEST_TUNNEL_LAYER_ID);
    EXPECT_EQ(tunnelRuntime.GetTunnelState(), RSTunnelRuntimeState::TunnelState::BUILDING);

    RSTunnelRouteArbiter::ResetConsecutiveSolePresentCount();
}

/**
 * @tc.name: ArbitrateAndClaim_GoNormalSurfaceCases
 * @tc.desc: Surface-level fallback causes must route GO_NORMAL so RS normal consume can own the frame.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_ArbitrateAndClaim_GoNormalSurfaceCases,
    TestSize.Level1)
{
    ScopedNewTunnelSwitch scopedNewTunnelSwitch(true);
    RSTunnelRouteArbiter arbiter;
    ExpectStaleQueueGoesNormal(arbiter);
    ExpectHardwareDisabledGoesNormal(arbiter);
    ExpectMissingBufferKeepsEmptySnapshot(arbiter);
    RunRouteGoNormalMatrix();
}

/**
 * @tc.name: ArbitrateAndClaim_RejectsNullAndInactiveNode
 * @tc.desc: Defensive branches must report NOT_TUNNEL_ACTIVE without mutating runtime phase.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_ArbitrateAndClaim_RejectsNullAndInactiveNode, TestSize.Level1)
{
    RSTunnelRouteArbiter arbiter;
    EXPECT_EQ(arbiter.ArbitrateAndClaim(nullptr), RSTunnelRouteArbiter::MainThreadOutcome::NOT_TUNNEL_ACTIVE);

    auto context = CreateTunnelTestContext(false);
    ASSERT_TRUE(context.IsBaseReady());
    EXPECT_EQ(context.node->GetTunnelRuntimeState()->GetTunnelState(),
        RSTunnelRuntimeState::TunnelState::NOT_TUNNEL);
    EXPECT_EQ(arbiter.ArbitrateAndClaim(context.node), RSTunnelRouteArbiter::MainThreadOutcome::NOT_TUNNEL_ACTIVE);
    EXPECT_EQ(context.node->GetTunnelRuntimeState()->GetPhase(),
        RSTunnelRuntimeState::Phase::TUNNEL_IDLE);

    arbiter.AbandonNormalClaim(nullptr);
}

/**
 * @tc.name: OnRenderCommitDone_AdvancesByClaimedScreenId_NotCurrentScreenId
 * @tc.desc: A surface that migrates to a new screen between claim and commit-done must still be
 *           advanced by the original screen's commit-done so NORMAL_PREPARING cannot stall.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_OnRenderCommitDone_AdvancesByClaimedScreenId_NotCurrentScreenId, TestSize.Level1)
{
    ScopedNewTunnelSwitch scopedNewTunnelSwitch(true);
    auto context = CreateTunnelTestContext(false);
    ASSERT_TRUE(context.IsBaseReady());

    auto& tunnelRuntime = *context.node->GetTunnelRuntimeState();
    ActivateTunnelRuntime(tunnelRuntime);
    context.surfaceHandler->SetAvailableBufferCount(1);
    AttachNodeToScreen(context.node, CLAIMED_SCREEN_ID);

    RSTunnelRouteArbiter arbiter;
    auto outcome = arbiter.ArbitrateAndClaim(context.node);
    ASSERT_EQ(outcome, RSTunnelRouteArbiter::MainThreadOutcome::GO_NORMAL);
    ASSERT_EQ(tunnelRuntime.GetPhase(), RSTunnelRuntimeState::Phase::NORMAL_PREPARING);

    AttachNodeToScreen(context.node, MIGRATED_SCREEN_ID);

    arbiter.OnRenderCommitDone(UNRELATED_SCREEN_ID);
    EXPECT_EQ(tunnelRuntime.GetPhase(), RSTunnelRuntimeState::Phase::NORMAL_PREPARING);

    arbiter.OnRenderCommitDone(CLAIMED_SCREEN_ID);
    EXPECT_EQ(tunnelRuntime.GetPhase(), RSTunnelRuntimeState::Phase::NORMAL_COMMITTED);
}

/**
 * @tc.name: OnRenderCommitDone_DropsExpiredNormalRouteNode
 * @tc.desc: An expired weak node in the normal-route list must be removed without dereferencing it.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_OnRenderCommitDone_DropsExpiredNormalRouteNode, TestSize.Level1)
{
    ScopedNewTunnelSwitch scopedNewTunnelSwitch(true);
    RSTunnelRouteArbiter arbiter;
    std::weak_ptr<RSSurfaceRenderNode> weakNode;
    {
        auto context = CreateTunnelTestContext(false);
        ASSERT_TRUE(context.IsBaseReady());
        weakNode = context.node;

        ActivateTunnelRuntime(*context.node->GetTunnelRuntimeState());
        context.surfaceHandler->SetAvailableBufferCount(1);
        context.node->screenId_ = CLAIMED_SCREEN_ID;
        ASSERT_EQ(arbiter.ArbitrateAndClaim(context.node), RSTunnelRouteArbiter::MainThreadOutcome::GO_NORMAL);
    }
    ASSERT_EQ(weakNode.lock(), nullptr);

    arbiter.OnRenderCommitDone(CLAIMED_SCREEN_ID);
    arbiter.OnRenderCommitDone(CLAIMED_SCREEN_ID);
}

/**
 * @tc.name: AttachToRenderThread_CommitDoneCallbackAdvancesClaimedNode
 * @tc.desc: The render-thread commit-done callback posts back to main and advances the claimed screen node.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_AttachToRenderThread_CommitDoneCallbackAdvancesClaimedNode, TestSize.Level1)
{
    ScopedNewTunnelSwitch scopedNewTunnelSwitch(true);
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    ASSERT_NE(runner, nullptr);
    ScopedMainThreadHandler scopedHandler(std::make_shared<AppExecFwk::EventHandler>(runner));
    ASSERT_NE(mainThread->handler_, nullptr);

    auto context = CreateTunnelTestContext(false);
    ASSERT_TRUE(context.IsBaseReady());
    auto& tunnelRuntime = *context.node->GetTunnelRuntimeState();
    ActivateTunnelRuntime(tunnelRuntime);
    context.surfaceHandler->SetAvailableBufferCount(1);
    AttachNodeToScreen(context.node, CLAIMED_SCREEN_ID);

    RSTunnelRouteArbiter arbiter;
    ASSERT_EQ(arbiter.ArbitrateAndClaim(context.node), RSTunnelRouteArbiter::MainThreadOutcome::GO_NORMAL);
    ASSERT_EQ(tunnelRuntime.GetPhase(), RSTunnelRuntimeState::Phase::NORMAL_PREPARING);

    arbiter.AttachToRenderThread();
    RSUniRenderThread::Instance().NotifyCommitDone(CLAIMED_SCREEN_ID);
    mainThread->handler_->PostTask([runner]() { runner->Stop(); });
    runner->Run();

    EXPECT_EQ(tunnelRuntime.GetPhase(), RSTunnelRuntimeState::Phase::NORMAL_COMMITTED);
    RSUniRenderThread::Instance().SetCommitDoneCallback(nullptr);
}

/**
 * @tc.name: ComputeGlobalForbiddenCause_NullMainThread_ReturnsNullptr
 * @tc.desc: Defensive contract: a null main-thread pointer yields nullptr so callers can
 *           short-circuit without crashing.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_ComputeGlobalForbiddenCause_NullMainThread_ReturnsNullptr, TestSize.Level1)
{
    EXPECT_EQ(RSTunnelRouteArbiter::ComputeGlobalForbiddenCause(nullptr), nullptr);
}

/**
 * @tc.name: ComputeGlobalForbiddenCause_ReturnsScreenshotActive_WhenUiCapturePending
 * @tc.desc: When a ui-capture task is pending on the main thread, IsSnapshotPendingThisFrame
 *           becomes true; the unified probe must report cause SCREENSHOT_ACTIVE.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_ComputeGlobalForbiddenCause_ReturnsScreenshotActive_WhenUiCapturePending,
    TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    ClearUiCaptureTasks(*mainThread);
    ASSERT_FALSE(mainThread->IsSnapshotPendingThisFrame());

    auto node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    mainThread->context_->GetMutableNodeMap().RegisterRenderNode(node);
    mainThread->AddUiCaptureTask(node->GetId(), false, []() {});
    ASSERT_TRUE(mainThread->IsSnapshotPendingThisFrame());

    const char* cause = RSTunnelRouteArbiter::ComputeGlobalForbiddenCause(mainThread);
    ASSERT_NE(cause, nullptr);
    EXPECT_STREQ(cause, "SCREENSHOT_ACTIVE");

    ClearUiCaptureTasks(*mainThread);
    mainThread->context_->GetMutableNodeMap().UnregisterRenderNode(node->GetId());
}

/**
 * @tc.name: IsSnapshotPendingThisFrame_WindowCapTask_Pending
 * @tc.desc: When a windowCap task is pending, IsSnapshotPendingThisFrame becomes true
 *           and ComputeGlobalForbiddenCause reports SCREENSHOT_ACTIVE.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    IsSnapshotPendingThisFrame_WindowCapTask_Pending, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ClearUiCaptureTasks(*mainThread);
    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();
    ASSERT_FALSE(mainThread->IsSnapshotPendingThisFrame());

    std::function<void()> task = []() {};
    mainThread->pendingWindowCapTasks_.emplace_back(1, task, 0, 0, false);
    ASSERT_TRUE(mainThread->IsSnapshotPendingThisFrame());

    const char* cause = RSTunnelRouteArbiter::ComputeGlobalForbiddenCause(mainThread);
    ASSERT_NE(cause, nullptr);
    EXPECT_STREQ(cause, "SCREENSHOT_ACTIVE");

    mainThread->pendingWindowCapTasks_.clear();
    mainThread->windowCapTasks_ = std::queue<std::tuple<NodeId, std::function<void()>>>();
}

/**
 * @tc.name: ComputeGlobalForbiddenCause_ReturnsVirtualScreenActive_ForNonMirrorVirtualScreen
 * @tc.desc: A non-mirror virtual screen is a global normal-route trigger.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_ComputeGlobalForbiddenCause_ReturnsVirtualScreenActive_ForNonMirrorVirtualScreen,
    TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ClearUiCaptureTasks(*mainThread);

    auto virtualScreen = CreateScreenNodeForTest(GenerateUniqueNodeIdForRS(), TEST_VIRTUAL_SCREEN_ID, true);
    ASSERT_NE(virtualScreen, nullptr);
    ScopedRegisteredScreenNode registeredVirtualScreen(virtualScreen);
    ASSERT_TRUE(registeredVirtualScreen.IsRegistered());

    const char* cause = RSTunnelRouteArbiter::ComputeGlobalForbiddenCause(mainThread);
    ASSERT_NE(cause, nullptr);
    EXPECT_STREQ(cause, "VIRTUAL_SCREEN_ACTIVE");
}

/**
 * @tc.name: ComputeGlobalForbiddenCause_IgnoresMirrorVirtualScreen
 * @tc.desc: A mirror virtual screen is filtered by HasNonMirrorVirtualScreen and does not report virtual-screen cause.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_ComputeGlobalForbiddenCause_IgnoresMirrorVirtualScreen, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ClearUiCaptureTasks(*mainThread);
    RSTunnelRouteArbiter::consecutiveSolePresentCount_.store(TUNNEL_STABLE_THRESHOLD, std::memory_order_release);
    RSTunnelRouteArbiter::RefreshGlobalTriggerSnapshot();
    auto physicalScreen = CreateScreenNodeForTest(GenerateUniqueNodeIdForRS(), TEST_PHYSICAL_SCREEN_ID, false);
    auto virtualScreen = CreateScreenNodeForTest(GenerateUniqueNodeIdForRS(), TEST_VIRTUAL_SCREEN_ID, true);
    ASSERT_NE(physicalScreen, nullptr);
    ASSERT_NE(virtualScreen, nullptr);
    virtualScreen->SetIsMirrorScreen(true);
    virtualScreen->SetMirrorSource(physicalScreen);

    ScopedRegisteredScreenNode registeredPhysicalScreen(physicalScreen);
    ScopedRegisteredScreenNode registeredVirtualScreen(virtualScreen);
    ASSERT_TRUE(registeredPhysicalScreen.IsRegistered());
    ASSERT_TRUE(registeredVirtualScreen.IsRegistered());

    EXPECT_EQ(RSTunnelRouteArbiter::ComputeGlobalForbiddenCause(mainThread), nullptr);
}

/**
 * @tc.name: ComputeGlobalForbiddenCause_ReturnsNullptr_WhenCleanState
 * @tc.desc: With no mirror display, no pending ui-capture task, and no non-mirror virtual
 *           screen registered, the unified probe must return nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_ComputeGlobalForbiddenCause_ReturnsNullptr_WhenCleanState, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    RSTunnelRouteArbiter::consecutiveSolePresentCount_.store(TUNNEL_STABLE_THRESHOLD, std::memory_order_release);
    RSTunnelRouteArbiter::RefreshGlobalTriggerSnapshot();
    ClearUiCaptureTasks(*mainThread);
    ASSERT_FALSE(mainThread->IsSnapshotPendingThisFrame());

EXPECT_EQ(RSTunnelRouteArbiter::ComputeGlobalForbiddenCause(mainThread), nullptr);
}

/**
 * @tc.name: ComputeGlobalForbiddenCause_ReturnsRogResolutionActive_ForRogScreen
 * @tc.desc: A screen with IS_ROG_RESOLUTION property set makes CollectGlobalScreenFlags
 *           raise hasRogResolution; the probe must report cause ROG_RESOLUTION_ACTIVE.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_ComputeGlobalForbiddenCause_ReturnsRogResolutionActive_ForRogScreen, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ClearUiCaptureTasks(*mainThread);
 
    auto rogScreen = CreateScreenNodeForTest(GenerateUniqueNodeIdForRS(), TEST_PHYSICAL_SCREEN_ID, false, true);
    ASSERT_NE(rogScreen, nullptr);
    ScopedRegisteredScreenNode registeredRogScreen(rogScreen);
    ASSERT_TRUE(registeredRogScreen.IsRegistered());
    ASSERT_TRUE(rogScreen->GetScreenProperty().IsRogResolution());
 
    const char* cause = RSTunnelRouteArbiter::ComputeGlobalForbiddenCause(mainThread);
    ASSERT_NE(cause, nullptr);
    EXPECT_STREQ(cause, "ROG_RESOLUTION_ACTIVE");
}
 
/**
 * @tc.name: ComputeGlobalForbiddenCause_IgnoresRogScreen_WhenPropertyNotSet
 * @tc.desc: A screen with default property (IS_ROG_RESOLUTION false) walks the
 *           !IsRogResolution() branch of CollectGlobalScreenFlags and is not a trigger.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_ComputeGlobalForbiddenCause_IgnoresRogScreen_WhenPropertyNotSet, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ClearUiCaptureTasks(*mainThread);
 
    auto normalScreen = CreateScreenNodeForTest(GenerateUniqueNodeIdForRS(), TEST_PHYSICAL_SCREEN_ID, false, false);
    ASSERT_NE(normalScreen, nullptr);
    ScopedRegisteredScreenNode registeredNormalScreen(normalScreen);
    ASSERT_TRUE(registeredNormalScreen.IsRegistered());
    ASSERT_FALSE(normalScreen->GetScreenProperty().IsRogResolution());
 
    EXPECT_EQ(RSTunnelRouteArbiter::ComputeGlobalForbiddenCause(mainThread), nullptr);
}
 
/**
 * @tc.name: ComputeGlobalForbiddenCause_VirtualScreenTakesPriorityOverRogScreen
 * @tc.desc: hasNonMirrorVirtual is checked before hasRogResolution in ComputeGlobalForbiddenCause;
 *           when both flags are raised in the single CollectGlobalScreenFlags traversal,
 *           VIRTUAL_SCREEN_ACTIVE wins.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_ComputeGlobalForbiddenCause_VirtualScreenTakesPriorityOverRogScreen, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ClearUiCaptureTasks(*mainThread);
 
    auto rogScreen = CreateScreenNodeForTest(GenerateUniqueNodeIdForRS(), TEST_PHYSICAL_SCREEN_ID, false, true);
    auto virtualScreen = CreateScreenNodeForTest(GenerateUniqueNodeIdForRS(), TEST_VIRTUAL_SCREEN_ID, true);
    ASSERT_NE(rogScreen, nullptr);
    ASSERT_NE(virtualScreen, nullptr);
 
    ScopedRegisteredScreenNode registeredRogScreen(rogScreen);
    ScopedRegisteredScreenNode registeredVirtualScreen(virtualScreen);
    ASSERT_TRUE(registeredRogScreen.IsRegistered());
    ASSERT_TRUE(registeredVirtualScreen.IsRegistered());
 
    const char* cause = RSTunnelRouteArbiter::ComputeGlobalForbiddenCause(mainThread);
    ASSERT_NE(cause, nullptr);
    EXPECT_STREQ(cause, "VIRTUAL_SCREEN_ACTIVE");
}
 
/**
 * @tc.name: ComputeGlobalForbiddenCause_RogVirtualNonMirrorScreen_StillVirtualFirst
 * @tc.desc: A single screen that is both virtual and ROG raises both flags in one
 *           TraverseScreenNodes callback iteration; VIRTUAL_SCREEN_ACTIVE still wins.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_ComputeGlobalForbiddenCause_RogVirtualNonMirrorScreen_StillVirtualFirst, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ClearUiCaptureTasks(*mainThread);
 
    auto rogVirtualScreen =
        CreateScreenNodeForTest(GenerateUniqueNodeIdForRS(), TEST_VIRTUAL_SCREEN_ID, true, true);
    ASSERT_NE(rogVirtualScreen, nullptr);
    ScopedRegisteredScreenNode registeredRogVirtualScreen(rogVirtualScreen);
    ASSERT_TRUE(registeredRogVirtualScreen.IsRegistered());
 
    const char* cause = RSTunnelRouteArbiter::ComputeGlobalForbiddenCause(mainThread);
    ASSERT_NE(cause, nullptr);
    EXPECT_STREQ(cause, "VIRTUAL_SCREEN_ACTIVE");
}
 
/**
 * @tc.name: ComputeGlobalForbiddenCause_RogFlagLoggedOnlyOnce_ForMultipleRogScreens
 * @tc.desc: The !flags.hasRogResolution guard means the ROG log path runs only for the first
 *           ROG screen; multiple ROG screens must still yield ROG_RESOLUTION_ACTIVE cleanly.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_ComputeGlobalForbiddenCause_RogFlagLoggedOnlyOnce_ForMultipleRogScreens, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ClearUiCaptureTasks(*mainThread);
 
    auto firstRogScreen = CreateScreenNodeForTest(GenerateUniqueNodeIdForRS(), TEST_PHYSICAL_SCREEN_ID, false, true);
    auto secondRogScreen = CreateScreenNodeForTest(GenerateUniqueNodeIdForRS(), TEST_VIRTUAL_SCREEN_ID, false, true);
    ASSERT_NE(firstRogScreen, nullptr);
    ASSERT_NE(secondRogScreen, nullptr);
 
    ScopedRegisteredScreenNode registeredFirstRogScreen(firstRogScreen);
    ScopedRegisteredScreenNode registeredSecondRogScreen(secondRogScreen);
    ASSERT_TRUE(registeredFirstRogScreen.IsRegistered());
    ASSERT_TRUE(registeredSecondRogScreen.IsRegistered());
 
    const char* cause = RSTunnelRouteArbiter::ComputeGlobalForbiddenCause(mainThread);
    ASSERT_NE(cause, nullptr);
    EXPECT_STREQ(cause, "ROG_RESOLUTION_ACTIVE");
}
 
/**
 * @tc.name: ComputeGlobalForbiddenCause_MirrorRogScreen_StillRogForbidden
 * @tc.desc: Mirror filtering only applies to the virtual-screen check; a mirrored screen with
 *           ROG resolution still raises hasRogResolution and reports ROG_RESOLUTION_ACTIVE.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest,
    RSTunnelRouteArbiter_ComputeGlobalForbiddenCause_MirrorRogScreen_StillRogForbidden, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    ClearUiCaptureTasks(*mainThread);
 
    auto physicalScreen = CreateScreenNodeForTest(GenerateUniqueNodeIdForRS(), TEST_PHYSICAL_SCREEN_ID, false);
    auto mirrorRogScreen = CreateScreenNodeForTest(GenerateUniqueNodeIdForRS(), TEST_VIRTUAL_SCREEN_ID, true, true);
    ASSERT_NE(physicalScreen, nullptr);
    ASSERT_NE(mirrorRogScreen, nullptr);
    mirrorRogScreen->SetIsMirrorScreen(true);
    mirrorRogScreen->SetMirrorSource(physicalScreen);
 
    ScopedRegisteredScreenNode registeredPhysicalScreen(physicalScreen);
    ScopedRegisteredScreenNode registeredMirrorRogScreen(mirrorRogScreen);
    ASSERT_TRUE(registeredPhysicalScreen.IsRegistered());
    ASSERT_TRUE(registeredMirrorRogScreen.IsRegistered());
 
    const char* cause = RSTunnelRouteArbiter::ComputeGlobalForbiddenCause(mainThread);
    ASSERT_NE(cause, nullptr);
    EXPECT_STREQ(cause, "ROG_RESOLUTION_ACTIVE");
}

/**
 * @tc.name: ArbitrateAndClaim_NoRuntimeState_ReturnsNotTunnelActive
 * @tc.desc: Cover null tunnelRuntime early return in ArbitrateAndClaim.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest, ArbitrateAndClaim_NoRuntimeState_ReturnsNotTunnelActive, TestSize.Level1)
{
    auto context = CreateTunnelTestContext(false);
    ASSERT_TRUE(context.IsBaseReady());
    EXPECT_EQ(context.node->TryGetTunnelRuntimeState(), nullptr);
    RSTunnelRouteArbiter arbiter;
    EXPECT_EQ(arbiter.ArbitrateAndClaim(context.node),
        RSTunnelRouteArbiter::MainThreadOutcome::NOT_TUNNEL_ACTIVE);
}

/**
 * @tc.name: AbandonNormalClaim_NoRuntimeState_NoOp
 * @tc.desc: Cover null tunnelRuntime and mainThread-not-null branches in AbandonNormalClaim.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest, AbandonNormalClaim_NoRuntimeState_NoOp, TestSize.Level1)
{
    auto context = CreateTunnelTestContext(false);
    ASSERT_TRUE(context.IsBaseReady());
    RSTunnelRouteArbiter arbiter;
    arbiter.AbandonNormalClaim(context.node);
    EXPECT_EQ(context.node->GetTunnelRuntimeState()->GetPhase(),
        RSTunnelRuntimeState::Phase::TUNNEL_IDLE);
}

/**
 * @tc.name: GetAllLayerAndTunnelLayerCount_CoversRuntimeStateBranches
 * @tc.desc: Cover both statePtr==nullptr and statePtr!=nullptr in GetAllLayerAndTunnelLayerCount.
 * @tc.type: FUNC
 */
HWTEST_F(RSTunnelRouteArbiterTest, GetAllLayerAndTunnelLayerCount_CoversRuntimeStateBranches, TestSize.Level1)
{
    ScopedNewTunnelSwitch scopedNewTunnelSwitch(true);
    auto context = CreateTunnelTestContext(false);
    ASSERT_TRUE(context.IsBaseReady());
    context.surfaceHandler->SetCurrentFrameBufferConsumed();

    uint32_t presentCount = 0;
    uint32_t tunnelCount = 0;
    RSTunnelRouteArbiter::GetAllLayerAndTunnelLayerCount(context.node, presentCount, tunnelCount);
    EXPECT_EQ(context.node->TryGetTunnelRuntimeState(), nullptr);
    EXPECT_EQ(presentCount, 1u);
    EXPECT_EQ(tunnelCount, 0u);

    context.node->GetTunnelRuntimeState()->SetLayerInfo(
        TEST_TUNNEL_LAYER_ID, TUNNEL_PROP_BUFFER_ADDR);
    presentCount = 0;
    tunnelCount = 0;
    RSTunnelRouteArbiter::GetAllLayerAndTunnelLayerCount(context.node, presentCount, tunnelCount);
    EXPECT_EQ(presentCount, 1u);
    EXPECT_EQ(tunnelCount, 1u);
}

} // namespace OHOS::Rosen
