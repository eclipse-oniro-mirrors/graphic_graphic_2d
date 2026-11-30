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
 
#include <gtest/gtest.h>

#include "gmock/gmock.h"
#include "params/rs_surface_render_params.h"
#include "pipeline/rs_canvas_render_node.h"
#include "pipeline/rs_context.h"
#include "pipeline/rs_effect_render_node.h"
#include "pipeline/rs_root_render_node.h"
#include "pipeline/rs_screen_render_node.h"
#include "pipeline/rs_surface_render_node.h"
#include "render_thread/rs_render_thread_visitor.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
namespace {
constexpr NodeId DEFAULT_NODE_ID = 1;
constexpr int32_t DEFAULT_NODE_COST = 6;
constexpr int32_t OFFSET_X = 16;
constexpr int32_t OFFSET_Y = 24;
constexpr int32_t LARGE_RECT_EDGE = 100;
constexpr int32_t SMALL_RECT_EDGE = 20;
constexpr int32_t SCREEN_RECT_WIDTH = 2560;
constexpr int32_t SCREEN_RECT_HEIGHT = 1600;
constexpr int32_t ABS_RECT_TOP = 100;
constexpr int32_t ABS_RECT_RIGHT = 400;
constexpr int32_t ABS_RECT_BOTTOM = 500;
constexpr ScreenId VIRTUAL_SCREEN_ID = 1;
constexpr int32_t CORNER_RADIUS = 3;
constexpr uint8_t MAX_ALPHA = 255;
constexpr float DEFAULT_GLOBAL_ALPHA = 1.0f;
constexpr float DEFAULT_LOCAL_Z_ORDER = 2.5f;
} // namespace

class RSSurfaceRenderNodeFiveUtilTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static inline NodeId id;
    static inline std::weak_ptr<RSContext> context = {};
    static inline RSPaintFilterCanvas* canvas_;
    static inline Drawing::Canvas drawingCanvas_;
    static constexpr float outerRadius = 30.4f;
    RRect rrect = RRect({ 0, 0, 0, 0 }, outerRadius, outerRadius);
    RectI defaultLargeRect = { 0, 0, LARGE_RECT_EDGE, LARGE_RECT_EDGE };
    RectI defaultSmallRect = { 0, 0, SMALL_RECT_EDGE, SMALL_RECT_EDGE };
};

void RSSurfaceRenderNodeFiveUtilTest::SetUpTestCase()
{
    canvas_ = new RSPaintFilterCanvas(&drawingCanvas_);
}
void RSSurfaceRenderNodeFiveUtilTest::TearDownTestCase()
{
    delete canvas_;
    canvas_ = nullptr;
}
void RSSurfaceRenderNodeFiveUtilTest::SetUp() {}
void RSSurfaceRenderNodeFiveUtilTest::TearDown() {}

class FiveTestDrawableAdapter : public DrawableV2::RSRenderNodeDrawableAdapter {
public:
    explicit FiveTestDrawableAdapter(std::shared_ptr<const RSRenderNode> node)
        : RSRenderNodeDrawableAdapter(std::move(node))
    {}
    void Draw(Drawing::Canvas& canvas) {}
};

class MockFiveSurfaceRenderNode : public RSSurfaceRenderNode {
public:
    explicit MockFiveSurfaceRenderNode(NodeId id,
        const std::weak_ptr<RSContext>& context = {}, bool isTextureExportNode = false)
        : RSSurfaceRenderNode(id, context, isTextureExportNode) {}
    ~MockFiveSurfaceRenderNode() override {}
    MOCK_CONST_METHOD0(NeedDrawBehindWindow, bool());
    MOCK_CONST_METHOD0(GetFilterRect, RectI());
};

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetBootAnimationAndGetBootAnimation, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    ASSERT_NE(node, nullptr);
    node->SetBootAnimation(true);
    ASSERT_TRUE(node->GetBootAnimation());
    node->SetBootAnimation(false);
    ASSERT_FALSE(node->GetBootAnimation());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetFingerprintAndGetFingerprint, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    ASSERT_NE(node, nullptr);
    node->SetFingerprint(true);
    ASSERT_TRUE(node->GetFingerprint());
    node->SetFingerprint(false);
    ASSERT_FALSE(node->GetFingerprint());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetNodeCostAndGetNodeCost, TestSize.Level1)
{
    RSSurfaceRenderNode surfaceRenderNode(id, context);
    ASSERT_EQ(surfaceRenderNode.GetNodeCost(), 0);
    surfaceRenderNode.SetNodeCost(DEFAULT_NODE_COST);
    ASSERT_EQ(surfaceRenderNode.GetNodeCost(), DEFAULT_NODE_COST);
    ASSERT_EQ(surfaceRenderNode.nodeCost_, DEFAULT_NODE_COST);
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, IsCloneNodeFlag, TestSize.Level1)
{
    RSSurfaceRenderNode surfaceRenderNode(id, context);
    ASSERT_FALSE(surfaceRenderNode.IsCloneNode());
    surfaceRenderNode.isCloneNode_ = true;
    ASSERT_TRUE(surfaceRenderNode.IsCloneNode());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, GetLeashWindowNestedSurfacesWithMixedChildren, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id);
    ASSERT_EQ(node->GetLeashWindowNestedSurfaces().size(), 0);
    node->nodeType_ = RSSurfaceNodeType::LEASH_WINDOW_NODE;
    ASSERT_TRUE(node->IsLeashWindow());

    auto surfaceChild = std::make_shared<RSSurfaceRenderNode>(id + 1);
    auto canvasChild = std::make_shared<RSCanvasRenderNode>(id + 2);
    std::vector<std::shared_ptr<RSRenderNode>> children;
    children.push_back(surfaceChild);
    children.push_back(canvasChild);
    node->fullChildrenList_ = std::make_shared<std::vector<std::shared_ptr<RSRenderNode>>>(children);
    ASSERT_EQ(node->GetLeashWindowNestedSurfaces().size(), 1);
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, UpdateAbilityNodeIdsAndReset, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id);
    NodeId abilityNodeId = DEFAULT_NODE_ID;
    node->UpdateAbilityNodeIds(abilityNodeId, true);
    ASSERT_EQ(node->GetAbilityNodeIds().count(abilityNodeId), 1);

    std::unordered_set<NodeId> nodeIds;
    nodeIds.insert(abilityNodeId + 1);
    node->AddAbilityComponentNodeIds(nodeIds);
    ASSERT_EQ(node->GetAbilityNodeIds().count(abilityNodeId), 1);

    node->ResetAbilityNodeIds();
    ASSERT_TRUE(node->GetAbilityNodeIds().empty());
    node->UpdateAbilityNodeIds(abilityNodeId, false);
    ASSERT_TRUE(node->GetAbilityNodeIds().empty());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetSecurityLayerAndGetSpecialLayer, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    ASSERT_NE(node, nullptr);
    ASSERT_FALSE(node->GetSpecialLayerMgr().Find(SpecialLayerType::SECURITY));
    node->SetSecurityLayer(true);
    ASSERT_TRUE(node->GetSpecialLayerMgr().Find(SpecialLayerType::SECURITY));
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetProtectedLayerAndGetSpecialLayer, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    ASSERT_NE(node, nullptr);
    node->SetProtectedLayer(true);
    ASSERT_TRUE(node->GetSpecialLayerMgr().Find(SpecialLayerType::PROTECTED));
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetSkipLayerAndGetSpecialLayer, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    ASSERT_NE(node, nullptr);
    node->SetSkipLayer(true);
    ASSERT_TRUE(node->GetSpecialLayerMgr().Find(SpecialLayerType::SKIP));
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetSnapshotSkipLayerAndGetSpecialLayer, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    ASSERT_NE(node, nullptr);
    node->SetSnapshotSkipLayer(true);
    ASSERT_TRUE(node->GetSpecialLayerMgr().Find(SpecialLayerType::SNAPSHOT_SKIP));
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, UpdateBlackListStatusWithVirtualScreen, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    ASSERT_NE(rsContext, nullptr);
    auto node = std::make_shared<RSSurfaceRenderNode>(id, rsContext);
    ASSERT_NE(node, nullptr);

    ScreenId virtualScreenId = VIRTUAL_SCREEN_ID;
    node->UpdateBlackListStatus(virtualScreenId);
    ASSERT_TRUE(node->GetSpecialLayerMgr().FindWithScreen(virtualScreenId, SpecialLayerType::IS_BLACK_LIST));
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetGlobalPositionEnabledAndGet, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    node->stagingRenderParams_ = std::make_unique<RSRenderParams>(id);
    node->SetGlobalPositionEnabled(true);
    ASSERT_TRUE(node->GetGlobalPositionEnabled());
    node->SetGlobalPositionEnabled(false);
    ASSERT_FALSE(node->GetGlobalPositionEnabled());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetHwcGlobalPositionEnabledAndGet, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    node->stagingRenderParams_ = std::make_unique<RSRenderParams>(id);
    node->SetHwcGlobalPositionEnabled(true);
    ASSERT_TRUE(node->GetHwcGlobalPositionEnabled());
    node->SetHwcGlobalPositionEnabled(false);
    ASSERT_FALSE(node->GetHwcGlobalPositionEnabled());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetHwcCrossNodeAndIsHwcCrossNode, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    node->stagingRenderParams_ = std::make_unique<RSRenderParams>(id);
    node->SetHwcCrossNode(true);
    ASSERT_TRUE(node->IsHwcCrossNode());
    node->SetHwcCrossNode(false);
    ASSERT_FALSE(node->IsHwcCrossNode());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetAncestorScreenNodeAndGetAncestorScreenNode, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    ASSERT_EQ(node->GetAncestorScreenNode().lock(), nullptr);
    auto displayNode = std::make_shared<RSBaseRenderNode>(id + 1, context);
    node->SetAncestorScreenNode(displayNode);
    ASSERT_EQ(node->GetAncestorScreenNode().lock(), displayNode);
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetCornerRadiusInfoForDRMAndGet, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    ASSERT_NE(rsContext, nullptr);
    auto node = std::make_shared<RSSurfaceRenderNode>(id, rsContext);
    ASSERT_NE(node, nullptr);
    std::vector<float> cornerRadiusInfo = {};
    node->SetCornerRadiusInfoForDRM(cornerRadiusInfo);
    ASSERT_TRUE(node->GetCornerRadiusInfoForDRM().empty());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, ShouldPrepareSubnodesWithDifferentNodeTypes, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    node->SetDstRect(RectI());
    node->nodeType_ = RSSurfaceNodeType::APP_WINDOW_NODE;
    ASSERT_FALSE(node->ShouldPrepareSubnodes());

    node->SetDstRect(RectI(0, 0, LARGE_RECT_EDGE, LARGE_RECT_EDGE));
    node->nodeType_ = RSSurfaceNodeType::SCB_SCREEN_NODE;
    ASSERT_TRUE(node->ShouldPrepareSubnodes());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, DirtyRegionDumpWithAndWithoutDirtyManager, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    node->DirtyRegionDump();

    node->dirtyManager_.reset();
    std::string dump = node->DirtyRegionDump();
    ASSERT_NE(dump, "");
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, UpdateSrcRectAndIsYUVBufferFormatWithoutBuffer, TestSize.Level1)
{
    Drawing::Canvas canvas;
    Drawing::RectI dstRect(0, 0, LARGE_RECT_EDGE, LARGE_RECT_EDGE);
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    node->UpdateSrcRect(canvas, dstRect, false);
    ASSERT_FALSE(node->IsYUVBufferFormat());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, OnTreeStateChangedWithDifferentNodeTypes, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id);
    node->OnTreeStateChanged();
    ASSERT_TRUE(node->grContext_ == nullptr);
    ASSERT_FALSE(node->IsOnTheTree());

    auto sharedContext = std::make_shared<RSContext>();
    node->context_ = sharedContext;
    node->nodeType_ = RSSurfaceNodeType::LEASH_WINDOW_NODE;
    node->OnTreeStateChanged();
    ASSERT_TRUE(node->IsLeashWindow());

    node->nodeType_ = RSSurfaceNodeType::ABILITY_COMPONENT_NODE;
    node->OnTreeStateChanged();
    ASSERT_TRUE(node->IsAbilityComponent());

    node->isOnTheTree_ = true;
    node->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    node->isHardwareEnabledNode_ = true;
    node->OnTreeStateChanged();
    ASSERT_TRUE(node->IsHardwareEnabledType());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetBundleNameAndGetBundleName, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    ASSERT_TRUE(node->GetBundleName().empty());
    std::string bundleName = "com.example.surface.five";
    node->SetBundleName(bundleName);
    ASSERT_EQ(node->GetBundleName(), bundleName);
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetOffsetAndGetOffset, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    ASSERT_EQ(node->GetOffSetX(), 0);
    ASSERT_EQ(node->GetOffSetY(), 0);
    node->SetOffset(OFFSET_X, OFFSET_Y);
    ASSERT_EQ(node->GetOffSetX(), OFFSET_X);
    ASSERT_EQ(node->GetOffSetY(), OFFSET_Y);
    node->SetOffSetX(0);
    node->SetOffSetY(0);
    ASSERT_EQ(node->GetOffSetX(), 0);
    ASSERT_EQ(node->GetOffSetY(), 0);
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetVisibleRegionAndGetBound, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    ASSERT_TRUE(node->GetVisibleRegion().IsEmpty());
    RectI visibleRect(0, 0, LARGE_RECT_EDGE, SMALL_RECT_EDGE);
    Occlusion::Region region(visibleRect);
    node->SetVisibleRegion(region);
    ASSERT_EQ(node->GetVisibleRegion().GetBound(), visibleRect);
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetSrcRectAndDstRect, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    RectI srcRect(0, 0, SMALL_RECT_EDGE, SMALL_RECT_EDGE);
    RectI dstRect(0, 0, LARGE_RECT_EDGE, LARGE_RECT_EDGE);
    node->SetSrcRect(srcRect);
    node->SetDstRect(dstRect);
    ASSERT_EQ(node->GetSrcRect(), srcRect);
    ASSERT_EQ(node->GetDstRect(), dstRect);
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetLocalZOrderAndGetLocalZOrder, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    node->SetLocalZOrder(DEFAULT_LOCAL_Z_ORDER);
    ASSERT_FLOAT_EQ(node->GetLocalZOrder(), DEFAULT_LOCAL_Z_ORDER);
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetHardwareStateFlagsAndGet, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    node->SetLayerTop(true);
    ASSERT_TRUE(node->IsLayerTop());
    node->SetForceRefresh(true);
    ASSERT_TRUE(node->IsForceRefresh());
    node->SetHardwareEnableHint(true);
    ASSERT_TRUE(node->IsHardwareEnableHint());
    node->SetSplitSurfaceNode(true);
    ASSERT_TRUE(node->IsSplitSurfaceNode());
    node->SetIsRotating(true);
    ASSERT_TRUE(node->IsRotating());
    node->SetIsScale(true);
    ASSERT_TRUE(node->IsScale());
    node->ResetRotateState();
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetIntersectFlagsAndGet, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    node->SetIntersectWithAIBar(true);
    ASSERT_TRUE(node->GetIntersectWithAIBar());
    node->SetIntersectWithFilterNode(true);
    ASSERT_TRUE(node->GetIntersectWithFilterNode());
    node->SetIntersectWithAIBar(false);
    ASSERT_FALSE(node->GetIntersectWithAIBar());
    node->SetIntersectWithFilterNode(false);
    ASSERT_FALSE(node->GetIntersectWithFilterNode());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetHardwareForcedDisabledStatesAndGet, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    node->SetHardwareForcedDisabledState(true);
    ASSERT_TRUE(node->IsHardwareForcedDisabled());
    node->SetHardwareForcedDisabledStateByFilter(true);
    ASSERT_TRUE(node->IsHardwareForcedDisabledByFilter());
    node->SetHardwareForcedDisabledState(false);
    node->SetHardwareForcedDisabledStateByFilter(false);
    ASSERT_FALSE(node->IsHardwareForcedDisabledByFilter());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetHdrAndHwcFlagsAndGet, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    node->SetHdrForceHwcEnabled(true);
    ASSERT_TRUE(node->IsHdrForceHwcEnabled());
    node->SetIsLastFrameHwcEnabled(true);
    ASSERT_TRUE(node->GetIsLastFrameHwcEnabled());
    node->SetNeedCollectHwcNode(true);
    ASSERT_TRUE(node->GetNeedCollectHwcNode());
    node->ResetNeedCollectHwcNode();
    ASSERT_FALSE(node->GetNeedCollectHwcNode());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetSolidLayerAndHdrPresentAndGet, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    node->SetSolidLayerEnabled(true);
    ASSERT_TRUE(node->GetSolidLayerEnabled());
    node->SetHDRPresent(true);
    ASSERT_TRUE(node->GetHDRPresent());
    node->SetSolidLayerEnabled(false);
    node->SetHDRPresent(false);
    ASSERT_FALSE(node->GetSolidLayerEnabled());
    ASSERT_FALSE(node->GetHDRPresent());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetSubNodeShouldPaintAndReset, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    ASSERT_FALSE(node->HasSubNodeShouldPaint());
    node->SetSubNodeShouldPaint();
    ASSERT_TRUE(node->HasSubNodeShouldPaint());
    node->ResetSubNodeShouldPaint();
    ASSERT_FALSE(node->HasSubNodeShouldPaint());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetNodeDirtyAndGetNodeDirty, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    ASSERT_FALSE(node->IsNodeDirty());
    node->SetNodeDirty(true);
    ASSERT_TRUE(node->IsNodeDirty());
    node->SetNodeDirty(false);
    ASSERT_FALSE(node->IsNodeDirty());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetSourceScreenRenderNodeIdAndGet, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    NodeId sourceNodeId = DEFAULT_NODE_ID;
    node->SetSourceScreenRenderNodeId(sourceNodeId);
    ASSERT_EQ(node->GetSourceDisplayRenderNodeId(), sourceNodeId);
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, ResetSurfaceOpaqueRegionWithDifferentRotations, TestSize.Level1)
{
    RSSurfaceRenderNode surfaceRenderNode(id, context);
    RectI screenRect { 0, 0, SCREEN_RECT_WIDTH, SCREEN_RECT_HEIGHT };
    RectI absRect { 0, ABS_RECT_TOP, ABS_RECT_RIGHT, ABS_RECT_BOTTOM };
    surfaceRenderNode.SetAbilityBGAlpha(MAX_ALPHA);
    surfaceRenderNode.SetGlobalAlpha(DEFAULT_GLOBAL_ALPHA);
    surfaceRenderNode.SetSurfaceNodeType(RSSurfaceNodeType::APP_WINDOW_NODE);
    surfaceRenderNode.SetContainerWindow(true, rrect);
    Vector4<int> dstCornerRadius(CORNER_RADIUS, CORNER_RADIUS, CORNER_RADIUS, CORNER_RADIUS);
    surfaceRenderNode.ResetSurfaceOpaqueRegion(
        screenRect, absRect, ScreenRotation::ROTATION_0, false, dstCornerRadius);
    surfaceRenderNode.ResetSurfaceOpaqueRegion(
        screenRect, absRect, ScreenRotation::ROTATION_90, false, dstCornerRadius);
    surfaceRenderNode.ResetSurfaceOpaqueRegion(
        screenRect, absRect, ScreenRotation::ROTATION_180, false, dstCornerRadius);
    surfaceRenderNode.ResetSurfaceOpaqueRegion(
        screenRect, absRect, ScreenRotation::ROTATION_270, false, dstCornerRadius);
    ASSERT_TRUE(true);
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, SetForceHardwareAndFixRotation, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    node->InitRenderParams();
    node->SetForceHardwareAndFixRotation(true);
    ASSERT_TRUE(node->isFixRotationByUser_);
    node->SetForceHardwareAndFixRotation(false);
    ASSERT_FALSE(node->isFixRotationByUser_);
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, CollectSurfaceWithDifferentNodeTypes, TestSize.Level1)
{
    auto node = std::make_shared<RSSurfaceRenderNode>(id, context);
    auto baseNode = std::make_shared<RSBaseRenderNode>(id + 1);
    std::vector<RSBaseRenderNode::SharedPtr> vec;
    bool isUniRender = true;

    node->nodeType_ = RSSurfaceNodeType::SCB_SCREEN_NODE;
    node->CollectSurface(baseNode, vec, isUniRender, true);
    ASSERT_TRUE(node->IsScbScreen());

    node->nodeType_ = RSSurfaceNodeType::STARTING_WINDOW_NODE;
    node->CollectSurface(baseNode, vec, isUniRender, true);
    ASSERT_TRUE(node->IsStartingWindow());

    node->nodeType_ = RSSurfaceNodeType::LEASH_WINDOW_NODE;
    node->CollectSurface(baseNode, vec, false, false);
    ASSERT_TRUE(node->IsLeashWindow());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, ResetSurfaceOpaqueRegionWithBehindWindowOcclusion, TestSize.Level1)
{
    auto surfaceRenderNode = std::make_shared<MockFiveSurfaceRenderNode>(id);
    ASSERT_NE(surfaceRenderNode, nullptr);
    RectI screenRect { 0, 0, SCREEN_RECT_WIDTH, SCREEN_RECT_HEIGHT };
    RectI absRect { 0, ABS_RECT_TOP, ABS_RECT_RIGHT, ABS_RECT_BOTTOM };
    surfaceRenderNode->SetAbilityBGAlpha(0);
    Vector4<int> dstCornerRadius(0, 0, 0, 0);
    surfaceRenderNode->occlusionRegionBehindWindow_ = Occlusion::Region(Occlusion::Rect(defaultLargeRect));
    EXPECT_CALL(*surfaceRenderNode, NeedDrawBehindWindow()).WillRepeatedly(testing::Return(true));
    EXPECT_CALL(*surfaceRenderNode, GetFilterRect()).WillRepeatedly(testing::Return(defaultSmallRect));
    surfaceRenderNode->ResetSurfaceOpaqueRegion(
        screenRect, absRect, ScreenRotation::ROTATION_0, false, dstCornerRadius);
    ASSERT_TRUE(surfaceRenderNode->IsBehindWindowOcclusionChanged());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, ResetSurfaceOpaqueRegionWithoutBehindWindowOcclusion, TestSize.Level1)
{
    auto surfaceRenderNode = std::make_shared<MockFiveSurfaceRenderNode>(id);
    ASSERT_NE(surfaceRenderNode, nullptr);
    RectI screenRect { 0, 0, SCREEN_RECT_WIDTH, SCREEN_RECT_HEIGHT };
    RectI absRect { 0, ABS_RECT_TOP, ABS_RECT_RIGHT, ABS_RECT_BOTTOM };
    surfaceRenderNode->SetAbilityBGAlpha(0);
    Vector4<int> dstCornerRadius(0, 0, 0, 0);
    surfaceRenderNode->occlusionRegionBehindWindow_ = Occlusion::Region(Occlusion::Rect(defaultLargeRect));
    EXPECT_CALL(*surfaceRenderNode, NeedDrawBehindWindow()).WillRepeatedly(testing::Return(false));
    surfaceRenderNode->ResetSurfaceOpaqueRegion(
        screenRect, absRect, ScreenRotation::ROTATION_0, false, dstCornerRadius);
    ASSERT_TRUE(surfaceRenderNode->IsBehindWindowOcclusionChanged());
}

HWTEST_F(RSSurfaceRenderNodeFiveUtilTest, ResetSurfaceOpaqueRegionWithEmptySurfaceArea, TestSize.Level1)
{
    auto surfaceRenderNode = std::make_shared<MockFiveSurfaceRenderNode>(id);
    ASSERT_NE(surfaceRenderNode, nullptr);
    RectI screenRect { defaultLargeRect };
    RectI absRect { defaultSmallRect };
    surfaceRenderNode->SetAbilityBGAlpha(MAX_ALPHA);
    Vector4<int> cornerRadius { CORNER_RADIUS, CORNER_RADIUS, CORNER_RADIUS, CORNER_RADIUS };
    surfaceRenderNode->occlusionRegionBehindWindow_ = Occlusion::Region(Occlusion::Rect(defaultLargeRect));
    surfaceRenderNode->oldDirtyInSurface_ = RectI();
    surfaceRenderNode->ResetSurfaceOpaqueRegion(
        screenRect, absRect, ScreenRotation::ROTATION_0, false, cornerRadius);
    EXPECT_TRUE(surfaceRenderNode->opaqueRegion_.IsEmpty());
    EXPECT_TRUE(surfaceRenderNode->transparentRegion_.IsEmpty());
}
} // namespace Rosen
} // namespace OHOS
