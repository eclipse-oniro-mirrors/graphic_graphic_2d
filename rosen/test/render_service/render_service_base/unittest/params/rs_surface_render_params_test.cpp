/*
 * Copyright (c) 2024-2024 Huawei Device Co., Ltd.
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

#include "gtest/gtest.h"
#include "params/rs_surface_render_params.h"
#include "pipeline/rs_dirty_region_manager.h"
#include "pipeline/rs_screen_render_node.h"
#include "limit_number.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
const RectI DEFAULT_RECT = {0, 0, 100, 100};
constexpr NodeId DEFAULT_NODEID = 1;
constexpr ScreenId DEFAULT_SCREENID = 0;
constexpr uint32_t ROG_RENDER_WIDTH = 1080;
constexpr uint32_t ROG_RENDER_HEIGHT = 2400;
constexpr int32_t ROG_RATIO = 2;
constexpr uint32_t ROG_PHY_WIDTH = ROG_RENDER_WIDTH * static_cast<uint32_t>(ROG_RATIO);
constexpr uint32_t ROG_PHY_HEIGHT = ROG_RENDER_HEIGHT * static_cast<uint32_t>(ROG_RATIO);
constexpr uint32_t DEFAULT_REFRESH_RATE = 60;

std::shared_ptr<RSScreenRenderNode> CreateScreenNodeWithSamplingMode(ScreenSamplingMode samplingMode,
    uint32_t phyWidth = ROG_PHY_WIDTH, uint32_t phyHeight = ROG_PHY_HEIGHT)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(DEFAULT_NODEID, DEFAULT_SCREENID);
    auto resolution = resolutionValType(ROG_RENDER_WIDTH, ROG_RENDER_HEIGHT);
    screenNode->UpdateScreenProperty(ScreenPropertyType::RENDER_RESOLUTION,
        sptr<ScreenProperty<resolutionValType>>::MakeSptr(resolution));
    auto phyResolution = phyResolutionValType(phyWidth, phyHeight, DEFAULT_REFRESH_RATE);
    screenNode->UpdateScreenProperty(ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE,
        sptr<ScreenProperty<phyResolutionValType>>::MakeSptr(phyResolution));
    screenNode->UpdateScreenProperty(ScreenPropertyType::SAMPLING_MODE,
        sptr<ScreenProperty<uint32_t>>::MakeSptr(static_cast<uint32_t>(samplingMode)));
    return screenNode;
}
} // namespace

constexpr int32_t SET_DISPLAY_NITS = 100;
constexpr float_t SET_BRIGHTNESS_RATIO = 0.5f;
class RSSurfaceRenderParamsTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};
void RSSurfaceRenderParamsTest::SetUpTestCase() {}
void RSSurfaceRenderParamsTest::TearDownTestCase() {}
void RSSurfaceRenderParamsTest::SetUp() {}
void RSSurfaceRenderParamsTest::TearDown() {}

/**
 * @tc.name: SetOccludedByFilterCache
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetOccludedByFilterCache, TestSize.Level1)
{
    RSSurfaceRenderParams params(100);
    params.SetOccludedByFilterCache(false);
    EXPECT_EQ(params.needSync_, false);

    params.SetOccludedByFilterCache(true);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: SetFilterCacheFullyCovered
 * @tc.desc: test SetFilterCacheFullyCovered successfully
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetFilterCacheFullyCovered, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    params.SetFilterCacheFullyCovered(true);
    EXPECT_EQ(params.GetFilterCacheFullyCovered(), true);
}

/**
 * @tc.name: CheckValidFilterCacheFullyCoverTarget
 * @tc.desc: test CheckValidFilterCacheFullyCoverTarget correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSSurfaceRenderParamsTest, CheckValidFilterCacheFullyCoverTarget, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    params.isFilterCacheFullyCovered_ = false;
    params.CheckValidFilterCacheFullyCoverTarget(true, DEFAULT_RECT, DEFAULT_RECT);
    EXPECT_EQ(params.isFilterCacheFullyCovered_, true);

    params.isFilterCacheFullyCovered_ = false;
    params.CheckValidFilterCacheFullyCoverTarget(false, DEFAULT_RECT, DEFAULT_RECT);
    EXPECT_EQ(params.isFilterCacheFullyCovered_, false);

    params.isFilterCacheFullyCovered_ = true;
    params.CheckValidFilterCacheFullyCoverTarget(false, DEFAULT_RECT, DEFAULT_RECT);
    EXPECT_EQ(params.isFilterCacheFullyCovered_, true);
}

/**
 * @tc.name: SetHardwareEnabled
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetHardwareEnabled, TestSize.Level1)
{
    RSSurfaceRenderParams params(101);
    params.SetHardwareEnabled(false);
    EXPECT_EQ(params.needSync_, false);

    params.SetHardwareEnabled(true);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: SetLastFrameHardwareEnabled
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetLastFrameHardwareEnabled, TestSize.Level1)
{
    RSSurfaceRenderParams params(102);
    params.SetLastFrameHardwareEnabled(false);
    EXPECT_EQ(params.needSync_, false);

    params.SetLastFrameHardwareEnabled(true);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: SetLayerSourceTuning
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetLayerSourceTuning, TestSize.Level1)
{
    RSSurfaceRenderParams params(103);
    params.SetLayerSourceTuning(false);
    EXPECT_EQ(params.needSync_, false);

    params.SetLayerSourceTuning(true);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: SetFixRotationByUser
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetFixRotationByUser, TestSize.Level1)
{
    RSSurfaceRenderParams params(104);
    params.SetFixRotationByUser(false);
    EXPECT_EQ(params.needSync_, false);

    params.SetFixRotationByUser(true);
    EXPECT_EQ(params.needSync_, true);
}


/**
 * @tc.name: SetSurfaceCacheContentStatic
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetSurfaceCacheContentStatic, TestSize.Level1)
{
    RSSurfaceRenderParams params(105);
    params.SetSurfaceCacheContentStatic(false, false);
    EXPECT_EQ(params.needSync_, false);

    params.SetSurfaceCacheContentStatic(true, false);
    EXPECT_EQ(params.needSync_, false);

    params.SetSurfaceCacheContentStatic(true, true);
    EXPECT_EQ(params.needSync_, true);

    RSSurfaceRenderParams paramsAno(106);
    paramsAno.surfaceCacheContentStatic_ = true;
    params.SetSurfaceCacheContentStatic(false, true);
    EXPECT_EQ(params.needSync_, true);

    params.SetSurfaceCacheContentStatic(false, false);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: SetSurfaceSubTreeDirty
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetSurfaceSubTreeDirty, TestSize.Level1)
{
    RSSurfaceRenderParams params(107);
    params.SetSurfaceSubTreeDirty(false);
    EXPECT_EQ(params.needSync_, false);

    params.SetSurfaceSubTreeDirty(true);
    EXPECT_EQ(params.needSync_, true);
}

/**
* @tc.name: SetGpuOverDrawBufferOptimizeNode
* @tc.desc:
* @tc.type:FUNC
* @tc.require:
*/
HWTEST_F(RSSurfaceRenderParamsTest, SetGpuOverDrawBufferOptimizeNode, TestSize.Level1)
{
    RSSurfaceRenderParams params(108);
    params.SetGpuOverDrawBufferOptimizeNode(false);
    EXPECT_EQ(params.needSync_, false);

    params.SetGpuOverDrawBufferOptimizeNode(true);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: SetOverDrawBufferNodeCornerRadius
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetOverDrawBufferNodeCornerRadius, TestSize.Level1)
{
    RSSurfaceRenderParams params(109);
    params.SetOverDrawBufferNodeCornerRadius(false);
    EXPECT_EQ(params.needSync_, false);

    params.SetOverDrawBufferNodeCornerRadius(true);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: DisplayNitTest
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, DisplayNitTest, TestSize.Level1)
{
    RSSurfaceRenderParams params(110);
    params.SetDisplayNit(SET_DISPLAY_NITS);
    EXPECT_EQ(params.GetDisplayNit(), SET_DISPLAY_NITS);
}

/**
 * @tc.name: BrightnessRatioTest
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, BrightnessRatioTest, TestSize.Level1)
{
    RSSurfaceRenderParams params(111);
    params.SetBrightnessRatio(SET_BRIGHTNESS_RATIO);
    EXPECT_EQ(params.GetBrightnessRatio(), SET_BRIGHTNESS_RATIO);
}

/**
 * @tc.name: SetGlobalPositionEnabled
 * @tc.desc: SetGlobalPositionEnabled and GetGlobalPositionEnabled test
 * @tc.type:FUNC
 * @tc.require: issueIATYMW
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetGlobalPositionEnabled, TestSize.Level1)
{
    RSSurfaceRenderParams params(112);
    params.SetGlobalPositionEnabled(false);
    EXPECT_EQ(params.GetGlobalPositionEnabled(), false);

    params.SetGlobalPositionEnabled(true);
    EXPECT_EQ(params.GetGlobalPositionEnabled(), true);
}

/**
 * @tc.name: NeedCacheSurface
 * @tc.desc: SetNeedCacheSurface and GetNeedCacheSurface test
 * @tc.type:FUNC
 * @tc.require: issueIAVLLE
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetNeedCacheSurface, TestSize.Level1)
{
    uint64_t nodeId = 113;
    RSSurfaceRenderParams params(nodeId);
    params.SetNeedCacheSurface(true);
    EXPECT_EQ(params.GetNeedCacheSurface(), true);
    EXPECT_EQ(params.needSync_, true);

    params.SetNeedCacheSurface(false);
    EXPECT_EQ(params.GetNeedCacheSurface(), false);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: SetHardCursorStatus
 * @tc.desc: SetHardCursorStatus and GetHardCursorStatus test
 * @tc.type:FUNC
 * @tc.require: issueIAX2SN
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetHardCursorStatusTest, TestSize.Level1)
{
    RSSurfaceRenderParams params(114);
    params.SetHardCursorStatus(false);
    EXPECT_EQ(params.needSync_, false);
    EXPECT_EQ(params.GetHardCursorStatus(), false);

    params.SetHardCursorStatus(true);
    EXPECT_EQ(params.needSync_, true);
    EXPECT_EQ(params.GetHardCursorStatus(), true);
}

/**
 * @tc.name: SetLayerTop_001
 * @tc.desc: Test function SetLayerTop
 * @tc.type:FUNC
 * @tc.require:issueIB1KXV
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetLayerTop_001, TestSize.Level2)
{
    RSSurfaceRenderParams params(115);
    params.needSync_ = false;
    params.isLayerTop_  = false;

    bool isLayerTop = params.isLayerTop_;
    params.SetLayerTop(isLayerTop);
    EXPECT_EQ(params.needSync_, false);
    EXPECT_EQ(params.isLayerTop_, isLayerTop);
}

/**
 * @tc.name: SetLayerTop_002
 * @tc.desc: Test function SetLayerTop
 * @tc.type:FUNC
 * @tc.require:issueIB1KXV
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetLayerTop_002, TestSize.Level2)
{
    RSSurfaceRenderParams params(115);
    params.needSync_ = false;
    params.isLayerTop_  = false;

    bool isLayerTop = !params.isLayerTop_;
    params.SetLayerTop(isLayerTop);
    EXPECT_EQ(params.needSync_, true);
    EXPECT_EQ(params.isLayerTop_, isLayerTop);
}

/**
 * @tc.name: SetForceRefresh_001
 * @tc.desc: Test function SetForceRefresh
 * @tc.type:FUNC
 * @tc.require:issueIB1KXV
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetForceRefresh_001, TestSize.Level2)
{
    RSSurfaceRenderParams params(115);
    params.needSync_ = false;
    params.isForceRefresh_  = false;

    bool isForceRefresh = params.isForceRefresh_;
    params.SetForceRefresh(isForceRefresh);
    EXPECT_EQ(params.needSync_, false);
    EXPECT_EQ(params.isForceRefresh_, isForceRefresh);
}

/**
 * @tc.name: SetForceRefresh_002
 * @tc.desc: Test function SetForceRefresh
 * @tc.type:FUNC
 * @tc.require:issueIB1KXV
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetForceRefresh_002, TestSize.Level2)
{
    RSSurfaceRenderParams params(115);
    params.needSync_ = false;
    params.isForceRefresh_ = false;

    bool isForceRefresh = !params.isForceRefresh_;
    params.SetForceRefresh(isForceRefresh);
    EXPECT_EQ(params.needSync_, true);
    EXPECT_EQ(params.isForceRefresh_, isForceRefresh);
}

/**
 * @tc.name: SetIsBufferFlushed
 * @tc.desc: SetIsBufferFlushed and GetIsBufferFlushed test
 * @tc.type:FUNC
 * @tc.require: issueIBEBTA
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetIsBufferFlushed, TestSize.Level1)
{
    RSSurfaceRenderParams params(116);
    params.SetIsBufferFlushed(false);
    EXPECT_EQ(params.GetIsBufferFlushed(), false);

    params.SetIsBufferFlushed(true);
    EXPECT_EQ(params.GetIsBufferFlushed(), true);
}

/**
 * @tc.name: GetClonedNodeRenderDrawable
 * @tc.desc: Test function GetClonedNodeRenderDrawable
 * @tc.type:FUNC
 * @tc.require: issueIBH7WD
 */
HWTEST_F(RSSurfaceRenderParamsTest, GetClonedNodeRenderDrawable, TestSize.Level2)
{
    RSSurfaceRenderParams params(117);
    auto clonedNodeRenderDrawable = params.GetClonedNodeRenderDrawable();
    EXPECT_TRUE(clonedNodeRenderDrawable.expired());
}

/**
 * @tc.name: IsCloneNode
 * @tc.desc: Test function IsCloneNode
 * @tc.type:FUNC
 * @tc.require: issueIBH7WD
 */
HWTEST_F(RSSurfaceRenderParamsTest, IsCloneNode, TestSize.Level2)
{
    RSSurfaceRenderParams params(118);
    auto result = params.IsCloneNode();
    EXPECT_FALSE(result);
}

/**
 * @tc.name: ClonedSourceNode
 * @tc.desc: Test function ClonedSourceNode
 * @tc.type:FUNC
 * @tc.require: issueIBH7WD
 */
HWTEST_F(RSSurfaceRenderParamsTest, ClonedSourceNode, TestSize.Level2)
{
    RSSurfaceRenderParams params(119);
    auto result = params.ClonedSourceNode();
    EXPECT_FALSE(result);
}

/**
 * @tc.name: SetIsCloned
 * @tc.desc: Test function SetIsCloned
 * @tc.type:FUNC
 * @tc.require: issueIBH7WD
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetIsCloned, TestSize.Level2)
{
    RSSurfaceRenderParams params(120);
    params.SetIsCloned(true);
    EXPECT_TRUE(params.clonedSourceNode_);
}

/**
 * @tc.name: isClonedNodeOnTheTree
 * @tc.desc: Test function isClonedNodeOnTheTree
 * @tc.type:FUNC
 * @tc.require: issueIBKU7U
 */
HWTEST_F(RSSurfaceRenderParamsTest, isClonedNodeOnTheTree, TestSize.Level2)
{
    RSSurfaceRenderParams params(121);
    auto result = params.IsClonedNodeOnTheTree();
    EXPECT_FALSE(result);
}

/**
 * @tc.name: SdrNitTest
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SdrNitTest, TestSize.Level1)
{
    RSSurfaceRenderParams params(122);
    params.SetSdrNit(SET_DISPLAY_NITS);
    EXPECT_EQ(params.GetSdrNit(), SET_DISPLAY_NITS);
}

/**
 * @tc.name: LayerLinearMatrixTest
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, LayerLinearMatrixTest, TestSize.Level1)
{
    RSSurfaceRenderParams params(123);
    std::vector<float> matrix = {1.0f, 2.0f, 3.0f};
    params.SetLayerLinearMatrix(matrix);
    EXPECT_EQ(params.GetLayerLinearMatrix(), matrix);
}

/**
 * @tc.name: GetSourceScreenRenderNodeDrawable
 * @tc.desc: Test function GetSourceScreenRenderNodeDrawable
 * @tc.type:FUNC
 * @tc.require: issueIBKU7U
 */
HWTEST_F(RSSurfaceRenderParamsTest, GetSourceScreenRenderNodeDrawable, TestSize.Level1)
{
    constexpr NodeId id = 124;
    RSSurfaceRenderParams params(id);
    params.sourceDisplayRenderNodeDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    EXPECT_TRUE(params.GetSourceDisplayRenderNodeDrawable().expired());
}

/**
 * @tc.name: SetFrameGravityNewVersionEnabledTest
 * @tc.desc: SetFrameGravityNewVersionEnabled and GetFrameGravityNewVersionEnabled
 * @tc.type: FUNC
 * @tc.require: issueIC8CDF
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetFrameGravityNewVersionEnabledTest, TestSize.Level1)
{
    RSSurfaceRenderParams params(128);
    params.SetFrameGravityNewVersionEnabled(false);
    EXPECT_EQ(params.GetFrameGravityNewVersionEnabled(), false);

    params.SetFrameGravityNewVersionEnabled(true);
    EXPECT_EQ(params.GetFrameGravityNewVersionEnabled(), true);
}

/**
 * @tc.name: SetSurfaceBufferOpaqueTest
 * @tc.desc: SetSurfaceBufferOpaque and GetSurfaceBufferOpaque
 * @tc.type: FUNC
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetSurfaceBufferOpaqueTest, TestSize.Level1)
{
    RSSurfaceRenderParams params(129);
    params.SetSurfaceBufferOpaque(false);
    EXPECT_EQ(params.GetSurfaceBufferOpaque(), false);
    params.SetSurfaceBufferOpaque(true);
    EXPECT_EQ(params.GetSurfaceBufferOpaque(), true);
}

/**
 * @tc.name: SetIsOnInternalScreenTest
 * @tc.desc: Test SetIsOnInternalScreen and GetIsOnInternalScreen
 * @tc.type: FUNC
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetIsOnInternalScreenTest, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    EXPECT_TRUE(params.GetIsOnInternalScreen());

    params.SetIsOnInternalScreen(params.GetIsOnInternalScreen());
    EXPECT_EQ(params.needSync_, false);

    params.SetIsOnInternalScreen(false);
    EXPECT_EQ(params.needSync_, true);
    EXPECT_FALSE(params.GetIsOnInternalScreen());
}

/**
 * @tc.name: SetGlassFree3DTest
 * @tc.desc: Test SetGlassFree3D and GetGlassFree3D
 * @tc.type: FUNC
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetGlassFree3DTest, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    EXPECT_FALSE(params.GetGlassFree3D());

    params.SetGlassFree3D(params.GetGlassFree3D());
    EXPECT_EQ(params.needSync_, false);

    params.SetGlassFree3D(true);
    EXPECT_EQ(params.needSync_, true);
    EXPECT_TRUE(params.GetGlassFree3D());
}

/**
 * @tc.name: IsRelated
 * @tc.desc: Test function IsRelated
 * @tc.type: FUNC
 */
HWTEST_F(RSSurfaceRenderParamsTest, IsRelated, TestSize.Level2)
{
    RSSurfaceRenderParams params(118);
    auto result = params.IsRelated();
    EXPECT_FALSE(result);
}

/**
 * @tc.name: IsRelatedSourceNode
 * @tc.desc: Test function IsRelatedSourceNode
 * @tc.type: FUNC
 */
HWTEST_F(RSSurfaceRenderParamsTest, IsRelatedSourceNode, TestSize.Level2)
{
    RSSurfaceRenderParams params(118);
    auto result = params.IsRelatedSourceNode();
    EXPECT_FALSE(result);
}

/**
 * @tc.name: SetAppRotationCorrectionTest
 * @tc.desc: SetAppRotationCorrection and GetAppRotationCorrection
 * @tc.type: FUNC
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetAppRotationCorrectionTest, TestSize.Level1)
{
    RSSurfaceRenderParams params(111);
    params.SetAppRotationCorrection(ScreenRotation::ROTATION_180);
    EXPECT_EQ(params.GetAppRotationCorrection(), ScreenRotation::ROTATION_180);
    params.SetAppRotationCorrection(ScreenRotation::ROTATION_180);
}

/**
 * @tc.name: SetRotationCorrectionDegreeTest
 * @tc.desc: SetRotationCorrectionDegree and GetRotationCorrectionDegree
 * @tc.type: FUNC
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetRotationCorrectionDegreeTest, TestSize.Level1)
{
    RSSurfaceRenderParams params(111);
    params.SetRotationCorrectionDegree(270);
    EXPECT_EQ(params.GetRotationCorrectionDegree(), 270);
    params.SetRotationCorrectionDegree(270);
}

/**
 * @tc.name: SetUifirstStartingWindowId
 * @tc.desc: Test set uifirst starting window id
 * @tc.type:FUNC
 * @tc.require: issue21674
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetUifirstStartingWindowId, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    NodeId startingWindowId = 100;
    params.SetUifirstStartingWindowId(startingWindowId);
    EXPECT_EQ(params.GetUifirstStartingWindowId(), startingWindowId);

    // Test setting multiple times
    params.SetUifirstStartingWindowId(startingWindowId);
    EXPECT_EQ(params.GetUifirstStartingWindowId(), startingWindowId);
}

/**
 * @tc.name: SetUifirstContentReady001
 * @tc.desc: Test SetUifirstContentReady with needSync behavior
 * @tc.type: FUNC
 * @tc.require: issue27213
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetUifirstContentReady001, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    EXPECT_FALSE(params.GetUifirstContentReady());

    // value changed -> set and mark needSync
    params.SetUifirstContentReady(true);
    EXPECT_TRUE(params.GetUifirstContentReady());
    EXPECT_TRUE(params.needSync_);

    // same value -> early return, keep needSync untouched
    params.needSync_ = false;
    params.SetUifirstContentReady(true);
    EXPECT_TRUE(params.GetUifirstContentReady());
    EXPECT_FALSE(params.needSync_);

    // value changed back -> set and mark needSync
    params.SetUifirstContentReady(false);
    EXPECT_FALSE(params.GetUifirstContentReady());
    EXPECT_TRUE(params.needSync_);
}

/**
 * @tc.name: SetUifirstContentReadyOnSync001
 * @tc.desc: Test OnSync copies uifirstContentReady from staging to target
 * @tc.type: FUNC
 * @tc.require: issue27213
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetUifirstContentReadyOnSync001, TestSize.Level1)
{
    RSSurfaceRenderParams source(DEFAULT_NODEID);
    source.SetUifirstContentReady(true);
    std::unique_ptr<RSRenderParams> target = std::make_unique<RSSurfaceRenderParams>(DEFAULT_NODEID);
    ASSERT_NE(target, nullptr);
    EXPECT_FALSE(static_cast<RSSurfaceRenderParams*>(target.get())->GetUifirstContentReady());
    source.OnSync(target);
    EXPECT_TRUE(static_cast<RSSurfaceRenderParams*>(target.get())->GetUifirstContentReady());
}

/**
 * @tc.name: SetIsParticipateInOcclusionTest
 * @tc.desc: Test SetIsParticipateInOcclusion and GetIsParticipateInOcclusion
 * @tc.type: FUNC
 * @tc.require: issues22651
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetIsParticipateInOcclusionTest, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);

    // Test set to true - should trigger needSync
    params.SetIsParticipateInOcclusion(true);
    EXPECT_EQ(params.GetIsParticipateInOcclusion(), true);
    EXPECT_EQ(params.needSync_, true);

    // Test set to false - should trigger needSync
    params.needSync_ = false;
    params.SetIsParticipateInOcclusion(false);
    EXPECT_EQ(params.GetIsParticipateInOcclusion(), false);
    EXPECT_EQ(params.needSync_, true);

    // Test set same value - should not trigger needSync
    params.needSync_ = false;
    params.SetIsParticipateInOcclusion(false);
    EXPECT_EQ(params.needSync_, false);
}
/**
 * @tc.name: SwapRelatedRenderParamsTest
 * @tc.desc: Test SwapRelatedRenderParams swaps occludedByFilterCache, skipDraw, matrix and shouldPaint
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SwapRelatedRenderParamsTest, TestSize.Level1)
{
    RSSurfaceRenderParams paramsA(DEFAULT_NODEID);
    RSSurfaceRenderParams paramsB(DEFAULT_NODEID);

    Drawing::Matrix matrixA;
    matrixA.SetScale(2.0f, 2.0f);
    Drawing::Matrix matrixB;
    matrixB.SetScale(3.0f, 3.0f);

    paramsA.SetOccludedByFilterCache(true);
    paramsB.SetOccludedByFilterCache(false);
    paramsA.SetSkipDraw(true);
    paramsB.SetSkipDraw(false);
    paramsA.SetMatrix(matrixA);
    paramsB.SetMatrix(matrixB);
    paramsA.SetShouldPaint(true);
    paramsB.SetShouldPaint(false);

    ASSERT_TRUE(paramsA.GetOccludedByFilterCache());
    ASSERT_FALSE(paramsB.GetOccludedByFilterCache());
    ASSERT_TRUE(paramsA.GetSkipDraw());
    ASSERT_FALSE(paramsB.GetSkipDraw());
    ASSERT_TRUE(paramsA.GetShouldPaint());
    ASSERT_FALSE(paramsB.GetShouldPaint());
    ASSERT_EQ(paramsA.GetMatrix().Get(Drawing::Matrix::SCALE_X), 2.0f);
    ASSERT_EQ(paramsB.GetMatrix().Get(Drawing::Matrix::SCALE_X), 3.0f);

    paramsA.SwapRelatedRenderParams(paramsB);

    ASSERT_FALSE(paramsA.GetOccludedByFilterCache());
    ASSERT_TRUE(paramsB.GetOccludedByFilterCache());
    ASSERT_FALSE(paramsA.GetSkipDraw());
    ASSERT_TRUE(paramsB.GetSkipDraw());
    ASSERT_FALSE(paramsA.GetShouldPaint());
    ASSERT_TRUE(paramsB.GetShouldPaint());
    ASSERT_EQ(paramsA.GetMatrix().Get(Drawing::Matrix::SCALE_X), 3.0f);
    ASSERT_EQ(paramsB.GetMatrix().Get(Drawing::Matrix::SCALE_X), 2.0f);
}

/**
 * @tc.name: SetNeedClearRelatedCacheTest
 * @tc.desc: Test SetNeedClearRelatedCache
 * @tc.type: FUNC
 * @tc.require: issues22651
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetNeedClearRelatedCacheTest, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    params.SetNeedClearRelatedCache(false);
    EXPECT_EQ(params.IsNeedClearRelatedCache(), false);
    params.SetNeedClearRelatedCache(true);
    EXPECT_EQ(params.IsNeedClearRelatedCache(), true);
}

/**
 * @tc.name: SetDelegateDstRect_EqualRect_True
 * @tc.desc: Test SetDelegateDstRect when new rect equals old rect (line 911 condition true)
 *           Branch: if (delegateDstRect_ == rect) -> true
 *           Should return early without setting needSync_
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetDelegateDstRect_EqualRect_True, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    RectF rect(10, 20, 100, 200);
    params.SetDelegateDstRect(rect);
    EXPECT_EQ(params.GetDelegateDstRect(), rect);

    params.needSync_ = false;
    params.SetDelegateDstRect(rect);
    EXPECT_EQ(params.GetDelegateDstRect(), rect);
    EXPECT_EQ(params.needSync_, false);
}

/**
 * @tc.name: SetDelegateDstRect_DifferentRect_False
 * @tc.desc: Test SetDelegateDstRect when new rect differs from old rect (line 911 condition false)
 *           Branch: if (delegateDstRect_ == rect) -> false
 *           Should update rect and set needSync_
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetDelegateDstRect_DifferentRect_False, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    RectF rect1(10, 20, 100, 200);
    RectF rect2(30, 40, 150, 250);

    params.SetDelegateDstRect(rect1);
    EXPECT_EQ(params.GetDelegateDstRect(), rect1);
    EXPECT_EQ(params.needSync_, true);

    params.needSync_ = false;
    params.SetDelegateDstRect(rect2);
    EXPECT_EQ(params.GetDelegateDstRect(), rect2);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: SetDelegateSrcRect_EqualRect_True
 * @tc.desc: Test SetDelegateSrcRect when new rect equals old rect (line 925 condition true)
 *           Branch: if (delegateSrcRect_ == rect) -> true
 *           Should return early without setting needSync_
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetDelegateSrcRect_EqualRect_True, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    RectF rect(50, 60, 200, 300);
    params.SetDelegateSrcRect(rect);
    EXPECT_EQ(params.GetDelegateSrcRect(), rect);

    params.needSync_ = false;
    params.SetDelegateSrcRect(rect);
    EXPECT_EQ(params.GetDelegateSrcRect(), rect);
    EXPECT_EQ(params.needSync_, false);
}

/**
 * @tc.name: SetDelegateSrcRect_DifferentRect_False
 * @tc.desc: Test SetDelegateSrcRect when new rect differs from old rect (line 925 condition false)
 *           Branch: if (delegateSrcRect_ == rect) -> false
 *           Should update rect and set needSync_
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetDelegateSrcRect_DifferentRect_False, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    RectF rect1(50, 60, 200, 300);
    RectF rect2(70, 80, 250, 350);

    params.SetDelegateSrcRect(rect1);
    EXPECT_EQ(params.GetDelegateSrcRect(), rect1);
    EXPECT_EQ(params.needSync_, true);

    params.needSync_ = false;
    params.SetDelegateSrcRect(rect2);
    EXPECT_EQ(params.GetDelegateSrcRect(), rect2);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: SetRebuildingState001
 * @tc.desc: Test SetRebuildingState/GetRebuildingState and needSync, including same-value early return
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetRebuildingState001, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    EXPECT_FALSE(params.GetRebuildingState());
    params.SetRebuildingState(true);
    EXPECT_TRUE(params.GetRebuildingState());
    EXPECT_TRUE(params.needSync_);
    params.SetRebuildingState(true); // same value -> early return
    params.SetRebuildingState(false);
    EXPECT_FALSE(params.GetRebuildingState());
}

/**
 * @tc.name: GetRogScaleIfNeedNotDefaultParams
 * @tc.desc: test GetRogScaleIfNeed returns false when params type is not default
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSSurfaceRenderParamsTest, GetRogScaleIfNeedNotDefaultParams, TestSize.Level2)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    auto screenNode = CreateScreenNodeWithSamplingMode(ScreenSamplingMode::DEVICE_GPU);
    params.SetAncestorScreenNode(screenNode);
    params.SetParamsType(RSRenderParamsType::RS_PARAM_OWNED_BY_DRAWABLE);

    float rogWidthRatio = 0.f;
    float rogHeightRatio = 0.f;
    ASSERT_FALSE(params.GetRogScaleIfNeed(rogWidthRatio, rogHeightRatio));
}

/**
 * @tc.name: GetRogScaleIfNeedNoScreenNode
 * @tc.desc: test GetRogScaleIfNeed returns false without ancestor screen node
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSSurfaceRenderParamsTest, GetRogScaleIfNeedNoScreenNode, TestSize.Level2)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);

    float rogWidthRatio = 0.f;
    float rogHeightRatio = 0.f;
    ASSERT_FALSE(params.GetRogScaleIfNeed(rogWidthRatio, rogHeightRatio));
}

/**
 * @tc.name: GetRogScaleIfNeedNotDeviceGpu
 * @tc.desc: test GetRogScaleIfNeed returns false when sampling mode is not DEVICE_GPU
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSSurfaceRenderParamsTest, GetRogScaleIfNeedNotDeviceGpu, TestSize.Level2)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    auto screenNode = CreateScreenNodeWithSamplingMode(ScreenSamplingMode::OFFSCREEN);
    params.SetAncestorScreenNode(screenNode);

    float rogWidthRatio = 0.f;
    float rogHeightRatio = 0.f;
    ASSERT_FALSE(params.GetRogScaleIfNeed(rogWidthRatio, rogHeightRatio));
}

/**
 * @tc.name: GetRogScaleIfNeedInvalidWidthRatio
 * @tc.desc: test GetRogScaleIfNeed returns false when rog width ratio is invalid
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSSurfaceRenderParamsTest, GetRogScaleIfNeedInvalidWidthRatio, TestSize.Level2)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    // phyWidth is zero so width ratio is zero, which is invalid
    auto screenNode = CreateScreenNodeWithSamplingMode(ScreenSamplingMode::DEVICE_GPU, 0u, ROG_PHY_HEIGHT);
    params.SetAncestorScreenNode(screenNode);

    float rogWidthRatio = 0.f;
    float rogHeightRatio = 0.f;
    ASSERT_FALSE(params.GetRogScaleIfNeed(rogWidthRatio, rogHeightRatio));
}

/**
 * @tc.name: GetRogScaleIfNeedInvalidHeightRatio
 * @tc.desc: test GetRogScaleIfNeed returns false when rog height ratio is invalid
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSSurfaceRenderParamsTest, GetRogScaleIfNeedInvalidHeightRatio, TestSize.Level2)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    // phyHeight is zero so height ratio is zero, which is invalid
    auto screenNode = CreateScreenNodeWithSamplingMode(ScreenSamplingMode::DEVICE_GPU, ROG_PHY_WIDTH, 0u);
    params.SetAncestorScreenNode(screenNode);

    float rogWidthRatio = 0.f;
    float rogHeightRatio = 0.f;
    ASSERT_FALSE(params.GetRogScaleIfNeed(rogWidthRatio, rogHeightRatio));
}

/**
 * @tc.name: GetRogScaleIfNeedDeviceGpu
 * @tc.desc: test GetRogScaleIfNeed returns true and outputs rog ratios for DEVICE_GPU
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSSurfaceRenderParamsTest, GetRogScaleIfNeedDeviceGpu, TestSize.Level2)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    auto screenNode = CreateScreenNodeWithSamplingMode(ScreenSamplingMode::DEVICE_GPU);
    params.SetAncestorScreenNode(screenNode);

    float rogWidthRatio = 0.f;
    float rogHeightRatio = 0.f;
    ASSERT_TRUE(params.GetRogScaleIfNeed(rogWidthRatio, rogHeightRatio));
    EXPECT_FLOAT_EQ(rogWidthRatio, static_cast<float>(ROG_RATIO));
    EXPECT_FLOAT_EQ(rogHeightRatio, static_cast<float>(ROG_RATIO));
}
 
/**
 * @tc.name: GetRogScaleIfNeedScreenPropertyUpdate
 * @tc.desc: test rog scale query follows screen sampling mode and render resolution updates
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSSurfaceRenderParamsTest, GetRogScaleIfNeedScreenPropertyUpdate, TestSize.Level2)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    auto screenNode = CreateScreenNodeWithSamplingMode(ScreenSamplingMode::DEVICE_GPU);
    params.SetAncestorScreenNode(screenNode);

    float rogWidthRatio = 0.f;
    float rogHeightRatio = 0.f;
    ASSERT_TRUE(params.GetRogScaleIfNeed(rogWidthRatio, rogHeightRatio));

    screenNode->UpdateScreenProperty(ScreenPropertyType::SAMPLING_MODE,
        sptr<ScreenProperty<uint32_t>>::MakeSptr(static_cast<uint32_t>(ScreenSamplingMode::OFFSCREEN)));
    ASSERT_FALSE(params.GetRogScaleIfNeed(rogWidthRatio, rogHeightRatio));

    screenNode->UpdateScreenProperty(ScreenPropertyType::SAMPLING_MODE,
        sptr<ScreenProperty<uint32_t>>::MakeSptr(static_cast<uint32_t>(ScreenSamplingMode::DEVICE_GPU)));
    ASSERT_TRUE(params.GetRogScaleIfNeed(rogWidthRatio, rogHeightRatio));
    EXPECT_FLOAT_EQ(rogWidthRatio, static_cast<float>(ROG_RATIO));

    auto resolution = resolutionValType(ROG_PHY_WIDTH, ROG_PHY_HEIGHT);
    screenNode->UpdateScreenProperty(
        ScreenPropertyType::RENDER_RESOLUTION, sptr<ScreenProperty<resolutionValType>>::MakeSptr(resolution));
    ASSERT_TRUE(params.GetRogScaleIfNeed(rogWidthRatio, rogHeightRatio));
    EXPECT_FLOAT_EQ(rogWidthRatio, 1.f);
    EXPECT_FLOAT_EQ(rogHeightRatio, 1.f);
}

/**
 * @tc.name: SyncVisibleRegion001
 * @tc.desc: test OnSync copies visible regions unchanged when surface has no ancestor screen
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSSurfaceRenderParamsTest, SyncVisibleRegion001, TestSize.Level2)
{
    RSSurfaceRenderParams source(DEFAULT_NODEID);
    source.visibleRegion_ = Occlusion::Region(Occlusion::Rect(DEFAULT_RECT));
    source.visibleRegionInVirtual_ = Occlusion::Region(Occlusion::Rect(DEFAULT_RECT));

    std::unique_ptr<RSRenderParams> target = std::make_unique<RSSurfaceRenderParams>(DEFAULT_NODEID);
    ASSERT_NE(target, nullptr);
    source.OnSync(target);

    auto targetParams = static_cast<RSSurfaceRenderParams*>(target.get());
    ASSERT_EQ(targetParams->visibleRegion_.GetBound(), source.visibleRegion_.GetBound());
    ASSERT_EQ(targetParams->visibleRegionInVirtual_.GetBound(), source.visibleRegionInVirtual_.GetBound());
}

/**
 * @tc.name: SyncVisibleRegion002
 * @tc.desc: test OnSync scales visible regions by rog ratio when sampling mode is DEVICE_GPU
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSSurfaceRenderParamsTest, SyncVisibleRegion002, TestSize.Level2)
{
    RSSurfaceRenderParams source(DEFAULT_NODEID);
    auto screenNode = CreateScreenNodeWithSamplingMode(ScreenSamplingMode::DEVICE_GPU);
    source.SetAncestorScreenNode(screenNode);
    source.visibleRegion_ = Occlusion::Region(Occlusion::Rect(DEFAULT_RECT));
    source.visibleRegionInVirtual_ = Occlusion::Region(Occlusion::Rect(DEFAULT_RECT));

    std::unique_ptr<RSRenderParams> target = std::make_unique<RSSurfaceRenderParams>(DEFAULT_NODEID);
    ASSERT_NE(target, nullptr);
    source.OnSync(target);

    auto targetParams = static_cast<RSSurfaceRenderParams*>(target.get());
    RectI expectedVisibleRect(0, 0, DEFAULT_RECT.GetWidth() * ROG_RATIO, DEFAULT_RECT.GetHeight() * ROG_RATIO);
    ASSERT_EQ(targetParams->visibleRegion_.GetBound().ToRectI(), expectedVisibleRect);
    ASSERT_EQ(targetParams->visibleRegionInVirtual_.GetBound().ToRectI(), expectedVisibleRect);
}

/**
 * @tc.name: ClipAndScaleDirtyManager001
 * @tc.desc: test ClipAndScaleDirtyManager only intersects dirty when no ancestor screen node
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSSurfaceRenderParamsTest, ClipAndScaleDirtyManager001, TestSize.Level2)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    params.SetOldDirtyInSurface(DEFAULT_RECT);
    auto dirtyManager = std::make_shared<RSDirtyRegionManager>();
    dirtyManager->SetCurrentFrameDirtyRect(DEFAULT_RECT);
    params.ClipAndScaleDirtyManager(dirtyManager);
    ASSERT_EQ(dirtyManager->GetCurrentFrameDirtyRegion(), DEFAULT_RECT);
}

/**
 * @tc.name: ClipAndScaleDirtyManager002
 * @tc.desc: test ClipAndScaleDirtyManager intersects then scales dirty by rog ratio for DEVICE_GPU
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSSurfaceRenderParamsTest, ClipAndScaleDirtyManager002, TestSize.Level2)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    auto screenNode = CreateScreenNodeWithSamplingMode(ScreenSamplingMode::DEVICE_GPU);
    params.SetAncestorScreenNode(screenNode);
    params.SetOldDirtyInSurface(DEFAULT_RECT);
    auto dirtyManager = std::make_shared<RSDirtyRegionManager>();
    dirtyManager->SetCurrentFrameDirtyRect(DEFAULT_RECT);
    params.ClipAndScaleDirtyManager(dirtyManager);

    RectI expectedRect(0, 0, DEFAULT_RECT.GetWidth() * ROG_RATIO, DEFAULT_RECT.GetHeight() * ROG_RATIO);
    ASSERT_EQ(dirtyManager->GetCurrentFrameDirtyRegion(), expectedRect);
}

/**
 * @tc.name: ClipAndScaleDirtyManager003
 * @tc.desc: test ClipAndScaleDirtyManager handles null dirty manager without crash
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSSurfaceRenderParamsTest, ClipAndScaleDirtyManager003, TestSize.Level2)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    params.ClipAndScaleDirtyManager(nullptr);
    EXPECT_TRUE(true);
}

/**
 * @tc.name: SetRebuildingStateOnSync001
 * @tc.desc: Test OnSync deep-copies isRebuildingState_ from staging to target
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetRebuildingStateOnSync001, TestSize.Level1)
{
    RSSurfaceRenderParams source(DEFAULT_NODEID);
    source.SetRebuildingState(true);
    ASSERT_TRUE(source.isRebuildingState_);
    std::unique_ptr<RSRenderParams> target = std::make_unique<RSSurfaceRenderParams>(DEFAULT_NODEID);
    ASSERT_NE(target, nullptr);
    EXPECT_FALSE(static_cast<RSSurfaceRenderParams*>(target.get())->isRebuildingState_);
    source.OnSync(target);
    EXPECT_TRUE(static_cast<RSSurfaceRenderParams*>(target.get())->isRebuildingState_);
}

/**
 * @tc.name: SetUifirstDisabledByAnimationOverlap001
 * @tc.desc: Test SetUifirstDisabledByAnimationOverlap with needSync behavior
 * @tc.type: FUNC
 * @tc.require: issue26284
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetUifirstDisabledByAnimationOverlap001, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    EXPECT_FALSE(params.GetUifirstDisabledByAnimationOverlap());
    params.SetUifirstDisabledByAnimationOverlap(true);
    EXPECT_TRUE(params.GetUifirstDisabledByAnimationOverlap());
    EXPECT_TRUE(params.needSync_);
    params.needSync_ = false;
    params.SetUifirstDisabledByAnimationOverlap(true); // same value -> early return
    EXPECT_FALSE(params.needSync_);
    params.SetUifirstDisabledByAnimationOverlap(false);
    EXPECT_FALSE(params.GetUifirstDisabledByAnimationOverlap());
    EXPECT_TRUE(params.needSync_);
}

/**
 * @tc.name: SetUifirstDisabledByAnimationOverlapOnSync001
 * @tc.desc: Test OnSync copies uifirstDisabledByAnimationOverlap from staging to target
 * @tc.type: FUNC
 * @tc.require: issue26284
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetUifirstDisabledByAnimationOverlapOnSync001, TestSize.Level1)
{
    RSSurfaceRenderParams source(DEFAULT_NODEID);
    source.SetUifirstDisabledByAnimationOverlap(true);
    std::unique_ptr<RSRenderParams> target = std::make_unique<RSSurfaceRenderParams>(DEFAULT_NODEID);
    ASSERT_NE(target, nullptr);
    EXPECT_FALSE(static_cast<RSSurfaceRenderParams*>(target.get())->GetUifirstDisabledByAnimationOverlap());
    source.OnSync(target);
    EXPECT_TRUE(static_cast<RSSurfaceRenderParams*>(target.get())->GetUifirstDisabledByAnimationOverlap());
}

/**
 * @tc.name: SetSolidLayerEnabled_001
 * @tc.desc: 设 true 后 GetSolidLayerEnabled 返回 true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetSolidLayerEnabled_001, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    params.SetSolidLayerEnabled(true);
    EXPECT_EQ(params.GetSolidLayerEnabled(), true);
}

/**
 * @tc.name: SetSolidLayerEnabled_002
 * @tc.desc: 设 false 后 GetSolidLayerEnabled 返回 false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetSolidLayerEnabled_002, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    params.isSolidLayerEnabled_ = true;
    params.SetSolidLayerEnabled(false);
    EXPECT_EQ(params.GetSolidLayerEnabled(), false);
}

/**
 * @tc.name: SetSolidLayerEnabled_SameValue_NoNeedSync
 * @tc.desc: 相同值不触发 needSync（设 true 再设 true）
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetSolidLayerEnabled_SameValue_NoNeedSync, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    params.SetSolidLayerEnabled(true);
    ASSERT_EQ(params.needSync_, true);

    params.needSync_ = false;
    params.SetSolidLayerEnabled(true);
    EXPECT_EQ(params.needSync_, false);
    EXPECT_EQ(params.GetSolidLayerEnabled(), true);
}

/**
 * @tc.name: SetSolidLayerEnabled_DifferentValue_TriggerNeedSync
 * @tc.desc: 不同值触发 needSync
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetSolidLayerEnabled_DifferentValue_TriggerNeedSync, TestSize.Level1)
{
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    EXPECT_FALSE(params.GetSolidLayerEnabled());

    params.needSync_ = false;
    params.SetSolidLayerEnabled(true);
    EXPECT_EQ(params.needSync_, true);
    EXPECT_EQ(params.GetSolidLayerEnabled(), true);

    params.needSync_ = false;
    params.SetSolidLayerEnabled(false);
    EXPECT_EQ(params.needSync_, true);
    EXPECT_EQ(params.GetSolidLayerEnabled(), false);
}

/**
 * @tc.name: SetSolidLayerEnabled_OnSync_001
 * @tc.desc: OnSync 同步 isSolidLayerEnabled_ 从 staging 到 render params
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetSolidLayerEnabled_OnSync_001, TestSize.Level1)
{
    RSSurfaceRenderParams source(DEFAULT_NODEID);
    source.SetSolidLayerEnabled(true);
    ASSERT_TRUE(source.isSolidLayerEnabled_);

    std::unique_ptr<RSRenderParams> target = std::make_unique<RSSurfaceRenderParams>(DEFAULT_NODEID);
    ASSERT_NE(target, nullptr);
    EXPECT_FALSE(static_cast<RSSurfaceRenderParams*>(target.get())->GetSolidLayerEnabled());

    source.OnSync(target);
    EXPECT_TRUE(static_cast<RSSurfaceRenderParams*>(target.get())->GetSolidLayerEnabled());

    // 反向验证：source 设 false 后同步到 target
    source.SetSolidLayerEnabled(false);
    source.OnSync(target);
    EXPECT_FALSE(static_cast<RSSurfaceRenderParams*>(target.get())->GetSolidLayerEnabled());
}

/**
 * @tc.name: SetCrossNodeLayerConversionMatrix001
 * @tc.desc: Test the layer conversion is kept apart from the skip display conversion and is synced to the target
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderParamsTest, SetCrossNodeLayerConversionMatrix001, TestSize.Level1)
{
    constexpr NodeId displayId = 1;
    Drawing::Matrix matrix;
    matrix.PostTranslate(100.0f, 50.0f);
    RSSurfaceRenderParams source(DEFAULT_NODEID);
    source.SetCrossNodeLayerConversionMatrix(displayId, matrix);
    EXPECT_TRUE(source.needSync_);
    EXPECT_TRUE(source.GetCrossNodeSkipDisplayConversionMatrix().empty());
    source.needSync_ = false;
    source.SetCrossNodeLayerConversionMatrix(displayId, matrix); // same value -> early return
    EXPECT_FALSE(source.needSync_);

    std::unique_ptr<RSRenderParams> target = std::make_unique<RSSurfaceRenderParams>(DEFAULT_NODEID);
    source.OnSync(target);
    const auto& matrices = static_cast<RSSurfaceRenderParams*>(target.get())->GetCrossNodeLayerConversionMatrices();
    auto it = matrices.find(displayId);
    ASSERT_NE(it, matrices.end());
    EXPECT_EQ(it->second, matrix);
}

HWTEST_F(RSSurfaceRenderParamsTest, SetLayerDstDisplayNeedSync, TestSize.Level1)
{
    constexpr NodeId PREPARED_ID = 10;
    constexpr NodeId OTHER_ID = 11;
    RSSurfaceRenderParams params(DEFAULT_NODEID);
    EXPECT_EQ(params.GetLayerDstDisplayNodeId(), INVALID_NODEID);
    params.SetNeedSync(false);
    params.SetLayerDstDisplay(INVALID_NODEID);
    EXPECT_FALSE(params.NeedSync());
    params.SetLayerDstDisplay(PREPARED_ID);
    EXPECT_EQ(params.GetLayerDstDisplayNodeId(), PREPARED_ID);
    EXPECT_TRUE(params.NeedSync());
    params.SetNeedSync(false);
    params.SetLayerDstDisplay(PREPARED_ID);
    EXPECT_FALSE(params.NeedSync());
    params.SetLayerDstDisplay(OTHER_ID);
    EXPECT_EQ(params.GetLayerDstDisplayNodeId(), OTHER_ID);
    EXPECT_TRUE(params.NeedSync());
    params.SetNeedSync(false);
    params.SetLayerDstDisplay(INVALID_NODEID);
    EXPECT_EQ(params.GetLayerDstDisplayNodeId(), INVALID_NODEID);
    EXPECT_TRUE(params.NeedSync());
}

HWTEST_F(RSSurfaceRenderParamsTest, LayerDstDisplayAndConversionOnSync, TestSize.Level1)
{
    constexpr NodeId PREPARED_ID = 10;
    constexpr NodeId TARGET_ID = 11;
    const Drawing::Point offset(100.0f, 50.0f);
    RSSurfaceRenderParams source(DEFAULT_NODEID);
    Drawing::Matrix matrix;
    matrix.Translate(offset.GetX(), offset.GetY());
    source.SetLayerDstDisplay(PREPARED_ID);
    source.SetCrossNodeLayerConversionMatrix(PREPARED_ID, Drawing::Matrix());
    source.SetCrossNodeLayerConversionMatrix(TARGET_ID, matrix);
    std::unique_ptr<RSRenderParams> target = std::make_unique<RSSurfaceRenderParams>(DEFAULT_NODEID);
    auto targetParams = static_cast<RSSurfaceRenderParams*>(target.get());
    source.OnSync(target);
    EXPECT_EQ(targetParams->GetLayerDstDisplayNodeId(), PREPARED_ID);
    const auto& matrices = targetParams->GetCrossNodeLayerConversionMatrices();
    const auto prepared = matrices.find(PREPARED_ID);
    const auto converted = matrices.find(TARGET_ID);
    ASSERT_NE(prepared, matrices.end());
    ASSERT_NE(converted, matrices.end());
    EXPECT_TRUE(prepared->second.IsIdentity());
    EXPECT_EQ(converted->second, matrix);
    EXPECT_TRUE(targetParams->GetCrossNodeSkipDisplayConversionMatrix().empty());
    source.SetNeedSync(false);
    source.SetLayerDstDisplay(INVALID_NODEID);
    source.crossNodeLayerConversionMatrices_.clear();
    EXPECT_TRUE(source.NeedSync());
    source.OnSync(target);
    EXPECT_EQ(targetParams->GetLayerDstDisplayNodeId(), INVALID_NODEID);
    EXPECT_TRUE(targetParams->GetCrossNodeLayerConversionMatrices().empty());
}
} // namespace OHOS::Rosen
