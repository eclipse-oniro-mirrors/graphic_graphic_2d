/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#include "common/rs_obj_abs_geometry.h"
#include "common/rs_special_layer_manager.h"
#include "display_engine/rs_luminance_control.h"
#include "drawable/rs_render_node_drawable_adapter.h"
#include "params/rs_logical_display_render_params.h"
#include "params/rs_screen_render_params.h"
#include "pipeline/rs_canvas_render_node.h"
#include "pipeline/rs_logical_display_render_node.h"
#include "pipeline/rs_screen_render_node.h"
#include "render_thread/rs_render_thread_visitor.h"
#include "pipeline/rs_surface_render_node.h"
#include "visitor/rs_node_visitor.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
class ScreenTestDrawableAdapterMock : public DrawableV2::RSRenderNodeDrawableAdapter {
public:
    explicit ScreenTestDrawableAdapterMock(std::shared_ptr<const RSRenderNode> node)
        : RSRenderNodeDrawableAdapter(std::move(node))
    {}
    void Draw(Drawing::Canvas&) override {}
};

class ScopedScreenSpecialLayerCleaner {
public:
    explicit ScopedScreenSpecialLayerCleaner(ScreenId screenId) : screenId_(screenId) {}
    ~ScopedScreenSpecialLayerCleaner()
    {
        ScreenSpecialLayerInfo::ClearByScreenId(screenId_);
    }
private:
    ScreenId screenId_;
};

// Adds a selectable anchor (drawable display + drawable main window) under a source screen and
// registers both in the node map, so publication tests can observe source switching.
std::shared_ptr<RSLogicalDisplayRenderNode> CreateRecordAnchorOnScreen(const std::shared_ptr<RSContext>& context,
    const std::shared_ptr<RSScreenRenderNode>& screen, NodeId anchorDisplayId, NodeId mainId)
{
    RSDisplayNodeConfig anchorConfig;
    anchorConfig.screenId = screen->GetScreenId();
    auto anchorDisplay = std::make_shared<RSLogicalDisplayRenderNode>(anchorDisplayId, anchorConfig, context);
    anchorDisplay->renderDrawable_ = std::make_shared<ScreenTestDrawableAdapterMock>(anchorDisplay);
    screen->AddChild(anchorDisplay);
    RSSurfaceRenderNodeConfig mainConfig { .id = mainId, .nodeType = RSSurfaceNodeType::APP_WINDOW_NODE };
    auto mainNode = std::make_shared<RSSurfaceRenderNode>(mainConfig, context);
    mainNode->renderDrawable_ = std::make_shared<ScreenTestDrawableAdapterMock>(mainNode);
    mainNode->isOnTheTree_ = true;
    anchorDisplay->AddChild(mainNode);
    auto& nodeMap = context->GetMutableNodeMap();
    nodeMap.renderNodeMap_[ExtractPid(anchorDisplayId)][anchorDisplayId] = anchorDisplay;
    nodeMap.renderNodeMap_[ExtractPid(mainId)][mainId] = mainNode;
    return anchorDisplay;
}

constexpr uint32_t ROG_TEST_WIDTH = 1080;
constexpr uint32_t ROG_TEST_HEIGHT = 2400;
// 2 means physical resolution is twice of render resolution
constexpr int32_t ROG_TEST_RATIO = 2;
constexpr uint32_t ROG_TEST_PHY_WIDTH = ROG_TEST_WIDTH * static_cast<uint32_t>(ROG_TEST_RATIO);
constexpr uint32_t ROG_TEST_PHY_HEIGHT = ROG_TEST_HEIGHT * static_cast<uint32_t>(ROG_TEST_RATIO);
constexpr uint32_t ROG_TEST_REFRESH_RATE = 60;
const RectI ROG_DIRTY_RECT = { 10, 20, 100, 200 };

void SetupRogScreenProperty(const std::shared_ptr<RSScreenRenderNode>& node, ScreenSamplingMode samplingMode,
    uint32_t phyWidth, uint32_t phyHeight, const RectI& activeRect = RectI())
{
    node->UpdateScreenProperty(ScreenPropertyType::RENDER_RESOLUTION,
        sptr<ScreenProperty<resolutionValType>>::MakeSptr(resolutionValType(ROG_TEST_WIDTH, ROG_TEST_HEIGHT)));
    node->UpdateScreenProperty(ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE,
        sptr<ScreenProperty<phyResolutionValType>>::MakeSptr(
            phyResolutionValType(phyWidth, phyHeight, ROG_TEST_REFRESH_RATE)));
    node->UpdateScreenProperty(ScreenPropertyType::SAMPLING_MODE,
        sptr<ScreenProperty<uint32_t>>::MakeSptr(static_cast<uint32_t>(samplingMode)));
    node->UpdateScreenProperty(ScreenPropertyType::ACTIVE_RECT_OPTION,
        sptr<ScreenProperty<activeRectValType>>::MakeSptr(activeRectValType(activeRect, RectI(), RectI())));
}
}
class RSScreenRenderNodeTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static inline NodeId id;
    static inline ScreenId screenId;
    static inline std::weak_ptr<RSContext> context = {};

    void CheckWithStatusLevel(const RSScreenRenderNode::HeadroomMap &map, HdrStatus status, uint32_t level);
    void CheckWithoutStatusLevel(const RSScreenRenderNode::HeadroomMap &map, HdrStatus status, uint32_t level);
};

void RSScreenRenderNodeTest::SetUpTestCase() {}
void RSScreenRenderNodeTest::TearDownTestCase() {}
void RSScreenRenderNodeTest::SetUp() {}
void RSScreenRenderNodeTest::TearDown() {}

/**
 * @tc.name: PrepareTest
 * @tc.desc: test results of Prepare
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, PrepareTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    std::shared_ptr<RSNodeVisitor> visitor = nullptr;
    node->QuickPrepare(visitor);
    node->Prepare(visitor);

    visitor = std::make_shared<RSRenderThreadVisitor>();
    node->QuickPrepare(visitor);
    node->Prepare(visitor);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: SkipFrameTest001
 * @tc.desc: test SkipFrame for refreshRate 0 and skipFrameInterval 0
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SkipFrameTest001, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    uint32_t refreshRate = 0;
    uint32_t skipFrameInterval = 0;
    ASSERT_FALSE(node->SkipFrame(refreshRate, skipFrameInterval));
}

/**
 * @tc.name: SkipFrameTest002
 * @tc.desc: test SkipFrame for skipFrameInterval 0
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SkipFrameTest002, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    uint32_t refreshRate = 60; // 60hz
    uint32_t skipFrameInterval = 0;
    ASSERT_FALSE(node->SkipFrame(refreshRate, skipFrameInterval));
}

/**
 * @tc.name: SkipFrameTest003
 * @tc.desc: test SkipFrame for skipFrameInterval 1
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SkipFrameTest003, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    uint32_t refreshRate = 60; // 60hz
    uint32_t skipFrameInterval = 1;
    ASSERT_FALSE(node->SkipFrame(refreshRate, skipFrameInterval));
}

/**
 * @tc.name: SkipFrameTest004
 * @tc.desc: test SkipFrame for time within skipFrameInterval 2
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SkipFrameTest004, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    uint32_t refreshRate = 60; // 60hz
    uint32_t skipFrameInterval = 2; // skipFrameInterval 2
    node->SkipFrame(refreshRate, skipFrameInterval);
    ASSERT_TRUE(node->SkipFrame(refreshRate, skipFrameInterval));
}

/**
 * @tc.name: SkipFrameTest005
 * @tc.desc: test SkipFrame for time over skipFrameInterval 2
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SkipFrameTest005, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    uint32_t refreshRate = 60; // 60hz
    uint32_t skipFrameInterval = 2; // skipFrameInterval 2
    node->SkipFrame(refreshRate, skipFrameInterval);
    usleep(50000); // 50000us == 50ms
    ASSERT_FALSE(node->SkipFrame(refreshRate, skipFrameInterval));
}

/**
 * @tc.name: SkipFrameTest006
 * @tc.desc: test SkipFrame for time within skipFrameInterval 6
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SkipFrameTest006, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    uint32_t refreshRate = 60; // 60hz
    uint32_t skipFrameInterval = 6; // skipFrameInterval 6
    node->SkipFrame(refreshRate, skipFrameInterval);
    usleep(50000); // 50000us == 50ms
    ASSERT_TRUE(node->SkipFrame(refreshRate, skipFrameInterval));
}

/**
 * @tc.name: SkipFrameTest007
 * @tc.desc: test SkipFrame for time over skipFrameInterval 6
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SkipFrameTest007, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    uint32_t refreshRate = 60; // 60hz
    uint32_t skipFrameInterval = 6; // skipFrameInterval 6
    node->SkipFrame(refreshRate, skipFrameInterval);
    usleep(150000); // 150000us == 150ms
    ASSERT_FALSE(node->SkipFrame(refreshRate, skipFrameInterval));
}

/**
 * @tc.name: SkipFrameTest008
 * @tc.desc: test SkipFrame for time over skipFrameInterval 55
 * @tc.type:FUNC
 * @tc.require: issuesIAVK8D
 */
HWTEST_F(RSScreenRenderNodeTest, SkipFrameTest008, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    uint32_t refreshRate = 60; // 60hz
    uint32_t skipFrameInterval = 55; // skipFrameInterval 55
    node->SkipFrame(refreshRate, skipFrameInterval);
    usleep(16666); // 16666us == 16.666ms
    ASSERT_FALSE(node->SkipFrame(refreshRate, skipFrameInterval));
}

/**
 * @tc.name: SkipFrameTest009
 * @tc.desc: test SkipFrame for time over skipFrameInterval 45
 * @tc.type:FUNC
 * @tc.require: issuesIAVK8D
 */
HWTEST_F(RSScreenRenderNodeTest, SkipFrameTest009, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    uint32_t refreshRate = 60; // 60hz
    uint32_t skipFrameInterval = 45; // skipFrameInterval 45
    node->SkipFrame(refreshRate, skipFrameInterval);
    usleep(16666); // 16666us == 16.666ms
    ASSERT_TRUE(node->SkipFrame(refreshRate, skipFrameInterval));
}

/**
 * @tc.name: SkipFrameTest010
 * @tc.desc: test SkipFrame for time over skipFrameInterval 25
 * @tc.type:FUNC
 * @tc.require: issuesIAVK8D
 */
HWTEST_F(RSScreenRenderNodeTest, SkipFrameTest010, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    uint32_t refreshRate = 60; // 60hz
    uint32_t skipFrameInterval = 25; // skipFrameInterval 25
    node->SkipFrame(refreshRate, skipFrameInterval);
    usleep(16666); // 16666us == 16.666ms
    ASSERT_TRUE(node->SkipFrame(refreshRate, skipFrameInterval));
}

/**
 * @tc.name: IsMirrorScreenTest001
 * @tc.desc: test result for IsMirrorScreenTest001
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, IsMirrorScreenTest001, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 0, context);
    EXPECT_NE(node, nullptr);
    EXPECT_EQ(node->IsMirrorScreen(), false);
    node->isMirroredScreen_ = true;
    EXPECT_EQ(node->IsMirrorScreen(), true);
}

/**
 * @tc.name: IsMirrorScreenTest002
 * @tc.desc: test result for IsMirrorScreenTest002
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, IsMirrorScreenTest002, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 0, context);
    node->SetIsMirrorScreen(true);
    EXPECT_EQ(node->IsMirrorScreen(), true);
    // test Repeat settings
    node->SetIsMirrorScreen(true);
    EXPECT_EQ(node->IsMirrorScreen(), true);
    // Test set to false
    node->SetIsMirrorScreen(false);
    EXPECT_EQ(node->IsMirrorScreen(), false);
}

/**
 * @tc.name: SetIsMirrorScreenTest
 * @tc.desc: test result for SetIsMirrorScreen
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetIsMirrorScreenTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 0, context);
    EXPECT_NE(node, nullptr);
    node->isMirroredScreen_ = false;
    node->SetIsMirrorScreen(true);
    EXPECT_EQ(node->IsMirrorScreen(), true);
    node->SetIsMirrorScreen(false);
    EXPECT_EQ(node->IsMirrorScreen(), false);
}

/**
 * @tc.name: ResetMirrorSourceTest
 * @tc.desc: test results of ResetMirrorSource
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, ResetMirrorSourceTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    node->SetMirrorSource(nullptr);
    EXPECT_EQ(node->mirrorSource_.lock(), nullptr);
    node->ResetMirrorSource();
    EXPECT_EQ(node->mirrorSource_.lock(), nullptr);

    auto rsScreenRenderNode = std::make_shared<RSScreenRenderNode>(id + 1, screenId, context);
    node->isMirroredScreen_ = true;
    node->SetMirrorSource(rsScreenRenderNode);
    EXPECT_NE(node->mirrorSource_.lock(), nullptr);
    auto rsScreenRenderNode2 = std::make_shared<RSScreenRenderNode>(id + 2, screenId, context);
    node->SetMirrorSource(rsScreenRenderNode2);
    EXPECT_NE(node->mirrorSource_.lock(), nullptr);
    node->ResetMirrorSource();
    EXPECT_EQ(node->mirrorSource_.lock(), nullptr);
}

/**
 * @tc.name: SetDisplayGlobalZorderTest
 * @tc.desc: test results of SetDisplayGlobalZorder
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetDisplayGlobalZorderTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 0, context);
    node->SetDisplayGlobalZOrder(1.0);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(node->GetId());
    ASSERT_NE(node->stagingRenderParams_, nullptr);
    node->SetDisplayGlobalZOrder(1.0);
    ASSERT_NE(node->stagingRenderParams_, nullptr);
}

/**
 * @tc.name: GetDisplayGlobalZorderTest
 * @tc.desc: test results of GetDisplayGlobalZorder
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, GetDisplayGlobalZorderTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 0, context);
    node->stagingRenderParams_ = nullptr;
    node->SetDisplayGlobalZOrder(1.0);
    ASSERT_TRUE(ROSEN_EQ(node->GetDisplayGlobalZOrder(), 0.f));
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(node->GetId());
    node->SetDisplayGlobalZOrder(1.0);
    ASSERT_FALSE(ROSEN_EQ(node->GetDisplayGlobalZOrder(), 0.f));
}

/**
 * @tc.name: SetNeedForceUpdateHwcNodesTest
 * @tc.desc: test results of SetNeedForceUpdateHwcNodes
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetNeedForceUpdateHwcNodesTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 0, context);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(node->GetId());
    ASSERT_NE(node->stagingRenderParams_, nullptr);
    node->SetNeedForceUpdateHwcNodes(true, true);
    ASSERT_NE(node->stagingRenderParams_, nullptr);
}

/**
 * @tc.name: SetFingerprintTest
 * @tc.desc: test results of SetFingerprint
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetFingerprintTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 0, context);
    node->SetFingerprint(true);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(node->GetId());
    ASSERT_NE(node->stagingRenderParams_, nullptr);
    node->SetFingerprint(true);
    node->stagingRenderParams_->SetNeedSync(true);
    node->SetFingerprint(true);
    ASSERT_NE(node->stagingRenderParams_, nullptr);
}

/**
 * @tc.name: FixVirtualBuffer10BitTest
 * @tc.desc: test results of SetFixVirtualBuffer10Bit, GetFixVirtualBuffer10Bit
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, FixVirtualBuffer10BitTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 0, context);
    node->SetFixVirtualBuffer10Bit(false);
    node->SetFixVirtualBuffer10Bit(true);
    EXPECT_EQ(node->GetFixVirtualBuffer10Bit(), false);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(node->GetId());
    ASSERT_NE(node->stagingRenderParams_, nullptr);
    node->SetFixVirtualBuffer10Bit(true);
    EXPECT_EQ(node->GetFixVirtualBuffer10Bit(), true);
    node->stagingRenderParams_->SetNeedSync(false);
    node->SetFixVirtualBuffer10Bit(false);
    node->stagingRenderParams_->SetNeedSync(true);
    node->SetFixVirtualBuffer10Bit(true);
    EXPECT_EQ(node->GetFixVirtualBuffer10Bit(), true);
}

/**
 * @tc.name: ExistHWCNodeTest
 * @tc.desc: test results of SetExistHWCNode, GetExistHWCNode
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, ExistHWCNodeTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 0, context);
    node->SetExistHWCNode(false);
    node->SetExistHWCNode(true);
    EXPECT_EQ(node->GetExistHWCNode(), false);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(node->GetId());
    ASSERT_NE(node->stagingRenderParams_, nullptr);
    node->SetExistHWCNode(true);
    EXPECT_EQ(node->GetExistHWCNode(), true);
    node->stagingRenderParams_->SetNeedSync(false);
    node->SetExistHWCNode(false);
    node->stagingRenderParams_->SetNeedSync(true);
    node->SetExistHWCNode(true);
    EXPECT_EQ(node->GetExistHWCNode(), true);
}

/**
 * @tc.name: SetSdrNitsTest
 * @tc.desc: test results of SetSdrNits
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetSdrNitsTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 0, context);
    node->SetSdrNits(100.0f);
    EXPECT_EQ(ROSEN_EQ(node->GetSdrNits(), 100.0f), true);
    node->SetSdrNits(200.0f);
    EXPECT_EQ(ROSEN_EQ(node->GetSdrNits(), 200.0f), true);
    EXPECT_EQ(ROSEN_EQ(node->GetLastSdrNits(), 100.0f), true);
}

/**
 * @tc.name: SetHDRPresentTest
 * @tc.desc: test results of SetHDRPresent
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetHDRPresentTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 0, context);
    node->SetHDRPresent(true);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(node->GetId());
    ASSERT_NE(node->stagingRenderParams_, nullptr);
    node->SetHDRPresent(true);
    node->stagingRenderParams_->SetNeedSync(true);
    node->SetHDRPresent(true);
    ASSERT_NE(node->stagingRenderParams_, nullptr);
}

/**
 * @tc.name: GetHDRPresentTest
 * @tc.desc: test results of GetHDRPresent
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, GetHDRPresentTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 0, context);
    ASSERT_EQ(node->stagingRenderParams_, nullptr);
    EXPECT_EQ(node->GetHDRPresent(), false);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(node->GetId());
    ASSERT_NE(node->stagingRenderParams_, nullptr);
    node->SetHDRPresent(true);
    node->stagingRenderParams_->SetNeedSync(true);
    EXPECT_EQ(node->GetHDRPresent(), true);
}

/**
 * @tc.name: SetBrightnessRatioTest
 * @tc.desc: test results of SetBrightnessRatioTest
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetBrightnessRatioTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 0, context);
    node->SetBrightnessRatio(1.0);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(node->GetId());
    ASSERT_NE(node->stagingRenderParams_, nullptr);
    node->SetBrightnessRatio(1.0);
    node->stagingRenderParams_->SetNeedSync(true);
    node->SetBrightnessRatio(1.0);
    ASSERT_NE(node->stagingRenderParams_, nullptr);
}

/**
 * @tc.name: SetColorSpaceTest002
 * @tc.desc: test results of SetColorSpace
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetColorSpaceTest002, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(node->GetId());
    ASSERT_NE(node->stagingRenderParams_, nullptr);
    node->stagingRenderParams_->SetNeedSync(true);
    node->SetColorSpace(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_DISPLAY_P3);
    auto colorSpace = node->GetColorSpace();
    ASSERT_EQ(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_DISPLAY_P3, colorSpace);
}

/**
 * @tc.name: SetTargetSurfaceRenderNodeDrawableTest
 * @tc.desc: test results of SetTargetSurfaceRenderNodeDrawable
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetTargetSurfaceRenderNodeDrawableTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    node->SetTargetSurfaceRenderNodeDrawable(std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>());
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(node->GetId());
    ASSERT_NE(node->stagingRenderParams_, nullptr);
    node->SetTargetSurfaceRenderNodeDrawable(std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>());
    node->stagingRenderParams_->SetNeedSync(true);
    node->SetTargetSurfaceRenderNodeDrawable(std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>());
}

/**
 * @tc.name: SetHasMirrorScreenTest
 * @tc.desc: test results of SetHasMirrorScreen
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetHasMirrorScreenTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(node->GetId());
    ASSERT_NE(node->stagingRenderParams_, nullptr);
    auto screenParams = static_cast<RSScreenRenderParams*>(node->stagingRenderParams_.get());
    node->stagingRenderParams_->SetNeedSync(true);
    node->SetHasMirrorScreen(true);
    EXPECT_TRUE(screenParams->HasMirrorScreen());
    node->stagingRenderParams_->SetNeedSync(true);
    node->SetHasMirrorScreen(false);
    EXPECT_FALSE(screenParams->HasMirrorScreen());
}

/**
 * @tc.name: SetBootAnimationTest
 * @tc.desc:  test results of SetBootAnimation
 * @tc.type:FUNC
 * @tc.require:SR000HSUII
 */
HWTEST_F(RSScreenRenderNodeTest, SetBootAnimationTest, TestSize.Level1)
{
    NodeId id = 0;
    auto childNode = std::make_shared<RSScreenRenderNode>(id + 1, screenId);
    childNode->SetBootAnimation(true);
    ASSERT_EQ(childNode->GetBootAnimation(), false);
    childNode->SetBootAnimation(false);
    ASSERT_FALSE(childNode->GetBootAnimation());
}

/**
 * @tc.name: GetBootAnimationTest
 * @tc.desc:  test results of GetBootAnimation
 * @tc.type:FUNC
 * @tc.require:SR000HSUII
 */
HWTEST_F(RSScreenRenderNodeTest, GetBootAnimationTest, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_FALSE(node->GetBootAnimation());
}

/**
 * @tc.name: CollectSurface
 * @tc.desc:  test results of CollectSurface
 * @tc.type:FUNC
 * @tc.require:issueI981R9
 */
HWTEST_F(RSScreenRenderNodeTest, CollectSurface, TestSize.Level2)
{
    NodeId id = 0;
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    RSContext* rsContext = new RSContext();
    std::shared_ptr<RSContext> sharedContext(rsContext);
    std::shared_ptr<RSBaseRenderNode> node = std::make_shared<RSRenderNode>(1, sharedContext);
    std::vector<RSBaseRenderNode::SharedPtr> vec;
    bool isUniRender = true;
    bool onlyFirstLevel = true;
    screenNode->CollectSurface(node, vec, isUniRender, onlyFirstLevel);
    auto fullChildrenList = std::make_shared<std::vector<std::shared_ptr<RSRenderNode>>>();
    auto screenNode1 = std::make_shared<RSScreenRenderNode>(id + 1, screenId + 1, context);
    fullChildrenList->emplace_back(std::move(screenNode1));
    screenNode->fullChildrenList_ = fullChildrenList;
    ASSERT_TRUE(true);
}

/**
 * @tc.name: ProcessTest
 * @tc.desc: test results of Process
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, ProcessTest, TestSize.Level1)
{
    std::shared_ptr<RSNodeVisitor> visitor = nullptr;
    NodeId id = 0;
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    screenNode->Process(visitor);

    visitor = std::make_shared<RSRenderThreadVisitor>();
    screenNode->Process(visitor);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: SetIsOnTheTree
 * @tc.desc: test results of SetIsOnTheTree
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetIsOnTheTree, TestSize.Level1)
{
    NodeId id = 0;
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    bool flag = true;
    screenNode->SetIsOnTheTree(flag, id, id, id, id);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: SetCompositeType
 * @tc.desc: test results of SetCompositeType
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetCompositeType, TestSize.Level1)
{
    NodeId id = 0;
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    CompositeType type = CompositeType::UNI_RENDER_COMPOSITE;
    screenNode->SetCompositeType(type);
    ASSERT_EQ(screenNode->GetCompositeType(), type);
}

/**
 * @tc.name: SetForceSoftComposite
 * @tc.desc: test results of SetForceSoftComposite
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetForceSoftComposite, TestSize.Level1)
{
    NodeId id = 0;
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 1);
    bool flag = true;
    screenNode->SetForceSoftComposite(flag);
    ASSERT_EQ(screenNode->IsForceSoftComposite(), flag);
}

/**
 * @tc.name: UpdateRenderParams
 * @tc.desc: test results of UpdateRenderParams
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, UpdateRenderParams, TestSize.Level1)
{
    NodeId id = 0;

    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    screenNode->UpdateRenderParams();
    ASSERT_TRUE(true);
    auto rsScreenRenderNode = std::make_shared<RSScreenRenderNode>(id + 1, 0, context);
    screenNode->isMirroredScreen_ = true;
    screenNode->SetMirrorSource(rsScreenRenderNode);
    EXPECT_NE(screenNode->mirrorSource_.lock(), nullptr);
    screenNode->UpdateRenderParams();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateScreenRenderParams
 * @tc.desc: test results of UpdateRenderParams
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, UpdateScreenRenderParams, TestSize.Level1)
{
    NodeId id = 0;
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 1, context);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdatePartialRenderParams
 * @tc.desc: test results of UpdatePartialRenderParams
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, UpdatePartialRenderParams, TestSize.Level1)
{
    NodeId id = 0;
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    screenNode->UpdateRenderParams();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: SetHasGlassFree3DLayerTest
 * @tc.desc: test SetHasGlassFree3DLayer and GetHasGlassFree3DLayer
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetHasGlassFree3DLayerTest, TestSize.Level1)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    EXPECT_FALSE(screenNode->GetHasGlassFree3DLayer());

    // Set same value, should return early
    screenNode->SetHasGlassFree3DLayer(false);
    EXPECT_FALSE(screenNode->GetHasGlassFree3DLayer());

    screenNode->SetHasGlassFree3DLayer(true);
    EXPECT_FALSE(screenNode->GetHasGlassFree3DLayer());

    screenNode->InitRenderParams();
    screenNode->SetHasGlassFree3DLayer(true);
    EXPECT_TRUE(screenNode->GetHasGlassFree3DLayer());
}

/**
 * @tc.name: SetHasGlassFree3DLayer_WithStagingParams
 * @tc.desc: Test SetHasGlassFree3DLayer syncs to staging params
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetHasGlassFree3DLayer_WithStagingParams, TestSize.Level1)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    screenNode->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(id);
    ASSERT_NE(screenNode->stagingRenderParams_, nullptr);
    auto screenParams = static_cast<RSScreenRenderParams*>(screenNode->stagingRenderParams_.get());
    ASSERT_NE(screenParams, nullptr);

    screenNode->SetHasGlassFree3DLayer(true);
    EXPECT_TRUE(screenParams->GetHasGlassFree3DLayer());

    screenNode->SetHasGlassFree3DLayer(false);
    EXPECT_FALSE(screenParams->GetHasGlassFree3DLayer());
}

/**
 * @tc.name: SetSwingEnabled
 * @tc.desc: Test SetSwingEnabled
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetSwingEnabled, TestSize.Level1)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    screenNode->SetSwingEnabled(true);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateDisplayDirtyManager
 * @tc.desc: test results of UpdateDisplayDirtyManager
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, UpdateDisplayDirtyManager, TestSize.Level1)
{
    NodeId id = 0;
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 1, context);
    int32_t bufferage = 1;
    bool useAlignedDirtyRegion = false;
    screenNode->UpdateDisplayDirtyManager(bufferage, useAlignedDirtyRegion);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: GetSortedChildren
 * @tc.desc: test results of GetSortedChildren
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, GetSortedChildren, TestSize.Level1)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    screenNode->GetSortedChildren();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: GetDisappearedSurfaceRegionBelowCurrent001
 * @tc.desc: test results of GetDisappearedSurfaceRegionBelowCurrent
 * @tc.type:FUNC
 * @tc.require: issuesIA8LNR
 */
HWTEST_F(RSScreenRenderNodeTest, GetDisappearedSurfaceRegionBelowCurrent001, TestSize.Level1)
{
    NodeId id = 0;
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(screenNode, nullptr);
}

/**
 * @tc.name: GetDisappearedSurfaceRegionBelowCurrent002
 * @tc.desc: test results of GetDisappearedSurfaceRegionBelowCurrent
 * @tc.type:FUNC
 * @tc.require: issuesIA8LNR
 */
HWTEST_F(RSScreenRenderNodeTest, GetDisappearedSurfaceRegionBelowCurrent002, TestSize.Level1)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(screenNode, nullptr);

    constexpr NodeId bottomSurfaceNodeId = 1;
    const RectI bottomSurfacePos(0, 0, 1, 1);
    const std::pair<NodeId, RectI> bottomSurface{ bottomSurfaceNodeId, bottomSurfacePos };
    constexpr NodeId topSurfaceNodeId = 2;
    const RectI topSurfacePos(0, 0, 2, 2);
    const std::pair<NodeId, RectI> topSurface{ topSurfaceNodeId, topSurfacePos };
}

/**
 * @tc.name: GetDisappearedSurfaceRegionBelowCurrent003
 * @tc.desc: test results of the surface in the middle layer switches to the upper layer
 * @tc.type:FUNC
 * @tc.require: issues27594
 */
HWTEST_F(RSScreenRenderNodeTest, GetDisappearedSurfaceRegionBelowCurrent003, TestSize.Level1)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(screenNode, nullptr);

    constexpr NodeId bottomSurfaceNodeId = 1;
    const RectI bottomSurfacePos(0, 0, 1, 1);
    const std::pair<NodeId, RectI> bottomSurface{ bottomSurfaceNodeId, bottomSurfacePos };
    constexpr NodeId midSurfaceNodeId = 2;
    const RectI midpSurfacePos(0, 0, 2, 2);
    const std::pair<NodeId, RectI> midSurface{ midSurfaceNodeId, midpSurfacePos };
    constexpr NodeId topSurfaceNodeId = 3;
    const RectI topSurfacePos(0, 0, 3, 3);
    const std::pair<NodeId, RectI> topSurface{ topSurfaceNodeId, topSurfacePos };
    constexpr NodeId removedSurfaceNodeId = 4;
    const RectI removedSurfacePos(0, 0, 4, 4);
    const std::pair<NodeId, RectI> removedSurface{ removedSurfaceNodeId, removedSurfacePos };

    screenNode->UpdateSurfaceNodePos(removedSurface.first, removedSurface.second);
    screenNode->AddSurfaceNodePosByDescZOrder(removedSurface.first, removedSurface.second);
    screenNode->UpdateSurfaceNodePos(topSurface.first, topSurface.second);
    screenNode->AddSurfaceNodePosByDescZOrder(topSurface.first, topSurface.second);
    screenNode->UpdateSurfaceNodePos(midSurface.first, midSurface.second);
    screenNode->AddSurfaceNodePosByDescZOrder(midSurface.first, midSurface.second);
    screenNode->UpdateSurfaceNodePos(bottomSurface.first, bottomSurface.second);
    screenNode->AddSurfaceNodePosByDescZOrder(bottomSurface.first, bottomSurface.second);
    screenNode->ClearCurrentSurfacePos();
    screenNode->UpdateSurfaceNodePos(midSurface.first, midSurface.second);
    screenNode->AddSurfaceNodePosByDescZOrder(midSurface.first, midSurface.second);
    screenNode->UpdateSurfaceNodePos(topSurface.first, topSurface.second);
    screenNode->AddSurfaceNodePosByDescZOrder(topSurface.first, topSurface.second);
    screenNode->UpdateSurfaceNodePos(bottomSurface.first, bottomSurface.second);
    screenNode->AddSurfaceNodePosByDescZOrder(bottomSurface.first, bottomSurface.second);

    NodeId id = 0;
    auto region1 = screenNode->GetDisappearedSurfaceRegionBelowCurrent(id);
    EXPECT_TRUE(region1.IsEmpty());

    auto region2 = screenNode->GetDisappearedSurfaceRegionBelowCurrent(removedSurfaceNodeId);
    EXPECT_TRUE(region2.IsEmpty());

    auto region3 = screenNode->GetDisappearedSurfaceRegionBelowCurrent(topSurfaceNodeId);
    EXPECT_TRUE(region3.GetBound() == midSurface.second);
}

/**
 * @tc.name: RecordMainAndLeashSurfaces001
 * @tc.desc: test RecordMainAndLeashSurfaces
 * @tc.type:FUNC
 * @tc.require: issueIANDBE
 */
HWTEST_F(RSScreenRenderNodeTest, RecordMainAndLeashSurfaces001, TestSize.Level2)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 1, context);
    ASSERT_NE(screenNode, nullptr);
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(id + 1, context);
    ASSERT_NE(surfaceNode, nullptr);

    screenNode->RecordMainAndLeashSurfaces(surfaceNode);
}

/**
 * @tc.name: HandleCurMainAndLeashSurfaceNodes001
 * @tc.desc: test HandleCurMainAndLeashSurfaceNodes while curMainAndLeashSurfaceNodes_ is empty
 * @tc.type:FUNC
 * @tc.require: issueIANDBE
 */
HWTEST_F(RSScreenRenderNodeTest, HandleCurMainAndLeashSurfaceNodes001, TestSize.Level2)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(screenNode, nullptr);
}

/**
 * @tc.name: HandleCurMainAndLeashSurfaceNodes002
 * @tc.desc: test HandleCurMainAndLeashSurfaceNodes while the node isn't surface node
 * @tc.type:FUNC
 * @tc.require: issueIANDBE
 */
HWTEST_F(RSScreenRenderNodeTest, HandleCurMainAndLeashSurfaceNodes002, TestSize.Level2)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(screenNode, nullptr);
    auto canvasNode = std::make_shared<RSCanvasRenderNode>(id + 1);
    ASSERT_NE(canvasNode, nullptr);
}

/**
 * @tc.name: HandleCurMainAndLeashSurfaceNodes003
 * @tc.desc: test HandleCurMainAndLeashSurfaceNodes while the node is leash window
 * @tc.type:FUNC
 * @tc.require: issueIANDBE
 */
HWTEST_F(RSScreenRenderNodeTest, HandleCurMainAndLeashSurfaceNodes003, TestSize.Level2)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(screenNode, nullptr);
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(id + 1, context);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::LEASH_WINDOW_NODE);
}

/**
 * @tc.name: HandleCurMainAndLeashSurfaceNodes004
 * @tc.desc: test HandleCurMainAndLeashSurfaceNodes while the node isn't leash window and on the tree
 * @tc.type:FUNC
 * @tc.require: issueIANDBE
 */
HWTEST_F(RSScreenRenderNodeTest, HandleCurMainAndLeashSurfaceNodes004, TestSize.Level2)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(screenNode, nullptr);
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(id + 1, context);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->isOnTheTree_ = true;
}

/**
 * @tc.name: HandleCurMainAndLeashSurfaceNodes005
 * @tc.desc: test HandleCurMainAndLeashSurfaceNodes while the node isn't leash window and not on the tree
 * @tc.type:FUNC
 * @tc.require: issueIANDBE
 */
HWTEST_F(RSScreenRenderNodeTest, HandleCurMainAndLeashSurfaceNodes005, TestSize.Level2)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(screenNode, nullptr);
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(id + 1, context);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->isOnTheTree_ = false;
}

/**
 * @tc.name: ForceCloseHdr
 * @tc.desc: test results of Get and Set ForceCloseHdr
 * @tc.type:FUNC
 * @tc.require: issuesIB6QKS
 */
HWTEST_F(RSScreenRenderNodeTest, ForceCloseHdrTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 1, context);
    ASSERT_NE(node, nullptr);
    node->InitRenderParams();
    EXPECT_EQ(node->GetForceCloseHdr(), false);

    RSDisplayNodeConfig config;
    std::shared_ptr<RSLogicalDisplayRenderNode> displayNode1;
    auto displayNode2 = std::make_shared<RSLogicalDisplayRenderNode>(id + 1, config);
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(id + 2, context);
    node->children_.emplace_back(displayNode1); // null
    EXPECT_EQ(node->GetForceCloseHdr(), false);
    node->children_.emplace_back(displayNode2); // not null and 1.0 factor
    EXPECT_EQ(node->GetForceCloseHdr(), false);
    node->children_.emplace_back(surfaceNode); // not displayNode
    EXPECT_EQ(node->GetForceCloseHdr(), false);

    node->children_.clear();
    node->children_.emplace_back(displayNode2); // displayNode
    displayNode2->GetMutableRenderProperties().SetHDRBrightnessFactor(0.5f); // not equal 0
    EXPECT_EQ(node->GetForceCloseHdr(), false);
    displayNode2->GetMutableRenderProperties().SetHDRBrightnessFactor(0.0f); // equal 0
    EXPECT_EQ(node->GetForceCloseHdr(), true);
}

/**
 * @tc.name: HasUniRenderHdrSurface
 * @tc.desc: test results of Get and Set HasUniRenderHdrSurface
 * @tc.type:FUNC
 * @tc.require: issuesIB6QKS
 */
HWTEST_F(RSScreenRenderNodeTest, HasUniRenderHdrSurfaceTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 1, context);
    ASSERT_NE(node, nullptr);
    node->InitRenderParams();
    EXPECT_EQ(node->GetHasUniRenderHdrSurface(), false);
    node->SetHasUniRenderHdrSurface(true);
    EXPECT_EQ(node->GetHasUniRenderHdrSurface(), true);
}

/**
 * @tc.name: IsLuminanceStatusChange
 * @tc.desc: test results of Get and Set IsLuminanceStatusChange
 * @tc.type:FUNC
 * @tc.require: issuesIB6QKS
 */
HWTEST_F(RSScreenRenderNodeTest, IsLuminanceStatusChangeTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 1, context);
    ASSERT_NE(node, nullptr);
    node->InitRenderParams();
    EXPECT_EQ(node->GetIsLuminanceStatusChange(), false);
    node->SetIsLuminanceStatusChange(true);
    EXPECT_EQ(node->GetIsLuminanceStatusChange(), true);
}

/**
 * @tc.name: GetColorSpaceTest
 * @tc.desc: test results of GetColorSpace
 * @tc.type:FUNC
 * @tc.require: issuesIB6QKS
 */
HWTEST_F(RSScreenRenderNodeTest, GetColorSpaceTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 1, context);
    node->InitRenderParams();
    auto colorSpace = node->GetColorSpace();
    ASSERT_EQ(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB, colorSpace);
}

/**
 * @tc.name: SetColorSpaceTest
 * @tc.desc: test results of SetColorSpace
 * @tc.type:FUNC
 * @tc.require: issuesIB6QKS
 */
HWTEST_F(RSScreenRenderNodeTest, SetColorSpaceTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 1, context);
    node->InitRenderParams();
    node->SetColorSpace(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_DISPLAY_P3);
    auto colorSpace = node->GetColorSpace();
    ASSERT_EQ(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_DISPLAY_P3, colorSpace);
}

/**
 * @tc.name: UpdateColorSpaceTest
 * @tc.desc: test results of UpdateColorSpace
 * @tc.type:FUNC
 * @tc.require: issueICGKPE
 */
HWTEST_F(RSScreenRenderNodeTest, UpdateColorSpaceTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 1, context);
    node->InitRenderParams();
    node->UpdateColorSpace(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB);
    ASSERT_EQ(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB, node->GetColorSpace());

    node->UpdateColorSpace(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_DISPLAY_P3);
    ASSERT_EQ(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_DISPLAY_P3, node->GetColorSpace());

    node->UpdateColorSpace(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB);
    ASSERT_EQ(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_DISPLAY_P3, node->GetColorSpace());

    node->UpdateColorSpace(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_BT2020);
    ASSERT_EQ(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_BT2020, node->GetColorSpace());

    node->UpdateColorSpace(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_DISPLAY_P3);
    ASSERT_EQ(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_BT2020, node->GetColorSpace());
}

/**
 * @tc.name: SetPixelFormat GetPixelFormat
 * @tc.desc: test results of SetPixelFormat GetPixelFormat
 * @tc.type:FUNC
 * @tc.require: issuesIB6QKS
 */
HWTEST_F(RSScreenRenderNodeTest, PixelFormatTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, 1, context);
    node->InitRenderParams();
    node->SetPixelFormat(GraphicPixelFormat::GRAPHIC_PIXEL_FMT_RGBA_8888);
    ASSERT_EQ(GraphicPixelFormat::GRAPHIC_PIXEL_FMT_RGBA_8888, node->GetPixelFormat());
    node->SetPixelFormat(GraphicPixelFormat::GRAPHIC_PIXEL_FMT_RGBA_1010102);
    ASSERT_EQ(GraphicPixelFormat::GRAPHIC_PIXEL_FMT_RGBA_1010102, node->GetPixelFormat());
}

/**
 * @tc.name: GetTargetSurfaceRenderNodeId
 * @tc.desc: test results of Set/GetTargetSurfaceRenderNodeId
 * @tc.type: FUNC
 * @tc.require: issuesIBIK1X
 */
HWTEST_F(RSScreenRenderNodeTest, GetTargetSurfaceRenderNodeId, TestSize.Level1)
{
    NodeId id = 1;
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 1, context);
    NodeId targetSurfaceRenderNodeId = 2;
    screenNode->SetTargetSurfaceRenderNodeId(targetSurfaceRenderNodeId);
    ASSERT_EQ(screenNode->GetTargetSurfaceRenderNodeId(), targetSurfaceRenderNodeId);
}

/**
 * @tc.name: SetForceFreeze
 * @tc.desc: test results of Set/GetForceFreeze
 * @tc.type: FUNC
 * @tc.require: issuesICQ74B
 */
HWTEST_F(RSScreenRenderNodeTest, SetForceFreeze, TestSize.Level1)
{
    NodeId id = 1;
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 1, context);
    ASSERT_NE(screenNode, nullptr);
    ASSERT_FALSE(screenNode->GetForceFreeze());

    screenNode->SetForceFreeze(false);
    ASSERT_FALSE(screenNode->GetForceFreeze());

    screenNode->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(screenNode->GetId());
    ASSERT_NE(screenNode->stagingRenderParams_, nullptr);
    screenNode->stagingRenderParams_->needSync_ = false;
    screenNode->SetForceFreeze(true);
    ASSERT_TRUE(screenNode->GetForceFreeze());

    screenNode->stagingRenderParams_->needSync_ = true;
    screenNode->SetForceFreeze(true);
    ASSERT_TRUE(screenNode->GetForceFreeze());
}

/**
 * @tc.name: SetVirtualSurfaceChangedTest
 * @tc.desc: test results of SetVirtualSurfaceChanged
 * @tc.type: FUNC
 * @tc.require: issuesICQ74B
 */
HWTEST_F(RSScreenRenderNodeTest, SetVirtualSurfaceChangedTest, TestSize.Level1)
{
    NodeId id = 1;
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 1, context);
    ASSERT_NE(screenNode, nullptr);
    screenNode->SetVirtualSurfaceChanged(true);

    screenNode->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(screenNode->GetId());
    ASSERT_NE(screenNode->stagingRenderParams_, nullptr);
    screenNode->stagingRenderParams_->needSync_ = false;
    screenNode->SetVirtualSurfaceChanged(true);

    screenNode->stagingRenderParams_->needSync_ = true;
    screenNode->SetVirtualSurfaceChanged(true);
}

/**
 * @tc.name: SetActiveRectChangedTest
 * @tc.desc: test results of SetActiveRectChanged
 * @tc.type: FUNC
 * @tc.require: issuesICQ74B
 */
HWTEST_F(RSScreenRenderNodeTest, SetActiveRectChangedTest, TestSize.Level1)
{
    NodeId id = 1;
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 1, context);
    ASSERT_NE(screenNode, nullptr);
    screenNode->SetActiveRectChanged(true);

    screenNode->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(screenNode->GetId());
    ASSERT_NE(screenNode->stagingRenderParams_, nullptr);
    screenNode->stagingRenderParams_->needSync_ = false;
    screenNode->SetActiveRectChanged(true);

    screenNode->stagingRenderParams_->needSync_ = true;
    screenNode->SetActiveRectChanged(true);
}

void RSScreenRenderNodeTest::CheckWithStatusLevel(const RSScreenRenderNode::HeadroomMap &map,
    HdrStatus status, uint32_t level)
{
    ASSERT_EQ(map.count(status), 1U);
    ASSERT_EQ(map.at(status).count(level), 1U);
    ASSERT_EQ(map.at(status).at(level), 1U);
}

void RSScreenRenderNodeTest::CheckWithoutStatusLevel(const RSScreenRenderNode::HeadroomMap &map,
    HdrStatus status, uint32_t level)
{
    if (map.count(status) > 0U) {
        const auto &statusMap = map.at(status);
        if (statusMap.count(level) > 0U) {
            ASSERT_EQ(statusMap.at(level), 0U);
        }
    }
}

/**
 * @tc.name: GetHeadroomMap
 * @tc.desc: test results of GetHeadroomMap
 * @tc.type: FUNC
 */
HWTEST_F(RSScreenRenderNodeTest, GetHeadroomMap, TestSize.Level1)
{
    NodeId id = 1;
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 1, context);
    ASSERT_NE(screenNode, nullptr);

    const auto &map = screenNode->GetHeadroomMap();
    HdrStatus status = HdrStatus::HDR_PHOTO;
    uint32_t level = 0U;

    CheckWithoutStatusLevel(map, status, level);
    screenNode->UpdateHeadroomMapIncrease(status, level);
    CheckWithStatusLevel(map, status, level);
}

/**
 * @tc.name: UpdateHeadroomMapIncrease
 * @tc.desc: test results of UpdateHeadroomMapIncrease
 * @tc.type: FUNC
 */
HWTEST_F(RSScreenRenderNodeTest, UpdateHeadroomMapIncrease, TestSize.Level1)
{
    NodeId id = 1;
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 1, context);
    ASSERT_NE(screenNode, nullptr);

    const auto &map = screenNode->GetHeadroomMap();
    HdrStatus status1 = HdrStatus::HDR_PHOTO;
    HdrStatus status2 = HdrStatus::HDR_VIDEO;
    uint32_t level1 = 0U;
    uint32_t level2 = 1U;

    CheckWithoutStatusLevel(map, status1, level1);
    CheckWithoutStatusLevel(map, status2, level2);

    screenNode->UpdateHeadroomMapIncrease(status1, level1);
    CheckWithStatusLevel(map, status1, level1);
    CheckWithoutStatusLevel(map, status2, level2);

    screenNode->UpdateHeadroomMapIncrease(status2, level2);
    CheckWithStatusLevel(map, status1, level1);
    CheckWithStatusLevel(map, status2, level2);
}

/**
 * @tc.name: UpdateHeadroomMapDecrease
 * @tc.desc: test results of UpdateHeadroomMapDecrease
 * @tc.type: FUNC
 */
HWTEST_F(RSScreenRenderNodeTest, UpdateHeadroomMapDecrease, TestSize.Level1)
{
    NodeId id = 1;
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 1, context);
    ASSERT_NE(screenNode, nullptr);

    const auto &map = screenNode->GetHeadroomMap();
    HdrStatus status1 = HdrStatus::HDR_PHOTO;
    HdrStatus status2 = HdrStatus::HDR_VIDEO;
    uint32_t level1 = 0U;
    uint32_t level2 = 1U;

    screenNode->UpdateHeadroomMapIncrease(status1, level1);
    screenNode->UpdateHeadroomMapIncrease(status2, level2);
    CheckWithStatusLevel(map, status1, level1);
    CheckWithStatusLevel(map, status2, level2);

    screenNode->UpdateHeadroomMapDecrease(status1, level1);
    CheckWithoutStatusLevel(map, status1, level1);
    CheckWithStatusLevel(map, status2, level2);

    screenNode->UpdateHeadroomMapDecrease(status2, level2);
    CheckWithoutStatusLevel(map, status1, level1);
    CheckWithoutStatusLevel(map, status2, level2);

    screenNode->UpdateHeadroomMapDecrease(status2, level2);
    CheckWithoutStatusLevel(map, status1, level1);
    CheckWithoutStatusLevel(map, status2, level2);
}

/**
 * @tc.name: ResetVideoHeadroomInfo
 * @tc.desc: test results of ResetVideoHeadroomInfo
 * @tc.type: FUNC
 */
HWTEST_F(RSScreenRenderNodeTest, ResetVideoHeadroomInfo, TestSize.Level1)
{
    NodeId id = 1;
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 1, context);
    ASSERT_NE(screenNode, nullptr);
    uint32_t level = 1U;
    screenNode->UpdateHeadroomMapIncrease(HdrStatus::HDR_PHOTO, level);
    screenNode->UpdateHeadroomMapIncrease(HdrStatus::HDR_VIDEO, level);
    screenNode->UpdateHeadroomMapIncrease(HdrStatus::AI_HDR_VIDEO_GTM, level);
    screenNode->UpdateHeadroomMapIncrease(HdrStatus::HDR_EFFECT, level);
    screenNode->UpdateHeadroomMapIncrease(HdrStatus::AI_HDR_VIDEO_GAINMAP, level);
    screenNode->UpdateHeadroomMapIncrease(HdrStatus::HDR_UICOMPONENT, level);

    const auto &map = screenNode->GetHeadroomMap();
    screenNode->ResetVideoHeadroomInfo();

    CheckWithStatusLevel(map, HdrStatus::HDR_PHOTO, level);
    CheckWithoutStatusLevel(map, HdrStatus::HDR_VIDEO, level);
    CheckWithoutStatusLevel(map, HdrStatus::AI_HDR_VIDEO_GTM, level);
    CheckWithStatusLevel(map, HdrStatus::HDR_EFFECT, level);
    CheckWithoutStatusLevel(map, HdrStatus::AI_HDR_VIDEO_GAINMAP, level);
    CheckWithStatusLevel(map, HdrStatus::HDR_UICOMPONENT, level);
}

/**
 * @tc.name: SetLogicalCameraRotationCorrectionTest
 * @tc.desc: test results of SetLogicalCameraRotationCorrection
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetLogicalCameraRotationCorrectionTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(node->GetId());
    ASSERT_NE(node->stagingRenderParams_, nullptr);
    auto screenParams = static_cast<RSScreenRenderParams*>(node->stagingRenderParams_.get());
    node->stagingRenderParams_->SetNeedSync(true);
    node->SetLogicalCameraRotationCorrection(ScreenRotation::ROTATION_90);
    EXPECT_EQ(screenParams->GetLogicalCameraRotationCorrection(), ScreenRotation::ROTATION_90);
    node->stagingRenderParams_ = nullptr;
    node->SetLogicalCameraRotationCorrection(ScreenRotation::ROTATION_90);
}

/**
 * @tc.name: HdrForceHwcNodesTest
 * @tc.desc: test results of SetHdrForceHwcNodes, GetHdrForceHwcNodes, ClearHdrForceHwcNodes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, HdrForceHwcNodesTest, TestSize.Level1)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    std::unordered_map<NodeId, std::weak_ptr<RSSurfaceRenderNode>> hdrForceHwcNodes;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(id + 1, context);
    hdrForceHwcNodes.emplace(surfaceNode->GetId(), surfaceNode);
    screenNode->SetHdrForceHwcNodes(hdrForceHwcNodes);
    EXPECT_EQ(screenNode->GetHdrForceHwcNodes().size(), 1);

    screenNode->ClearHdrForceHwcNodes();
    EXPECT_EQ(screenNode->GetHdrForceHwcNodes().size(), 0);
}

/**
 * @tc.name: CollectHdrStatus_NullScreenParams
 * @tc.desc: Test CollectHdrStatus when screenParams is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, CollectHdrStatus_NullScreenParams, TestSize.Level1)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);

    screenNode->CollectHdrStatus(id, HdrStatus::HDR_PHOTO);
    EXPECT_EQ(screenNode->GetDisplayHdrStatus(), HdrStatus::NO_HDR);
}

/**
 * @tc.name: CollectHdrStatus_WithNeedSync
 * @tc.desc: Test CollectHdrStatus when NeedSync is true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, CollectHdrStatus_WithNeedSync, TestSize.Level1)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    screenNode->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(id);

    screenNode->stagingRenderParams_->needSync_ = false;
    screenNode->CollectHdrStatus(id, HdrStatus::HDR_PHOTO);
    EXPECT_TRUE(screenNode->stagingRenderParams_->NeedSync());
}

/**
 * @tc.name: GetDisplayHdrStatusMapTest
 * @tc.desc: Test GetDisplayHdrStatusMap
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, GetDisplayHdrStatusMapTest, TestSize.Level1)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    EXPECT_TRUE(screenNode->GetDisplayHdrStatusMap().empty());
}

/**
 * @tc.name: SetHasForceHwcHdrSurface_SameValue
 * @tc.desc: Test SetHasForceHwcHdrSurface with same value - should not trigger sync
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetHasForceHwcHdrSurface_SameValue, TestSize.Level1)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    screenNode->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(id);

    screenNode->SetHasForceHwcHdrSurface(true);
    bool firstNeedSync = screenNode->stagingRenderParams_->NeedSync();

    screenNode->SetHasForceHwcHdrSurface(true);
    bool secondNeedSync = screenNode->stagingRenderParams_->NeedSync();

    EXPECT_EQ(firstNeedSync, secondNeedSync);
}

/**
 * @tc.name: SetHasForceHwcHdrSurface_DifferentValue
 * @tc.desc: Test SetHasForceHwcHdrSurface with different value
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetHasForceHwcHdrSurface_DifferentValue, TestSize.Level1)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    screenNode->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(id);
    ASSERT_NE(screenNode->stagingRenderParams_, nullptr);
    auto screenParams = static_cast<RSScreenRenderParams*>(screenNode->stagingRenderParams_.get());

    screenNode->SetHasForceHwcHdrSurface(true);
    EXPECT_TRUE(screenParams->GetHasForceHwcHdrSurface());

    screenNode->SetHasForceHwcHdrSurface(false);
    EXPECT_FALSE(screenParams->GetHasForceHwcHdrSurface());

    screenParams->SetNeedSync(false);
    screenNode->SetHasForceHwcHdrSurface(true);
    EXPECT_TRUE(screenParams->GetHasForceHwcHdrSurface());
}

/**
 * @tc.name: SetHasForceHwcHdrSurface_NullScreenParams
 * @tc.desc: Test SetHasForceHwcHdrSurface when screenParams is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetHasForceHwcHdrSurface_NullScreenParams, TestSize.Level1)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);

    screenNode->SetHasForceHwcHdrSurface(true);
    EXPECT_EQ(screenNode->stagingRenderParams_, nullptr);
}

/**
 * @tc.name: SetBootAnimationPropagateToContainTest
 * @tc.desc: Verify SetBootAnimation(true) propagates to SetContainBootAnimation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetBootAnimationPropagateToContainTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    node->stagingRenderParams_ = std::make_unique<RSRenderParams>(id);
    ASSERT_NE(node->stagingRenderParams_, nullptr);

    node->SetBootAnimation(true);
    ASSERT_TRUE(node->GetBootAnimation());
    ASSERT_TRUE(node->isContainBootAnimation_);

    node->SetBootAnimation(false);
    ASSERT_FALSE(node->GetBootAnimation());
}

/**
 * @tc.name: SetBootAnimationPropagateToParentTest
 * @tc.desc: Verify SetBootAnimation propagates to parent only when parent is also SCREEN_NODE
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetBootAnimationPropagateToParentTest, TestSize.Level1)
{
    auto childNode = std::make_shared<RSScreenRenderNode>(id + 1, screenId, context);
    auto parentNode = std::make_shared<RSScreenRenderNode>(id + 2, screenId, context);
    childNode->stagingRenderParams_ = std::make_unique<RSRenderParams>(id + 1);
    parentNode->stagingRenderParams_ = std::make_unique<RSRenderParams>(id + 2);
    parentNode->AddChild(childNode);

    childNode->SetBootAnimation(true);
    ASSERT_TRUE(childNode->isContainBootAnimation_);
    ASSERT_TRUE(parentNode->isContainBootAnimation_);

    childNode->SetBootAnimation(false);
    ASSERT_FALSE(childNode->isContainBootAnimation_);
    ASSERT_FALSE(parentNode->isContainBootAnimation_);
}

/**
 * @tc.name: SetBootAnimationFalseNotPropagateTest
 * @tc.desc: Verify SetBootAnimation(false) does not propagate SetContainBootAnimation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetBootAnimationFalseNotPropagateTest, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    node->stagingRenderParams_ = std::make_unique<RSRenderParams>(id);
    ASSERT_NE(node->stagingRenderParams_, nullptr);

    node->SetBootAnimation(false);
    ASSERT_FALSE(node->GetBootAnimation());
    ASSERT_FALSE(node->isContainBootAnimation_);
}

/**
 * @tc.name: SetVideoDimType_001
 * @tc.desc: Test SetVideoDimType with VIDEO_DIM_TYPE_2D
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetVideoDimType_001, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(node, nullptr);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(id);
    ASSERT_NE(node->stagingRenderParams_, nullptr);

    node->SetVideoDimType(VideoDimType::VIDEO_DIM_TYPE_2D);
    EXPECT_EQ(node->GetVideoDimType(), VideoDimType::VIDEO_DIM_TYPE_2D);
}

/**
 * @tc.name: SetVideoDimType_002
 * @tc.desc: Test SetVideoDimType with VIDEO_DIM_TYPE_3D_SBS
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetVideoDimType_002, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(node, nullptr);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(id);
    ASSERT_NE(node->stagingRenderParams_, nullptr);

    node->SetVideoDimType(VideoDimType::VIDEO_DIM_TYPE_3D_SBS);
    EXPECT_EQ(node->GetVideoDimType(), VideoDimType::VIDEO_DIM_TYPE_3D_SBS);
}

/**
 * @tc.name: SetVideoDimType_003
 * @tc.desc: Test SetVideoDimType with VIDEO_DIM_TYPE_3D_TAB
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetVideoDimType_003, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(node, nullptr);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(id);
    ASSERT_NE(node->stagingRenderParams_, nullptr);

    node->SetVideoDimType(VideoDimType::VIDEO_DIM_TYPE_3D_TAB);
    EXPECT_EQ(node->GetVideoDimType(), VideoDimType::VIDEO_DIM_TYPE_3D_TAB);
}

/**
 * @tc.name: SetUIMode3D_001
 * @tc.desc: Test SetUIMode3D with MODE_2D
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetUIMode3D_001, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(node, nullptr);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(id);
    ASSERT_NE(node->stagingRenderParams_, nullptr);

    node->SetUIMode3D(UIMode3D::MODE_2D);
    EXPECT_EQ(node->GetUIMode3D(), UIMode3D::MODE_2D);
}

/**
 * @tc.name: SetUIMode3D_002
 * @tc.desc: Test SetUIMode3D with MODE_SHUTTER_3D
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetUIMode3D_002, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(node, nullptr);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(id);
    ASSERT_NE(node->stagingRenderParams_, nullptr);

    node->SetUIMode3D(UIMode3D::MODE_SHUTTER_3D);
    EXPECT_EQ(node->GetUIMode3D(), UIMode3D::MODE_SHUTTER_3D);
}

/**
 * @tc.name: SetUIMode3D_003
 * @tc.desc: Test SetUIMode3D with MODE_GLASSESFREE_3D
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderNodeTest, SetUIMode3D_003, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(node, nullptr);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(id);
    ASSERT_NE(node->stagingRenderParams_, nullptr);

    node->SetUIMode3D(UIMode3D::MODE_GLASSESFREE_3D);
    EXPECT_EQ(node->GetUIMode3D(), UIMode3D::MODE_GLASSESFREE_3D);
}

/**
 * @tc.name: UpdateRenderParamsRecordChildAndEitherOrWhiteList
 * @tc.desc: Verify a virtual screen selects a record-active child and its white list instead of the property list.
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSScreenRenderNodeTest, UpdateRenderParamsRecordChildAndEitherOrWhiteList, TestSize.Level1)
{
    constexpr ScreenId testScreenId = 7100;
    constexpr NodeId screenNodeId = 7101;
    constexpr NodeId displayId = 7102;
    constexpr NodeId mainId = 7103;
    constexpr NodeId propertyWhiteListId = 7104;
    constexpr NodeId updatedMainId = 7107;
    ScopedScreenSpecialLayerCleaner cleaner(testScreenId);
    auto rsContext = std::make_shared<RSContext>();
    std::unordered_set<NodeId> propertyWhiteList = { propertyWhiteListId };
    auto screen = std::make_shared<RSScreenRenderNode>(screenNodeId, testScreenId, rsContext);
    screen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(true);
    screen->screenProperty_.Set<ScreenPropertyType::WHITE_LIST>(propertyWhiteList);
    screen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(screenNodeId);

    RSSurfaceRenderNodeConfig mainConfig { .id = mainId, .nodeType = RSSurfaceNodeType::APP_WINDOW_NODE };
    auto mainNode = std::make_shared<RSSurfaceRenderNode>(mainConfig, rsContext);
    mainNode->renderDrawable_ = std::make_shared<ScreenTestDrawableAdapterMock>(mainNode);
    auto& nodeMap = rsContext->GetMutableNodeMap();
    nodeMap.renderNodeMap_[ExtractPid(mainId)][mainId] = mainNode;

    RSDisplayNodeConfig displayConfig;
    displayConfig.screenId = testScreenId;
    RSWindowRecordConfig recordConfig;
    recordConfig.surfaceNodeIds = { mainId };
    // A single output display is required for record, so the either/or whitelist selection is
    // exercised without a sibling that would reject the session.
    auto display = std::make_shared<RSLogicalDisplayRenderNode>(displayId, displayConfig, rsContext);
    display->SetDisplayMode(DisplayMode::MIRROR);
    display->SetWindowRecordConfig(recordConfig);
    screen->AddChild(display);
    screen->ApplyModifiers();
    // The display prepares before the screen in production; the screen still rebuilds the record
    // white list from the node map because config equality alone cannot prove freshness.
    display->InitRenderParams();
    display->UpdateRenderParams();

    // Whitelist-only construction: this test does not evaluate source publication.
    auto mirrorScreen = std::make_shared<RSScreenRenderNode>(7105, 7106, rsContext);
    mirrorScreen->renderDrawable_ = std::make_shared<ScreenTestDrawableAdapterMock>(mirrorScreen);
    screen->isMirroredScreen_ = true;
    screen->SetMirrorSource(mirrorScreen);
    ASSERT_NE(screen->GetMirrorSource().lock(), nullptr);

    screen->UpdateRenderParams();
    auto screenParams = static_cast<RSScreenRenderParams*>(screen->stagingRenderParams_.get());
    ASSERT_NE(screenParams, nullptr);
    EXPECT_TRUE(screenParams->HasWindowRecordDisplay());
    const std::unordered_set<NodeId> recordWhiteList = { mainId };
    EXPECT_EQ(screen->lastRegisteredWhiteList_, recordWhiteList);
    EXPECT_EQ(ScreenSpecialLayerInfo::QueryEnableScreen(SpecialLayerType::IS_WHITE_LIST,
        { mainId, INVALID_LEASH_PERSISTENTID }), (std::unordered_set<ScreenId>{ testScreenId }));
    EXPECT_NE(ScreenSpecialLayerInfo::QueryNodeIdsByType(SpecialLayerType::IS_WHITE_LIST).count(mainId), 0u);
    // The record source is the same ordinary mirror relation, so the source drawable is retained.
    EXPECT_EQ(screenParams->GetMirrorSourceDrawable().lock(), mirrorScreen->renderDrawable_);

    // Repeating the same list keeps the registry baseline and entry, while still owning the entry for record.
    screen->UpdateRenderParams();
    EXPECT_EQ(screen->lastRegisteredWhiteList_, recordWhiteList);
    EXPECT_NE(ScreenSpecialLayerInfo::QueryNodeIdsByType(SpecialLayerType::IS_WHITE_LIST).count(mainId), 0u);

    RSSurfaceRenderNodeConfig updatedMainConfig {
        .id = updatedMainId, .nodeType = RSSurfaceNodeType::APP_WINDOW_NODE
    };
    auto updatedMainNode = std::make_shared<RSSurfaceRenderNode>(updatedMainConfig, rsContext);
    updatedMainNode->renderDrawable_ = std::make_shared<ScreenTestDrawableAdapterMock>(updatedMainNode);
    nodeMap.renderNodeMap_[ExtractPid(updatedMainId)][updatedMainId] = updatedMainNode;
    recordConfig.surfaceNodeIds = { updatedMainId };
    display->SetWindowRecordConfig(recordConfig);
    display->UpdateRenderParams();
    screen->UpdateRenderParams();
    const std::unordered_set<NodeId> updatedRecordWhiteList = { updatedMainId };
    EXPECT_EQ(screen->lastRegisteredWhiteList_, updatedRecordWhiteList);
    EXPECT_EQ(ScreenSpecialLayerInfo::QueryEnableScreen(SpecialLayerType::IS_WHITE_LIST,
        { updatedMainId, INVALID_LEASH_PERSISTENTID }), (std::unordered_set<ScreenId>{ testScreenId }));
    EXPECT_TRUE(ScreenSpecialLayerInfo::QueryEnableScreen(SpecialLayerType::IS_WHITE_LIST,
        { mainId, INVALID_LEASH_PERSISTENTID }).empty());

    // End-session is the only clear path: it releases both the display and the screen relation.
    display->EndWindowRecordSession();
    EXPECT_TRUE(display->GetMirrorSource().expired());
    EXPECT_TRUE(screen->GetMirrorSource().expired());
    screen->UpdateRenderParams();
    EXPECT_FALSE(screenParams->HasWindowRecordDisplay());
    EXPECT_TRUE(screenParams->GetMirrorSourceDrawable().expired());
    EXPECT_EQ(screen->lastRegisteredWhiteList_, propertyWhiteList);
    EXPECT_TRUE(ScreenSpecialLayerInfo::QueryEnableScreen(SpecialLayerType::IS_WHITE_LIST,
        { mainId, INVALID_LEASH_PERSISTENTID }).empty());
    EXPECT_EQ(ScreenSpecialLayerInfo::QueryEnableScreen(SpecialLayerType::IS_WHITE_LIST,
        { propertyWhiteListId, INVALID_LEASH_PERSISTENTID }), (std::unordered_set<ScreenId>{ testScreenId }));

    ScreenSpecialLayerInfo::ClearByScreenId(testScreenId);
    EXPECT_TRUE(ScreenSpecialLayerInfo::QueryEnableScreen(SpecialLayerType::IS_WHITE_LIST,
        { propertyWhiteListId, INVALID_LEASH_PERSISTENTID }).empty());
}

/**
 * @tc.name: UpdateRenderParamsRecordChildMissingParamsFailsClosed
 * @tc.desc: Verify a virtual screen whose single record-active child has no staging snapshot fails closed to an
 *           empty white list instead of the property list and rewrites the screen registry for this frame.
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSScreenRenderNodeTest, UpdateRenderParamsRecordChildMissingParamsFailsClosed, TestSize.Level1)
{
    constexpr ScreenId testScreenId = 7150;
    constexpr NodeId screenNodeId = 7151;
    constexpr NodeId displayId = 7152;
    constexpr NodeId mainId = 7153;
    constexpr NodeId propertyWhiteListId = 7154;
    ScopedScreenSpecialLayerCleaner cleaner(testScreenId);
    auto rsContext = std::make_shared<RSContext>();
    std::unordered_set<NodeId> propertyWhiteList = { propertyWhiteListId };
    auto screen = std::make_shared<RSScreenRenderNode>(screenNodeId, testScreenId, rsContext);
    screen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(true);
    screen->screenProperty_.Set<ScreenPropertyType::WHITE_LIST>(propertyWhiteList);
    screen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(screenNodeId);
    ASSERT_NE(screen->stagingRenderParams_, nullptr);

    RSDisplayNodeConfig displayConfig;
    displayConfig.screenId = testScreenId;
    RSWindowRecordConfig recordConfig;
    recordConfig.surfaceNodeIds = { mainId };
    auto display = std::make_shared<RSLogicalDisplayRenderNode>(displayId, displayConfig, rsContext);
    display->SetDisplayMode(DisplayMode::MIRROR);
    display->SetWindowRecordConfig(recordConfig);
    screen->AddChild(display);
    // The child prepared without a staging snapshot: it is record-active but cannot provide a list.
    ASSERT_EQ(display->GetStagingRenderParams(), nullptr);
    ASSERT_TRUE(display->HasWindowRecordConfig());
    screen->lastRegisteredWhiteList_ = propertyWhiteList;
    ScreenSpecialLayerInfo::Update(SpecialLayerType::IS_WHITE_LIST, testScreenId, propertyWhiteList);
    ASSERT_FALSE(ScreenSpecialLayerInfo::QueryEnableScreen(SpecialLayerType::IS_WHITE_LIST,
        { propertyWhiteListId, INVALID_LEASH_PERSISTENTID }).empty());

    screen->UpdateRenderParams();
    auto screenParams = static_cast<RSScreenRenderParams*>(screen->stagingRenderParams_.get());
    ASSERT_NE(screenParams, nullptr);
    EXPECT_TRUE(screenParams->HasWindowRecordDisplay());
    EXPECT_TRUE(screen->lastRegisteredWhiteList_.empty());
    EXPECT_TRUE(ScreenSpecialLayerInfo::QueryEnableScreen(SpecialLayerType::IS_WHITE_LIST,
        { propertyWhiteListId, INVALID_LEASH_PERSISTENTID }).empty());
}

/**
 * @tc.name: SyncEffectiveWhiteListSessionEndsWithSameList
 * @tc.desc: Verify leaving a record session whose white list equals the property white list registers nothing
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSScreenRenderNodeTest, SyncEffectiveWhiteListSessionEndsWithSameList, TestSize.Level1)
{
    constexpr ScreenId testScreenId = 7600;
    constexpr NodeId screenNodeId = 7601;
    constexpr NodeId displayId = 7602;
    constexpr NodeId mainId = 7603;
    ScopedScreenSpecialLayerCleaner cleaner(testScreenId);
    auto rsContext = std::make_shared<RSContext>();
    auto screen = std::make_shared<RSScreenRenderNode>(screenNodeId, testScreenId, rsContext);
    screen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(true);
    screen->screenProperty_.Set<ScreenPropertyType::WHITE_LIST>(std::unordered_set<NodeId>({ mainId }));
    screen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(screenNodeId);

    RSSurfaceRenderNodeConfig mainConfig { .id = mainId, .nodeType = RSSurfaceNodeType::APP_WINDOW_NODE };
    auto mainNode = std::make_shared<RSSurfaceRenderNode>(mainConfig, rsContext);
    rsContext->GetMutableNodeMap().renderNodeMap_[ExtractPid(mainId)][mainId] = mainNode;
    RSDisplayNodeConfig displayConfig { .screenId = testScreenId };
    auto display = std::make_shared<RSLogicalDisplayRenderNode>(displayId, displayConfig, rsContext);
    display->SetDisplayMode(DisplayMode::MIRROR);
    RSWindowRecordConfig recordConfig;
    recordConfig.surfaceNodeIds = { mainId };
    display->SetWindowRecordConfig(recordConfig);
    display->InitRenderParams();
    screen->AddChild(display);

    // The record white list is registered while the session is active.
    display->UpdateRenderParams();
    screen->UpdateRenderParams();
    EXPECT_TRUE(screen->hasRegisteredRecordWhiteList_);

    // Leaving it with an identical property white list changes nothing in the registry.
    display->SetWindowRecordConfig(RSWindowRecordConfig {});
    screen->UpdateRenderParams();
    EXPECT_FALSE(screen->hasRegisteredRecordWhiteList_);
    EXPECT_EQ(ScreenSpecialLayerInfo::QueryEnableScreen(SpecialLayerType::IS_WHITE_LIST,
        { mainId, INVALID_LEASH_PERSISTENTID }), (std::unordered_set<ScreenId>{ testScreenId }));
}

/**
 * @tc.name: PublishWindowRecordRejectsMultiDisplay
 * @tc.desc: Verify publication of a multi-display record topology clears every record session through the screen entry
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSScreenRenderNodeTest, PublishWindowRecordRejectsMultiDisplay, TestSize.Level1)
{
    constexpr ScreenId testScreenId = 7500;
    constexpr NodeId screenNodeId = 7501;
    constexpr NodeId firstDisplayId = 7502;
    constexpr NodeId secondDisplayId = 7503;
    constexpr NodeId mainId = 7504;
    ScopedScreenSpecialLayerCleaner cleaner(testScreenId);
    auto rsContext = std::make_shared<RSContext>();
    auto screen = std::make_shared<RSScreenRenderNode>(screenNodeId, testScreenId, rsContext);
    screen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(true);
    screen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(screenNodeId);

    RSSurfaceRenderNodeConfig mainConfig { .id = mainId, .nodeType = RSSurfaceNodeType::APP_WINDOW_NODE };
    auto mainNode = std::make_shared<RSSurfaceRenderNode>(mainConfig, rsContext);
    mainNode->renderDrawable_ = std::make_shared<ScreenTestDrawableAdapterMock>(mainNode);
    auto& nodeMap = rsContext->GetMutableNodeMap();
    nodeMap.renderNodeMap_[ExtractPid(mainId)][mainId] = mainNode;

    RSDisplayNodeConfig displayConfig;
    displayConfig.screenId = testScreenId;
    displayConfig.displayMode = DisplayMode::MIRROR;
    RSWindowRecordConfig recordConfig;
    recordConfig.surfaceNodeIds = { mainId };
    auto firstDisplay = std::make_shared<RSLogicalDisplayRenderNode>(firstDisplayId, displayConfig, rsContext);
    auto secondDisplay = std::make_shared<RSLogicalDisplayRenderNode>(secondDisplayId, displayConfig, rsContext);
    firstDisplay->SetDisplayMode(displayConfig.displayMode);
    secondDisplay->SetDisplayMode(displayConfig.displayMode);
    firstDisplay->SetWindowRecordConfig(recordConfig);
    secondDisplay->SetWindowRecordConfig(recordConfig);
    firstDisplay->stagingRenderParams_ = std::make_unique<RSLogicalDisplayRenderParams>(firstDisplayId);
    secondDisplay->stagingRenderParams_ = std::make_unique<RSLogicalDisplayRenderParams>(secondDisplayId);
    screen->AddChild(firstDisplay);
    screen->AddChild(secondDisplay);

    auto firstParams = static_cast<RSLogicalDisplayRenderParams*>(firstDisplay->stagingRenderParams_.get());
    auto secondParams = static_cast<RSLogicalDisplayRenderParams*>(secondDisplay->stagingRenderParams_.get());

    // The screen publication rejects every record session before generating display params.
    screen->PublishMirrorSourcesFromDisplays();
    firstDisplay->UpdateRenderParams();
    secondDisplay->UpdateRenderParams();

    EXPECT_FALSE(firstDisplay->HasWindowRecordConfig());
    EXPECT_FALSE(secondDisplay->HasWindowRecordConfig());
    // Every rejected session falls back to the four-state empty+no-source MIRROR state.
    EXPECT_TRUE(firstDisplay->IsMirrorDisplay());
    EXPECT_TRUE(firstDisplay->GetMirrorSource().expired());
    EXPECT_TRUE(secondDisplay->GetMirrorSource().expired());
    EXPECT_FALSE(firstParams->IsRecordSessionActive());
    EXPECT_FALSE(secondParams->IsRecordSessionActive());
    EXPECT_TRUE(secondParams->GetRecordWhiteListIds().empty());
    EXPECT_TRUE(secondParams->GetRecordSurfaceDrawables().empty());
    EXPECT_TRUE(secondParams->GetMirrorSourceDrawable().expired());
}

/**
 * @tc.name: UpdateRenderParamsMultiDisplayKeepsPropertyWhiteList
 * @tc.desc: Verify parameter generation on a virtual screen with two record-active displays reports no record
 *           owner and leaves the white list registration to the screen property events
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSScreenRenderNodeTest, UpdateRenderParamsMultiDisplayKeepsPropertyWhiteList, TestSize.Level1)
{
    constexpr ScreenId testScreenId = 7200;
    constexpr NodeId screenNodeId = 7201;
    constexpr NodeId firstDisplayId = 7202;
    constexpr NodeId secondDisplayId = 7203;
    constexpr NodeId mainId = 7204;
    constexpr NodeId propertyWhiteListId = 7205;
    ScopedScreenSpecialLayerCleaner cleaner(testScreenId);
    auto rsContext = std::make_shared<RSContext>();
    std::unordered_set<NodeId> propertyWhiteList = { propertyWhiteListId };
    auto screen = std::make_shared<RSScreenRenderNode>(screenNodeId, testScreenId, rsContext);
    screen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(true);
    screen->screenProperty_.Set<ScreenPropertyType::WHITE_LIST>(propertyWhiteList);
    screen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(screenNodeId);
    ASSERT_NE(screen->stagingRenderParams_, nullptr);

    RSDisplayNodeConfig displayConfig;
    displayConfig.screenId = testScreenId;
    RSWindowRecordConfig recordConfig;
    recordConfig.surfaceNodeIds = { mainId };
    auto firstDisplay = std::make_shared<RSLogicalDisplayRenderNode>(firstDisplayId, displayConfig, rsContext);
    auto secondDisplay = std::make_shared<RSLogicalDisplayRenderNode>(secondDisplayId, displayConfig, rsContext);
    firstDisplay->SetDisplayMode(DisplayMode::MIRROR);
    secondDisplay->SetDisplayMode(DisplayMode::MIRROR);
    firstDisplay->SetWindowRecordConfig(recordConfig);
    secondDisplay->SetWindowRecordConfig(recordConfig);
    screen->AddChild(firstDisplay);
    screen->AddChild(secondDisplay);
    ASSERT_TRUE(firstDisplay->HasWindowRecordConfig());
    ASSERT_TRUE(secondDisplay->HasWindowRecordConfig());

    // Two displays mean no single record owner; the existing property registration stays unchanged.
    screen->lastRegisteredWhiteList_ = propertyWhiteList;
    ScreenSpecialLayerInfo::Update(SpecialLayerType::IS_WHITE_LIST, testScreenId, propertyWhiteList);
    screen->UpdateRenderParams();
    auto screenParams = static_cast<RSScreenRenderParams*>(screen->stagingRenderParams_.get());
    ASSERT_NE(screenParams, nullptr);
    EXPECT_FALSE(screenParams->HasWindowRecordDisplay());
    EXPECT_FALSE(screen->hasRegisteredRecordWhiteList_);
    EXPECT_EQ(ScreenSpecialLayerInfo::QueryEnableScreen(SpecialLayerType::IS_WHITE_LIST,
        { propertyWhiteListId, INVALID_LEASH_PERSISTENTID }), (std::unordered_set<ScreenId>{ testScreenId }));
}

/**
 * @tc.name: SetHasMirrorScreenBalancesSharedSource
 * @tc.desc: Verify the mirror destination count is balanced, shared, idempotent and rejects underflow.
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSScreenRenderNodeTest, SetHasMirrorScreenBalancesSharedSource, TestSize.Level1)
{
    constexpr NodeId paramsId = 7600;
    RSScreenRenderParams params(paramsId);
    EXPECT_FALSE(params.HasMirrorScreen());
    EXPECT_EQ(params.mirrorDstCount_, 0u);

    params.SetHasMirrorScreen(true);
    EXPECT_EQ(params.mirrorDstCount_, 1u);
    EXPECT_TRUE(params.HasMirrorScreen());
    EXPECT_TRUE(params.NeedSync());

    params.SetNeedSync(false);
    params.SetHasMirrorScreen(true);
    EXPECT_EQ(params.mirrorDstCount_, 2u);
    EXPECT_FALSE(params.NeedSync());
    EXPECT_TRUE(params.HasMirrorScreen());

    params.SetHasMirrorScreen(false);
    EXPECT_EQ(params.mirrorDstCount_, 1u);
    EXPECT_TRUE(params.HasMirrorScreen());
    EXPECT_FALSE(params.NeedSync());

    params.SetHasMirrorScreen(false);
    EXPECT_EQ(params.mirrorDstCount_, 0u);
    EXPECT_FALSE(params.HasMirrorScreen());
    EXPECT_TRUE(params.NeedSync());

    params.SetNeedSync(false);
    params.SetHasMirrorScreen(false);
    EXPECT_EQ(params.mirrorDstCount_, 0u);
    EXPECT_FALSE(params.HasMirrorScreen());
    EXPECT_FALSE(params.NeedSync());
}

/**
 * @tc.name: ScreenMirrorSourceSharingBalancesCountAndTeardown
 * @tc.desc: Background destruction of a screen node performs no shared-source accounting; only the
 * explicit main-thread release decrements the source.
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSScreenRenderNodeTest, ScreenMirrorSourceSharingBalancesCountAndTeardown, TestSize.Level1)
{
    constexpr NodeId sourceNodeId = 7611;
    auto rsContext = std::make_shared<RSContext>();
    auto sourceScreen = std::make_shared<RSScreenRenderNode>(sourceNodeId, 7610, rsContext);
    sourceScreen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(sourceNodeId);
    auto sourceParams = static_cast<RSScreenRenderParams*>(sourceScreen->stagingRenderParams_.get());
    ASSERT_NE(sourceParams, nullptr);

    auto survivingOutput = std::make_shared<RSScreenRenderNode>(7616, 7617, rsContext);
    survivingOutput->SetIsMirrorScreen(true);
    survivingOutput->SetMirrorSource(sourceScreen);
    {
        auto destroyedOutput = std::make_shared<RSScreenRenderNode>(7614, 7615, rsContext);
        destroyedOutput->SetIsMirrorScreen(true);
        destroyedOutput->SetMirrorSource(sourceScreen);
        // RSMainThread::DestroyScreenNode() releases on the main thread before unregistering.
        destroyedOutput->ResetMirrorSource();
    }
    // Destruction on the GC thread must not touch the shared source accounting.
    EXPECT_EQ(sourceParams->mirrorDstCount_, 1u);
    EXPECT_TRUE(sourceParams->HasMirrorScreen());

    // RSMainThread::DestroyScreenNode() releases on the main thread before unregistering.
    survivingOutput->ResetMirrorSource();
    EXPECT_EQ(sourceParams->mirrorDstCount_, 0u);
    EXPECT_FALSE(sourceParams->HasMirrorScreen());
}

/**
 * @tc.name: PublishWindowRecordSourceSwitchReleasesOldScreenSource
 * @tc.desc: Switching the record anchor moves both layers together and releases the old screen
 * source exactly once; a repeated frame stays idempotent.
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSScreenRenderNodeTest, PublishWindowRecordSourceSwitchReleasesOldScreenSource, TestSize.Level1)
{
    constexpr ScreenId outputScreenId = 7660;
    constexpr NodeId outputScreenNodeId = 7661;
    constexpr ScreenId firstSourceScreenId = 7662;
    constexpr NodeId firstSourceScreenNodeId = 7663;
    constexpr NodeId displayId = 7664;
    constexpr NodeId firstAnchorDisplayId = 7665;
    constexpr NodeId firstMainId = 7666;
    auto rsContext = std::make_shared<RSContext>();
    auto outputScreen = std::make_shared<RSScreenRenderNode>(outputScreenNodeId, outputScreenId, rsContext);
    outputScreen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(true);
    outputScreen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(outputScreenNodeId);
    auto firstSourceScreen =
        std::make_shared<RSScreenRenderNode>(firstSourceScreenNodeId, firstSourceScreenId, rsContext);
    firstSourceScreen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(firstSourceScreenNodeId);
    auto firstSourceParams = static_cast<RSScreenRenderParams*>(firstSourceScreen->stagingRenderParams_.get());
    ASSERT_NE(firstSourceParams, nullptr);
    auto firstAnchor = CreateRecordAnchorOnScreen(
        rsContext, firstSourceScreen, firstAnchorDisplayId, firstMainId);

    RSDisplayNodeConfig outputConfig;
    outputConfig.screenId = outputScreenId;
    outputConfig.displayMode = DisplayMode::MIRROR;
    auto display = std::make_shared<RSLogicalDisplayRenderNode>(displayId, outputConfig, rsContext);
    display->SetDisplayMode(DisplayMode::MIRROR);
    RSWindowRecordConfig recordConfig;
    recordConfig.surfaceNodeIds = { firstMainId };
    display->SetWindowRecordConfig(recordConfig);
    outputScreen->AddChild(display);
    outputScreen->ApplyModifiers();

    constexpr ScreenId secondSourceScreenId = 7667;
    constexpr NodeId secondSourceScreenNodeId = 7668;
    constexpr NodeId secondAnchorDisplayId = 7669;
    constexpr NodeId secondMainId = 7670;
    auto secondSourceScreen =
        std::make_shared<RSScreenRenderNode>(secondSourceScreenNodeId, secondSourceScreenId, rsContext);
    secondSourceScreen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(secondSourceScreenNodeId);
    auto secondSourceParams = static_cast<RSScreenRenderParams*>(secondSourceScreen->stagingRenderParams_.get());
    ASSERT_NE(secondSourceParams, nullptr);
    auto secondAnchor = CreateRecordAnchorOnScreen(
        rsContext, secondSourceScreen, secondAnchorDisplayId, secondMainId);

    outputScreen->PublishMirrorSourcesFromDisplays();
    EXPECT_EQ(display->GetMirrorSource().lock(), firstAnchor);
    ASSERT_EQ(outputScreen->GetMirrorSource().lock(), firstSourceScreen);
    ASSERT_EQ(firstSourceParams->mirrorDstCount_, 1u);

    recordConfig.surfaceNodeIds = { secondMainId };
    display->SetWindowRecordConfig(recordConfig);
    outputScreen->PublishMirrorSourcesFromDisplays();
    EXPECT_EQ(display->GetMirrorSource().lock(), secondAnchor);
    EXPECT_EQ(outputScreen->GetMirrorSource().lock(), secondSourceScreen);
    EXPECT_EQ(firstSourceParams->mirrorDstCount_, 0u);
    EXPECT_EQ(secondSourceParams->mirrorDstCount_, 1u);

    // Same-source frame: both identities and counts stay stable.
    outputScreen->PublishMirrorSourcesFromDisplays();
    EXPECT_EQ(outputScreen->GetMirrorSource().lock(), secondSourceScreen);
    EXPECT_EQ(firstSourceParams->mirrorDstCount_, 0u);
    EXPECT_EQ(secondSourceParams->mirrorDstCount_, 1u);
}

/**
 * @tc.name: PublishMirrorSourcesFromDisplays
 * @tc.desc: The screen entry selects the record source and publishes the ordinary screen relation
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSScreenRenderNodeTest, PublishMirrorSourcesFromDisplays, TestSize.Level1)
{
    constexpr ScreenId outputScreenId = 7700;
    constexpr NodeId outputScreenNodeId = 7701;
    constexpr ScreenId sourceScreenId = 7702;
    constexpr NodeId sourceScreenNodeId = 7703;
    constexpr NodeId displayId = 7704;
    constexpr NodeId anchorDisplayId = 7705;
    constexpr NodeId mainId = 7706;
    constexpr NodeId childId = 7707;
    auto rsContext = std::make_shared<RSContext>();
    auto outputScreen = std::make_shared<RSScreenRenderNode>(outputScreenNodeId, outputScreenId, rsContext);
    outputScreen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(true);
    auto sourceScreen = std::make_shared<RSScreenRenderNode>(sourceScreenNodeId, sourceScreenId, rsContext);
    sourceScreen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(sourceScreenNodeId);
    auto sourceParams = static_cast<RSScreenRenderParams*>(sourceScreen->stagingRenderParams_.get());
    ASSERT_NE(sourceParams, nullptr);
    auto anchorDisplay = CreateRecordAnchorOnScreen(rsContext, sourceScreen, anchorDisplayId, mainId);
    RSSurfaceRenderNodeConfig childConfig { .id = childId, .nodeType = RSSurfaceNodeType::LEASH_WINDOW_NODE };
    auto childNode = std::make_shared<RSSurfaceRenderNode>(childConfig, rsContext);
    childNode->isOnTheTree_ = true;
    anchorDisplay->AddChild(childNode);
    rsContext->GetMutableNodeMap().renderNodeMap_[ExtractPid(childId)][childId] = childNode;

    RSDisplayNodeConfig outputConfig;
    outputConfig.screenId = outputScreenId;
    outputConfig.displayMode = DisplayMode::MIRROR;
    auto display = std::make_shared<RSLogicalDisplayRenderNode>(displayId, outputConfig, rsContext);
    display->SetDisplayMode(DisplayMode::MIRROR);
    RSWindowRecordConfig recordConfig;
    recordConfig.surfaceNodeIds = { childId, mainId };
    display->SetWindowRecordConfig(recordConfig);
    outputScreen->AddChild(display);

    outputScreen->PublishMirrorSourcesFromDisplays();

    EXPECT_EQ(display->GetMirrorSource().lock(), anchorDisplay);
    EXPECT_TRUE(display->HasWindowRecordConfig());
    EXPECT_TRUE(outputScreen->IsMirrorScreen());
    EXPECT_EQ(outputScreen->GetMirrorSource().lock(), sourceScreen);
    EXPECT_EQ(sourceParams->mirrorDstCount_, 1u);

    // Re-publishing the same source in the same frame is idempotent: no extra destination is counted.
    outputScreen->PublishMirrorSourcesFromDisplays();
    EXPECT_EQ(outputScreen->GetMirrorSource().lock(), sourceScreen);
    EXPECT_EQ(sourceParams->mirrorDstCount_, 1u);
}

/**
 * @tc.name: PublishMirrorSourcesFromDisplaysEmptyVirtualClearsRelation
 * @tc.desc: An empty virtual screen cannot own a source, so publication clears a relation left by a detached display.
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSScreenRenderNodeTest, PublishMirrorSourcesFromDisplaysEmptyVirtualClearsRelation, TestSize.Level1)
{
    constexpr NodeId outputScreenNodeId = 7710;
    constexpr ScreenId outputScreenId = 7711;
    constexpr NodeId sourceScreenNodeId = 7712;
    constexpr ScreenId sourceScreenId = 7713;
    auto rsContext = std::make_shared<RSContext>();
    auto outputScreen = std::make_shared<RSScreenRenderNode>(outputScreenNodeId, outputScreenId, rsContext);
    outputScreen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(true);
    auto sourceScreen = std::make_shared<RSScreenRenderNode>(sourceScreenNodeId, sourceScreenId, rsContext);
    sourceScreen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(sourceScreenNodeId);
    auto sourceParams = static_cast<RSScreenRenderParams*>(sourceScreen->stagingRenderParams_.get());
    ASSERT_NE(sourceParams, nullptr);
    outputScreen->SetIsMirrorScreen(true);
    outputScreen->SetMirrorSource(sourceScreen);
    ASSERT_EQ(outputScreen->GetMirrorSource().lock(), sourceScreen);
    ASSERT_EQ(sourceParams->mirrorDstCount_, 1u);
    ASSERT_EQ(outputScreen->GetChildrenCount(), 0u);

    outputScreen->PublishMirrorSourcesFromDisplays();

    EXPECT_TRUE(outputScreen->GetMirrorSource().expired());
    EXPECT_FALSE(outputScreen->IsMirrorScreen());
    EXPECT_EQ(sourceParams->mirrorDstCount_, 0u);
}

/**
 * @tc.name: PublishMirrorSourcesFromDisplaysExpiredOnlyChildKeepsRelation
 * @tc.desc: A virtual screen with one expired weak display child is not empty: publication must keep the relation.
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSScreenRenderNodeTest, PublishMirrorSourcesFromDisplaysExpiredOnlyChildKeepsRelation, TestSize.Level1)
{
    constexpr NodeId outputScreenNodeId = 7720;
    constexpr ScreenId outputScreenId = 7721;
    constexpr NodeId sourceScreenNodeId = 7722;
    constexpr ScreenId sourceScreenId = 7723;
    constexpr NodeId expiredDisplayId = 7724;
    auto rsContext = std::make_shared<RSContext>();
    auto outputScreen = std::make_shared<RSScreenRenderNode>(outputScreenNodeId, outputScreenId, rsContext);
    outputScreen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(true);
    auto sourceScreen = std::make_shared<RSScreenRenderNode>(sourceScreenNodeId, sourceScreenId, rsContext);
    sourceScreen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(sourceScreenNodeId);
    auto sourceParams = static_cast<RSScreenRenderParams*>(sourceScreen->stagingRenderParams_.get());
    ASSERT_NE(sourceParams, nullptr);

    // An expired weak child stays in children_: it must skip publication but must not count as an empty screen.
    RSDisplayNodeConfig displayConfig;
    displayConfig.screenId = outputScreenId;
    auto expiredDisplay = std::make_shared<RSLogicalDisplayRenderNode>(expiredDisplayId, displayConfig, rsContext);
    outputScreen->children_.emplace_back(expiredDisplay);
    expiredDisplay.reset();
    ASSERT_EQ(outputScreen->GetChildrenCount(), 1u);
    ASSERT_EQ(outputScreen->GetFirstChild(), nullptr);
    ASSERT_TRUE(outputScreen->children_.front().expired());

    outputScreen->SetIsMirrorScreen(true);
    outputScreen->SetMirrorSource(sourceScreen);
    ASSERT_EQ(outputScreen->GetMirrorSource().lock(), sourceScreen);
    ASSERT_EQ(sourceParams->mirrorDstCount_, 1u);

    outputScreen->PublishMirrorSourcesFromDisplays();

    EXPECT_EQ(outputScreen->GetMirrorSource().lock(), sourceScreen);
    EXPECT_TRUE(outputScreen->IsMirrorScreen());
    EXPECT_EQ(sourceParams->mirrorDstCount_, 1u);
}

/**
 * @tc.name: DisplayMirrorSourceSyncsScreenRelation
 * @tc.desc: An inactive single-display virtual MIRROR output publishes the display's explicit DMS source
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSScreenRenderNodeTest, DisplayMirrorSourceSyncsScreenRelation, TestSize.Level1)
{
    constexpr ScreenId outputScreenId = 7680;
    constexpr NodeId outputScreenNodeId = 7681;
    constexpr ScreenId dmsScreenId = 7682;
    constexpr NodeId dmsScreenNodeId = 7683;
    constexpr NodeId displayId = 7684;
    constexpr NodeId dmsDisplayId = 7685;
    auto rsContext = std::make_shared<RSContext>();
    auto outputScreen = std::make_shared<RSScreenRenderNode>(outputScreenNodeId, outputScreenId, rsContext);
    outputScreen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(true);
    outputScreen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(outputScreenNodeId);
    auto dmsScreen = std::make_shared<RSScreenRenderNode>(dmsScreenNodeId, dmsScreenId, rsContext);
    dmsScreen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(dmsScreenNodeId);
    auto dmsParams = static_cast<RSScreenRenderParams*>(dmsScreen->stagingRenderParams_.get());
    ASSERT_NE(dmsParams, nullptr);

    RSDisplayNodeConfig displayConfig;
    displayConfig.screenId = outputScreenId;
    displayConfig.displayMode = DisplayMode::MIRROR;
    auto display = std::make_shared<RSLogicalDisplayRenderNode>(displayId, displayConfig, rsContext);
    RSDisplayNodeConfig dmsDisplayConfig;
    dmsDisplayConfig.screenId = dmsScreenId;
    dmsDisplayConfig.displayMode = DisplayMode::MIRROR;
    auto dmsDisplay = std::make_shared<RSLogicalDisplayRenderNode>(dmsDisplayId, dmsDisplayConfig, rsContext);
    dmsScreen->AddChild(dmsDisplay);
    display->SetDisplayMode(DisplayMode::MIRROR);
    display->SetMirrorSource(dmsDisplay);
    outputScreen->AddChild(display);
    outputScreen->ApplyModifiers();

    // No active record session: the screen entry publishes the single display's explicit DMS source.
    outputScreen->PublishMirrorSourcesFromDisplays();
    EXPECT_FALSE(display->HasWindowRecordConfig());
    EXPECT_TRUE(outputScreen->IsMirrorScreen());
    EXPECT_EQ(outputScreen->GetMirrorSource().lock(), dmsScreen);
    EXPECT_EQ(dmsParams->mirrorDstCount_, 1u);

    // A source display without a parent screen cannot keep a source: the output relation is cleared and
    // the previous destination is released.
    constexpr NodeId parentlessDisplayId = 7686;
    RSDisplayNodeConfig parentlessConfig;
    parentlessConfig.screenId = outputScreenId;
    auto parentlessDisplay = std::make_shared<RSLogicalDisplayRenderNode>(parentlessDisplayId, parentlessConfig,
        rsContext);
    outputScreen->PublishMirrorSourceFromDisplay(parentlessDisplay);
    EXPECT_FALSE(outputScreen->IsMirrorScreen());
    EXPECT_TRUE(outputScreen->GetMirrorSource().expired());
    EXPECT_EQ(dmsParams->mirrorDstCount_, 0u);
}

/**
 * @tc.name: UpdateRenderParamsPhysicalScreenIgnoresRecordChild
 * @tc.desc: Verify a physical screen ignores an active record child and keeps the property white list.
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSScreenRenderNodeTest, UpdateRenderParamsPhysicalScreenIgnoresRecordChild, TestSize.Level1)
{
    constexpr ScreenId testScreenId = 7300;
    constexpr NodeId screenNodeId = 7301;
    constexpr NodeId displayId = 7302;
    constexpr NodeId mainId = 7303;
    constexpr NodeId propertyWhiteListId = 7304;
    ScopedScreenSpecialLayerCleaner cleaner(testScreenId);
    auto rsContext = std::make_shared<RSContext>();
    std::unordered_set<NodeId> propertyWhiteList = { propertyWhiteListId };
    auto screen = std::make_shared<RSScreenRenderNode>(screenNodeId, testScreenId, rsContext);
    screen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(false);
    screen->screenProperty_.Set<ScreenPropertyType::WHITE_LIST>(propertyWhiteList);
    screen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(screenNodeId);

    RSSurfaceRenderNodeConfig mainConfig { .id = mainId, .nodeType = RSSurfaceNodeType::APP_WINDOW_NODE };
    auto mainNode = std::make_shared<RSSurfaceRenderNode>(mainConfig, rsContext);
    mainNode->renderDrawable_ = std::make_shared<ScreenTestDrawableAdapterMock>(mainNode);
    auto& nodeMap = rsContext->GetMutableNodeMap();
    nodeMap.renderNodeMap_[ExtractPid(mainId)][mainId] = mainNode;

    RSDisplayNodeConfig displayConfig;
    displayConfig.screenId = testScreenId;
    RSWindowRecordConfig recordConfig;
    recordConfig.surfaceNodeIds = { mainId };
    auto display = std::make_shared<RSLogicalDisplayRenderNode>(displayId, displayConfig, rsContext);
    display->SetDisplayMode(DisplayMode::MIRROR);
    display->SetWindowRecordConfig(recordConfig);
    screen->AddChild(display);

    screen->UpdateRenderParams();
    auto screenParams = static_cast<RSScreenRenderParams*>(screen->stagingRenderParams_.get());
    ASSERT_NE(screenParams, nullptr);
    EXPECT_FALSE(screenParams->HasWindowRecordDisplay());
    EXPECT_FALSE(screen->hasRegisteredRecordWhiteList_);
}

/**
 * @tc.name: UpdateRenderParamsNonMirrorRecordChildIgnored
 * @tc.desc: Verify a configured record display is not selected after its mode changes from MIRROR
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSScreenRenderNodeTest, UpdateRenderParamsNonMirrorRecordChildIgnored, TestSize.Level1)
{
    constexpr ScreenId testScreenId = 7400;
    constexpr NodeId screenNodeId = 7401;
    constexpr NodeId displayId = 7402;
    constexpr NodeId mainId = 7403;
    auto rsContext = std::make_shared<RSContext>();
    auto screen = std::make_shared<RSScreenRenderNode>(screenNodeId, testScreenId, rsContext);
    screen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(true);
    screen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(screenNodeId);

    RSDisplayNodeConfig displayConfig;
    displayConfig.screenId = testScreenId;
    displayConfig.displayMode = DisplayMode::EXPAND;
    auto display = std::make_shared<RSLogicalDisplayRenderNode>(displayId, displayConfig, rsContext);
    display->SetWindowRecordConfig({ .surfaceNodeIds = { mainId } });
    screen->AddChild(display);

    screen->UpdateRenderParams();
    auto screenParams = static_cast<RSScreenRenderParams*>(screen->stagingRenderParams_.get());
    ASSERT_NE(screenParams, nullptr);
    EXPECT_FALSE(screenParams->HasWindowRecordDisplay());
    EXPECT_FALSE(screen->hasRegisteredRecordWhiteList_);
}

/**
 * @tc.name: PublishMirrorSourcesFromDisplaysOnPhysicalEmptyScreenKeepsRelation
 * @tc.desc: Verify an empty physical screen does not clear its existing mirror relation
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSScreenRenderNodeTest, PublishMirrorSourcesFromDisplaysOnPhysicalEmptyScreenKeepsRelation, TestSize.Level1)
{
    constexpr ScreenId testScreenId = 7404;
    constexpr NodeId screenNodeId = 7405;
    constexpr ScreenId sourceScreenId = 7406;
    constexpr NodeId sourceScreenNodeId = 7407;
    auto rsContext = std::make_shared<RSContext>();
    auto screen = std::make_shared<RSScreenRenderNode>(screenNodeId, testScreenId, rsContext);
    screen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(false);
    auto sourceScreen = std::make_shared<RSScreenRenderNode>(sourceScreenNodeId, sourceScreenId, rsContext);
    sourceScreen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(sourceScreenNodeId);
    auto sourceParams = static_cast<RSScreenRenderParams*>(sourceScreen->stagingRenderParams_.get());
    screen->SetIsMirrorScreen(true);
    screen->SetMirrorSource(sourceScreen);

    screen->PublishMirrorSourcesFromDisplays();
    EXPECT_TRUE(screen->IsMirrorScreen());
    EXPECT_EQ(screen->GetMirrorSource().lock(), sourceScreen);
    EXPECT_EQ(sourceParams->mirrorDstCount_, 1u);
}

/**
 * @tc.name: ScaleSyncDirtyManagerForRogNotDeviceGpu
 * @tc.desc: test ScaleSyncDirtyManagerForRogIfNeed skips scaling when sampling mode is not DEVICE_GPU
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSScreenRenderNodeTest, ScaleSyncDirtyManagerForRogNotDeviceGpu, TestSize.Level2)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(node, nullptr);
    SetupRogScreenProperty(node, ScreenSamplingMode::OFFSCREEN, ROG_TEST_PHY_WIDTH, ROG_TEST_PHY_HEIGHT);
    auto syncDirtyManager = std::make_shared<RSDirtyRegionManager>();
    syncDirtyManager->SetCurrentFrameDirtyRect(ROG_DIRTY_RECT);

    node->ScaleSyncDirtyManagerForRogIfNeed(syncDirtyManager);
    ASSERT_EQ(syncDirtyManager->GetCurrentFrameDirtyRegion(), ROG_DIRTY_RECT);
}

/**
 * @tc.name: ScaleSyncDirtyManagerForRogInvalidWidthRatio
 * @tc.desc: test ScaleSyncDirtyManagerForRogIfNeed skips scaling when rog width ratio is invalid
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSScreenRenderNodeTest, ScaleSyncDirtyManagerForRogInvalidWidthRatio, TestSize.Level2)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(node, nullptr);
    // phyWidth is zero so width ratio is zero, which is invalid
    SetupRogScreenProperty(node, ScreenSamplingMode::DEVICE_GPU, 0u, ROG_TEST_PHY_HEIGHT);
    auto syncDirtyManager = std::make_shared<RSDirtyRegionManager>();
    syncDirtyManager->SetCurrentFrameDirtyRect(ROG_DIRTY_RECT);

    node->ScaleSyncDirtyManagerForRogIfNeed(syncDirtyManager);
    ASSERT_EQ(syncDirtyManager->GetCurrentFrameDirtyRegion(), ROG_DIRTY_RECT);
}

/**
 * @tc.name: ScaleSyncDirtyManagerForRogInvalidHeightRatio
 * @tc.desc: test ScaleSyncDirtyManagerForRogIfNeed skips scaling when rog height ratio is invalid
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSScreenRenderNodeTest, ScaleSyncDirtyManagerForRogInvalidHeightRatio, TestSize.Level2)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(node, nullptr);
    // phyHeight is zero so height ratio is zero, which is invalid
    SetupRogScreenProperty(node, ScreenSamplingMode::DEVICE_GPU, ROG_TEST_PHY_WIDTH, 0u);
    auto syncDirtyManager = std::make_shared<RSDirtyRegionManager>();
    syncDirtyManager->SetCurrentFrameDirtyRect(ROG_DIRTY_RECT);

    node->ScaleSyncDirtyManagerForRogIfNeed(syncDirtyManager);
    ASSERT_EQ(syncDirtyManager->GetCurrentFrameDirtyRegion(), ROG_DIRTY_RECT);
}

/**
 * @tc.name: ScaleSyncDirtyManagerForRogEmptyActiveRect
 * @tc.desc: test ScaleSyncDirtyManagerForRogIfNeed while active rect is empty
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSScreenRenderNodeTest, ScaleSyncDirtyManagerForRogEmptyActiveRect, TestSize.Level2)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(node, nullptr);
    SetupRogScreenProperty(node, ScreenSamplingMode::DEVICE_GPU, ROG_TEST_PHY_WIDTH, ROG_TEST_PHY_HEIGHT);

    auto syncDirtyManager = std::make_shared<RSDirtyRegionManager>();
    syncDirtyManager->SetCurrentFrameDirtyRect(ROG_DIRTY_RECT);
    node->ScaleSyncDirtyManagerForRogIfNeed(syncDirtyManager);

    RectI expectedDirty(ROG_DIRTY_RECT.left_ * ROG_TEST_RATIO, ROG_DIRTY_RECT.top_ * ROG_TEST_RATIO,
        ROG_DIRTY_RECT.width_ * ROG_TEST_RATIO, ROG_DIRTY_RECT.height_ * ROG_TEST_RATIO);
    ASSERT_EQ(syncDirtyManager->GetCurrentFrameDirtyRegion(), expectedDirty);
}

/**
 * @tc.name: ScaleSyncDirtyManagerForRogWithActiveRect
 * @tc.desc: test ScaleSyncDirtyManagerForRogIfNeed scales dirty, surface size and active rect together
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSScreenRenderNodeTest, ScaleSyncDirtyManagerForRogWithActiveRect, TestSize.Level2)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    ASSERT_NE(node, nullptr);
    RectI activeRect(0, 0, static_cast<int32_t>(ROG_TEST_WIDTH), static_cast<int32_t>(ROG_TEST_HEIGHT));
    SetupRogScreenProperty(node, ScreenSamplingMode::DEVICE_GPU, ROG_TEST_PHY_WIDTH, ROG_TEST_PHY_HEIGHT, activeRect);

    auto syncDirtyManager = std::make_shared<RSDirtyRegionManager>();
    syncDirtyManager->SetCurrentFrameDirtyRect(ROG_DIRTY_RECT);
    node->ScaleSyncDirtyManagerForRogIfNeed(syncDirtyManager);

    RectI expectedDirty(ROG_DIRTY_RECT.left_ * ROG_TEST_RATIO, ROG_DIRTY_RECT.top_ * ROG_TEST_RATIO,
        ROG_DIRTY_RECT.width_ * ROG_TEST_RATIO, ROG_DIRTY_RECT.height_ * ROG_TEST_RATIO);
    EXPECT_EQ(syncDirtyManager->GetCurrentFrameDirtyRegion(), expectedDirty);
}

/**
 * @tc.name: ScaleSyncDirtyManagerForRogNullDirtyManager
 * @tc.desc: test ScaleSyncDirtyManagerForRogIfNeed returns safely when syncDirtyManager is nullptr
 * @tc.type: FUNC
 * @tc.require: issue25993
 */
HWTEST_F(RSScreenRenderNodeTest, ScaleSyncDirtyManagerForRogNullDirtyManager, TestSize.Level2)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    node->ScaleSyncDirtyManagerForRogIfNeed(nullptr);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateSpecialLayerInfoTest001
 * @tc.desc: test UpdateSpecialLayerInfo with no children
 * @tc.type: FUNC
 * @tc.require: issue26721
 */
HWTEST_F(RSScreenRenderNodeTest, UpdateSpecialLayerInfoTest001, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    node->InitRenderParams();
    node->UpdateSpecialLayerInfo();
    EXPECT_FALSE(node->GetHasPrivacyLayer());
}

/**
 * @tc.name: UpdateSpecialLayerInfoTest002
 * @tc.desc: test UpdateSpecialLayerInfo with null child
 * @tc.type: FUNC
 * @tc.require: issue26721
 */
HWTEST_F(RSScreenRenderNodeTest, UpdateSpecialLayerInfoTest002, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    node->InitRenderParams();
    std::shared_ptr<RSBaseRenderNode> nullChild;
    node->AddChild(nullChild);
    node->UpdateSpecialLayerInfo();
    EXPECT_FALSE(node->GetHasPrivacyLayer());
}

/**
 * @tc.name: UpdateSpecialLayerInfoTest003
 * @tc.desc: test UpdateSpecialLayerInfo with non-displayNode child
 * @tc.type: FUNC
 * @tc.require: issue26721
 */
HWTEST_F(RSScreenRenderNodeTest, UpdateSpecialLayerInfoTest003, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    node->InitRenderParams();
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(id + 1, context);
    node->AddChild(surfaceNode);
    node->GenerateFullChildrenList();
    node->UpdateSpecialLayerInfo();
    EXPECT_FALSE(node->GetHasPrivacyLayer());
}

/**
 * @tc.name: UpdateSpecialLayerInfoTest004
 * @tc.desc: test UpdateSpecialLayerInfo with displayNode but no SECURITY flag
 * @tc.type: FUNC
 * @tc.require: issue26721
 */
HWTEST_F(RSScreenRenderNodeTest, UpdateSpecialLayerInfoTest004, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    node->InitRenderParams();
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(id + 1, config);
    node->AddChild(displayNode);
    node->GenerateFullChildrenList();
    node->UpdateSpecialLayerInfo();
    EXPECT_FALSE(node->GetHasPrivacyLayer());
}

/**
 * @tc.name: UpdateSpecialLayerInfoTest005
 * @tc.desc: test UpdateSpecialLayerInfo with displayNode that has HAS_SECURITY flag
 * @tc.type: FUNC
 * @tc.require: issue26721
 */
HWTEST_F(RSScreenRenderNodeTest, UpdateSpecialLayerInfoTest005, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    node->InitRenderParams();
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(id + 1, config);
    displayNode->GetMultableSpecialLayerMgr().Set(SpecialLayerType::HAS_SECURITY, true);
    node->AddChild(displayNode);
    node->GenerateFullChildrenList();
    node->UpdateSpecialLayerInfo();
    EXPECT_TRUE(node->GetHasPrivacyLayer());
}

/**
 * @tc.name: SetHasPrivacyLayerTest001
 * @tc.desc: test SetHasPrivacyLayer and GetHasPrivacyLayer
 * @tc.type: FUNC
 * @tc.require: issue26721
 */
HWTEST_F(RSScreenRenderNodeTest, SetHasPrivacyLayerTest001, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    EXPECT_FALSE(node->GetHasPrivacyLayer());
    node->SetHasPrivacyLayer(true);
    EXPECT_TRUE(node->GetHasPrivacyLayer());
    node->SetHasPrivacyLayer(false);
    EXPECT_FALSE(node->GetHasPrivacyLayer());
}

/**
 * @tc.name: UpdateScreenRenderParamsTest001
 * @tc.desc: test UpdateScreenRenderParams syncs hasPrivacyLayer_ to screenParams
 * @tc.type: FUNC
 * @tc.require: issue26721
 */
HWTEST_F(RSScreenRenderNodeTest, UpdateScreenRenderParamsTest001, TestSize.Level1)
{
    auto node = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    node->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(node->GetId());
    ASSERT_NE(node->stagingRenderParams_, nullptr);
    node->SetHasPrivacyLayer(true);
    node->UpdateScreenRenderParams();
    auto screenParams = static_cast<RSScreenRenderParams*>(node->stagingRenderParams_.get());
    ASSERT_NE(screenParams, nullptr);
    EXPECT_TRUE(screenParams->GetHasPrivacyLayer());
}
} // namespace OHOS::Rosen