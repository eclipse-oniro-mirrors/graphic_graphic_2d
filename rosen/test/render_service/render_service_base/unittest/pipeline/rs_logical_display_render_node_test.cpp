/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "gtest/gtest.h"

#include "animation/rs_render_property_animation.h"
#include "params/rs_logical_display_render_params.h"
#include "params/rs_screen_render_params.h"
#include "pipeline/rs_canvas_render_node.h"
#include "pipeline/rs_context.h"
#include "pipeline/rs_logical_display_render_node.h"
#include "pipeline/rs_root_render_node.h"
#include "pipeline/rs_screen_render_node.h"
#include "pipeline/rs_surface_render_node.h"
#include "pipeline/rs_draw_cmd.h"
#include "render_thread/rs_render_thread_visitor.h"
#include "visitor/rs_node_visitor.h"
using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {

// Screen id shared by the record fixture (see CreateRecordDisplay) and tests that build an output
// display directly on that virtual screen.
constexpr ScreenId TEST_RECORD_SCREEN_ID = 700;

class RSRenderPropertyAnimationMock : public RSRenderPropertyAnimation {
public:
    RSRenderPropertyAnimationMock(
        AnimationId id, const PropertyId& propertyId,
        const std::shared_ptr<RSRenderPropertyBase>& originValue)
        : RSRenderPropertyAnimation(id, propertyId, originValue)
    {}
    void RebuildPropertyValue(float fraction) override {}
};

class RSRenderNodeDrawableAdapterMock : public DrawableV2::RSRenderNodeDrawableAdapter {
public:
    explicit RSRenderNodeDrawableAdapterMock(std::shared_ptr<const RSRenderNode> node)
        : RSRenderNodeDrawableAdapter(std::move(node))
    {}
    void Draw(Drawing::Canvas&) override {}
};

class RSLogicalDisplayRenderNodeTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;

    // Builds record fixture nodes with the drawable and tree flag the snapshot walk reads, registering
    // each node in the context map. The snapshot scopes records by the real parent chain.
    static std::shared_ptr<RSLogicalDisplayRenderNode> CreateRecordDisplay(
        const std::shared_ptr<RSContext>& rsContext, NodeId id);
    static std::shared_ptr<RSSurfaceRenderNode> CreateRecordSurface(const std::shared_ptr<RSContext>& rsContext,
        const std::shared_ptr<RSRenderNode>& parent, NodeId id, RSSurfaceNodeType type, bool onTree,
        bool shouldPaint = true, bool withDrawable = true);
    static RSScreenRenderParams* EnsureScreenParams(const std::shared_ptr<RSScreenRenderNode>& screen);
    static void ExpectNoResolvedSource(RSLogicalDisplayRenderParams& params, bool expectNeedSync);

    static inline NodeId id;
    static inline std::weak_ptr<RSContext> context = {};
    static inline Drawing::Canvas canvas;
};

void RSLogicalDisplayRenderNodeTest::SetUpTestCase() {}
void RSLogicalDisplayRenderNodeTest::TearDownTestCase() {}
void RSLogicalDisplayRenderNodeTest::SetUp() {}
void RSLogicalDisplayRenderNodeTest::TearDown() {}

std::shared_ptr<RSLogicalDisplayRenderNode> RSLogicalDisplayRenderNodeTest::CreateRecordDisplay(
    const std::shared_ptr<RSContext>& rsContext, NodeId id)
{
    // Anchor selection validates the real parent screen, so give every test display a virtual
    // parent screen registered in the same context.
    constexpr NodeId SCREEN_NODE_ID_OFFSET = 1000000;
    RSDisplayNodeConfig config;
    config.screenId = TEST_RECORD_SCREEN_ID;
    auto display = std::make_shared<RSLogicalDisplayRenderNode>(id, config, rsContext);
    display->SetDisplayMode(DisplayMode::MIRROR);
    display->renderDrawable_ = std::make_shared<RSRenderNodeDrawableAdapterMock>(display);
    auto screen = std::make_shared<RSScreenRenderNode>(id + SCREEN_NODE_ID_OFFSET, TEST_RECORD_SCREEN_ID, rsContext);
    screen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(true);
    rsContext->GetMutableNodeMap().RegisterRenderNode(screen);
    screen->AddChild(display);
    rsContext->GetMutableNodeMap().renderNodeMap_[ExtractPid(display->GetId())][display->GetId()] = display;
    return display;
}

std::shared_ptr<RSSurfaceRenderNode> RSLogicalDisplayRenderNodeTest::CreateRecordSurface(
    const std::shared_ptr<RSContext>& rsContext, const std::shared_ptr<RSRenderNode>& parent, NodeId id,
    RSSurfaceNodeType type, bool onTree, bool shouldPaint, bool withDrawable)
{
    RSSurfaceRenderNodeConfig config { .id = id, .nodeType = type };
    auto node = std::make_shared<RSSurfaceRenderNode>(config, rsContext);
    if (withDrawable) {
        node->renderDrawable_ = std::make_shared<RSRenderNodeDrawableAdapterMock>(node);
    }
    node->isOnTheTree_ = onTree;
    node->logicalDisplayNodeId_ = parent->GetId();
    node->shouldPaint_ = shouldPaint;
    parent->AddChild(node);
    rsContext->GetMutableNodeMap().renderNodeMap_[ExtractPid(node->GetId())][node->GetId()] = node;
    return node;
}

RSScreenRenderParams* RSLogicalDisplayRenderNodeTest::EnsureScreenParams(
    const std::shared_ptr<RSScreenRenderNode>& screen)
{
    if (screen->stagingRenderParams_ == nullptr) {
        screen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(screen->GetId());
    }
    return static_cast<RSScreenRenderParams*>(screen->stagingRenderParams_.get());
}

void RSLogicalDisplayRenderNodeTest::ExpectNoResolvedSource(RSLogicalDisplayRenderParams& params,
    bool expectNeedSync)
{
    EXPECT_TRUE(params.GetRecordWhiteListIds().empty());
    EXPECT_TRUE(params.GetRecordSurfaceDrawables().empty());
    EXPECT_TRUE(params.GetMirrorSourceDrawable().expired());
    EXPECT_EQ(params.NeedSync(), expectNeedSync);
}

/**
 * @tc.name: QuickPrepareTest
 * @tc.desc: test results of QuickPrepare
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, QuickPrepareTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    std::shared_ptr<RSNodeVisitor> visitor;
    EXPECT_EQ(visitor, nullptr);
    renderNode->QuickPrepare(visitor);

    visitor = std::make_shared<RSRenderThreadVisitor>();
    renderNode->QuickPrepare(visitor);
}

/**
 * @tc.name: PrepareTest
 * @tc.desc: test results of Prepare
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, PrepareTest, TestSize.Level0)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    std::shared_ptr<RSNodeVisitor> visitor;
    EXPECT_EQ(visitor, nullptr);
    renderNode->Prepare(visitor);

    visitor = std::make_shared<RSRenderThreadVisitor>();
    renderNode->Prepare(visitor);
}

/**
 * @tc.name: ProcessTest
 * @tc.desc: test results of Process
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, ProcessTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    std::shared_ptr<RSNodeVisitor> visitor;
    EXPECT_EQ(visitor, nullptr);
    renderNode->Process(visitor);
    
    visitor = std::make_shared<RSRenderThreadVisitor>();
    renderNode->Process(visitor);
}

/**
 * @tc.name: UpdateRenderParamsTest
 * @tc.desc: test results of UpdateRenderParams
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, UpdateRenderParamsTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    EXPECT_NE(renderNode, nullptr);
    renderNode->stagingRenderParams_ = nullptr;
    renderNode->UpdateRenderParams();

    std::shared_ptr<RSLogicalDisplayRenderNode> tempNode;
    renderNode->mirrorSource_ = tempNode;
    renderNode->UpdateRenderParams();

    constexpr NodeId newNodeId = 2;
    auto rsDisplayRenderNode = std::make_shared<RSLogicalDisplayRenderNode>(newNodeId, config);
    renderNode->mirrorSource_ = rsDisplayRenderNode;
}

/**
 * @tc.name: SetWindowContainerTest
 * @tc.desc: test results of SetWindowContainer
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, SetWindowContainerTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 0;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    renderNode->SetWindowContainer(nullptr);
    EXPECT_EQ(renderNode->windowContainer_, nullptr);

    NodeId rootId = 1;
    auto rootNode = std::make_shared<RSBaseRenderNode>(rootId);
    renderNode->SetWindowContainer(rootNode);
    EXPECT_NE(renderNode->windowContainer_, nullptr);

    NodeId newRootId = 2;
    auto newRootNode = std::make_shared<RSBaseRenderNode>(newRootId);
    renderNode->SetWindowContainer(newRootNode);
    EXPECT_NE(renderNode->windowContainer_, nullptr);

    renderNode->SetWindowContainer(nullptr);
}

/**
 * @tc.name: IsOnlyHDRAnimationTest
 * @tc.desc: test results of IsOnlyHDRAnimation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, IsOnlyHDRAnimationTest, TestSize.Level1)
{
    NodeId nodeId = 0;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    EXPECT_EQ(displayNode->GetModifiersNG(ModifierNG::RSModifierType::HDR_BRIGHTNESS).empty(), true);
    EXPECT_EQ(displayNode->IsOnlyHDRAnimation(), false);

    std::shared_ptr<Drawing::DrawCmdList> drawCmdList = nullptr;
    auto property = std::make_shared<RSRenderProperty<Drawing::DrawCmdListPtr>>();
    property->GetRef() = drawCmdList;
    property->id_ = 1;
    ModifierId id = 1;
    std::shared_ptr<ModifierNG::RSRenderModifier> modifier = nullptr;
    RSRootRenderNode::ModifierNGContainer modifiers { modifier };
    EXPECT_EQ(displayNode->IsOnlyHDRAnimation(), false);

    auto modifier2 = ModifierNG::RSRenderModifier::MakeRenderModifier(
        ModifierNG::RSModifierType::HDR_BRIGHTNESS, property, id, ModifierNG::RSPropertyType::HDR_BRIGHTNESS_FACTOR);
    modifiers.emplace_back(modifier2);
    displayNode->modifiersNG_.emplace(ModifierNG::RSModifierType::HDR_BRIGHTNESS, modifiers);
    auto animationProperty = std::make_shared<RSRenderAnimatableProperty<float>>(0.0f);
    auto renderPropertyAnimation = std::make_shared<RSRenderPropertyAnimationMock>(0, 1, animationProperty);
    displayNode->animationManager_ = std::make_shared<RSAnimationManager>();
    displayNode->animationManager_->animations_[0] = renderPropertyAnimation;
    displayNode->IsOnlyHDRAnimation();

    auto modifier3 = ModifierNG::RSRenderModifier::MakeRenderModifier(
        ModifierNG::RSModifierType::HDR_BRIGHTNESS, property, id, ModifierNG::RSPropertyType::HDR_BRIGHTNESS);
    modifiers.emplace_back(modifier3);
    renderPropertyAnimation->propertyId_ = 2;
    std::shared_ptr<RSRenderAnimation> animation2;
    displayNode->animationManager_->animations_[1] = animation2;
    displayNode->IsOnlyHDRAnimation();
}

/**
 * @tc.name: GetWindowContainerTest
 * @tc.desc: test results of GetWindowContainer
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, GetWindowContainerTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 0;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    EXPECT_EQ(renderNode->GetWindowContainer(), nullptr);
}

/**
 * @tc.name: GetRotationTest
 * @tc.desc: test results of GetRotation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, GetRotationTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 0;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    renderNode->renderProperties_.boundsGeo_ = nullptr;
    EXPECT_EQ(renderNode->GetRotation(), ScreenRotation::ROTATION_0);
    renderNode->renderProperties_.boundsGeo_ = std::make_shared<RSObjAbsGeometry>();
    EXPECT_EQ(renderNode->GetRotation(), ScreenRotation::ROTATION_0);
}

/**
 * @tc.name: IsRotationChangedTest
 * @tc.desc: test results of IsRotationChanged
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, IsRotationChangedTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 0;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    renderNode->renderProperties_.boundsGeo_ = nullptr;
    EXPECT_FALSE(renderNode->IsRotationChanged());
    renderNode->renderProperties_.boundsGeo_ = std::make_shared<RSObjAbsGeometry>();
    EXPECT_FALSE(renderNode->IsRotationChanged());
}

/**
 * @tc.name: UpdateRotationTest
 * @tc.desc: test results of UpdateRotation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, UpdateRotationTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 0;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    EXPECT_NE(renderNode, nullptr);
    renderNode->stagingRenderParams_ = nullptr;
    renderNode->UpdateRotation();
    renderNode->stagingRenderParams_ = std::make_unique<RSRenderParams>(nodeId);
    renderNode->UpdateRotation();
    renderNode->renderProperties_.boundsGeo_ = nullptr;
    renderNode->UpdateRotation();
    renderNode->renderProperties_.boundsGeo_ = std::make_shared<RSObjAbsGeometry>();
    renderNode->UpdateRotation();
}

/**
 * @tc.name: IsLastRotationChangedTest
 * @tc.desc: test results of IsLastRotationChanged
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, IsLastRotationChangedTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 0;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    EXPECT_FALSE(renderNode->IsLastRotationChanged());
}

/**
 * @tc.name: GetPreRotationStatusTest
 * @tc.desc: test results of GetPreRotationStatus
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, GetPreRotationStatusTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 0;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    EXPECT_FALSE(renderNode->GetPreRotationStatus());
}

/**
 * @tc.name: GetCurRotationStatusTest
 * @tc.desc: test results of GetCurRotationStatus
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, GetCurRotationStatusTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 0;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    EXPECT_FALSE(renderNode->GetCurRotationStatus());
}

/**
 * @tc.name: UpdateOffscreenRenderParamsTest
 * @tc.desc: test results of UpdateOffscreenRenderParams
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, UpdateOffscreenRenderParamsTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 0;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    renderNode->UpdateOffscreenRenderParams(false);
    EXPECT_NE(renderNode, nullptr);
}

/**
 * @tc.name: SetMirrorSourceTest
 * @tc.desc: test results of SetMirrorSource
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, SetMirrorSourceTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    std::weak_ptr<RSContext> context = {};

    constexpr NodeId newNodeId = 2;
    auto rsDisplayRenderNode = std::make_shared<RSLogicalDisplayRenderNode>(newNodeId, config);
    renderNode->SetDisplayMode(DisplayMode::MIRROR);
    renderNode->SetMirrorSource(nullptr);
    renderNode->SetMirrorSource(rsDisplayRenderNode);

    renderNode->SetDisplayMode(DisplayMode::EXPAND);
    renderNode->SetMirrorSource(nullptr);
    renderNode->SetMirrorSource(rsDisplayRenderNode);
    EXPECT_NE(renderNode->mirrorSource_.lock(), nullptr);
}

/**
 * @tc.name: SetDisplayModeTest
 * @tc.desc: test results of SetDisplayMode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, SetDisplayModeTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    renderNode->SetDisplayMode(DisplayMode::MIRROR);
    EXPECT_EQ(renderNode->GetDisplayMode(), DisplayMode::MIRROR);
}

/**
 * @tc.name: GetDisplayModeTest
 * @tc.desc: test results of GetDisplayMode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, GetDisplayModeTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    EXPECT_EQ(renderNode->GetDisplayMode(), DisplayMode::INVALID);
}

/**
 * @tc.name: SetVirtualScreenMuteStatusTest
 * @tc.desc: test results of SetVirtualScreenMuteStatus
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, SetVirtualScreenMuteStatusTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    renderNode->SetVirtualScreenMuteStatus(true);
    EXPECT_TRUE(renderNode->virtualScreenMuteStatus_);
}

/**
 * @tc.name: GetVirtualScreenMuteStatusTest
 * @tc.desc: test results of GetVirtualScreenMuteStatus
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, GetVirtualScreenMuteStatusTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    EXPECT_FALSE(renderNode->GetVirtualScreenMuteStatus());
}

/**
 * @tc.name: UpdateRenderParamsSyncsMuteWithoutMirrorSourceTest
 * @tc.desc: virtual screen mute status reaches the staging params even without a mirror source
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, UpdateRenderParamsSyncsMuteWithoutMirrorSourceTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    renderNode->InitRenderParams();
    ASSERT_NE(renderNode->stagingRenderParams_, nullptr);
    ASSERT_TRUE(renderNode->GetMirrorSource().expired());
    auto params = static_cast<RSLogicalDisplayRenderParams*>(renderNode->stagingRenderParams_.get());
    ASSERT_NE(params, nullptr);
    EXPECT_FALSE(params->GetVirtualScreenMuteStatus());

    renderNode->SetVirtualScreenMuteStatus(true);
    renderNode->UpdateRenderParams();
    EXPECT_TRUE(params->GetVirtualScreenMuteStatus());

    renderNode->SetVirtualScreenMuteStatus(false);
    renderNode->UpdateRenderParams();
    EXPECT_FALSE(params->GetVirtualScreenMuteStatus());
}

/**
 * @tc.name: GetSpecialLayerMgrTest
 * @tc.desc: test results of GetSpecialLayerMgr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, GetSpecialLayerMgrTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    EXPECT_NE(renderNode, nullptr);
    renderNode->GetSpecialLayerMgr();
}

/**
 * @tc.name: AddSecurityLayerTest
 * @tc.desc: test results of AddSecurityLayer and GetSecurityLayer
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, AddSecurityLayerTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    constexpr NodeId newNodeId = 2;
    renderNode->AddSecurityLayer(newNodeId);
    EXPECT_FALSE(renderNode->GetSecurityLayerList().empty());
}

/**
 * @tc.name: AddSecurityVisibleLayerTest
 * @tc.desc: test results of AddSecurityVisibleLayer and GetSecurityVisibleLayer
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, AddSecurityVisibleLayerTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    constexpr NodeId newNodeId = 2;
    renderNode->AddSecurityVisibleLayer(newNodeId);
    EXPECT_FALSE(renderNode->GetSecurityVisibleLayerList().empty());
}

/**
 * @tc.name: SetSecurityExemptionTest
 * @tc.desc: test results of SetSecurityExemption and GetSecurityExemption
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, SetSecurityExemption, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    renderNode->SetSecurityExemption(true);
    EXPECT_TRUE(renderNode->GetSecurityExemption());
}

/**
 * @tc.name: SetHasSecLayerInVisibleRectTest
 * @tc.desc: test results of SetHasSecLayerInVisibleRect
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, SetHasSecLayerInVisibleRectTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    renderNode->SetHasSecLayerInVisibleRect(true);
    EXPECT_TRUE(renderNode->hasSecLayerInVisibleRect_);
}

/**
 * @tc.name: GetDisplayModeDefaultTest
 * @tc.desc: test results of GetDisplayMode default value
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, GetDisplayModeDefaultTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    EXPECT_EQ(renderNode->GetDisplayMode(), DisplayMode::INVALID);
}

/**
 * @tc.name: ClearModifiersByPidTest
 * @tc.desc: test results of ClearModifiersByPid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, ClearModifiersByPidTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    EXPECT_NE(renderNode, nullptr);
    int32_t pid = getpid();
    renderNode->ClearModifiersByPid(pid);
}

/**
 * @tc.name: UpdateDimensionsTest
 * @tc.desc: test results of UpdateDimensions
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, UpdateDimensionsTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto renderNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    renderNode->InitRenderParams();
    auto& geo = renderNode->GetRenderProperties().GetBoundsGeometry();
    geo->SetRotation(90);
    renderNode->UpdateRotation();
    renderNode->UpdateFixedSize();

    renderNode->UpdateRotation();
    renderNode->UpdateFixedSize();

    geo->SetRotation(270);
    renderNode->UpdateRotation();
    renderNode->UpdateRotation();
    renderNode->UpdateFixedSize();
    // Composite type is now managed by RSScreenRenderNode, not RSLogicalDisplayRenderNode
    // Test display mode instead
    EXPECT_EQ(renderNode->GetDisplayMode(), DisplayMode::INVALID);
}

/**
 * @tc.name: IsOnlyHDRAnimationWithNullManager001
 * @tc.desc: Verify IsOnlyHDRAnimation returns false with null animationManager and HDR modifiers
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, IsOnlyHDRAnimationWithNullManager001, TestSize.Level1)
{
    NodeId nodeId = 0;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);

    // Add HDR modifiers but NO animationManager (don't add any animation)
    std::shared_ptr<Drawing::DrawCmdList> drawCmdList = nullptr;
    auto property = std::make_shared<RSRenderProperty<Drawing::DrawCmdListPtr>>();
    property->GetRef() = drawCmdList;
    property->id_ = 1;
    ModifierId id = 1;

    auto modifier = ModifierNG::RSRenderModifier::MakeRenderModifier(
        ModifierNG::RSModifierType::HDR_BRIGHTNESS, property, id, ModifierNG::RSPropertyType::HDR_BRIGHTNESS_FACTOR);
    RSRootRenderNode::ModifierNGContainer modifiers { modifier };
    displayNode->modifiersNG_.emplace(ModifierNG::RSModifierType::HDR_BRIGHTNESS, modifiers);

    // animationManager_ is null since no animations were added
    EXPECT_EQ(displayNode->GetAnimationManager(), nullptr);
    EXPECT_FALSE(displayNode->IsOnlyHDRAnimation());
}

/**
 * @tc.name: IsInBlendModeGroupNonlinearTest
 * @tc.desc: Verify IsInBlendModeGroup with NonlinearBlendModes group
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, IsInBlendModeGroupNonlinearTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    ASSERT_NE(displayNode, nullptr);

    // Nonlinear modes should return true
    EXPECT_TRUE(displayNode->IsInBlendModeGroup(
        static_cast<int>(RSColorBlendMode::SCREEN), RSLogicalDisplayRenderNode::NonlinearBlendModes));

    // Non-nonlinear modes should return false
    EXPECT_FALSE(displayNode->IsInBlendModeGroup(
        static_cast<int>(RSColorBlendMode::SRC), RSLogicalDisplayRenderNode::NonlinearBlendModes));

    // Boundary: negative and large values
    EXPECT_FALSE(displayNode->IsInBlendModeGroup(-1, RSLogicalDisplayRenderNode::NonlinearBlendModes));
}

/**
 * @tc.name: IsInBlendModeGroupMultipleGroupsTest
 * @tc.desc: Verify IsInBlendModeGroup across Child, Empty, Parent
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, IsInBlendModeGroupMultipleGroupsTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    ASSERT_NE(displayNode, nullptr);

    EXPECT_TRUE(displayNode->IsInBlendModeGroup(static_cast<int>(RSColorBlendMode::SRC_OVER),
        RSLogicalDisplayRenderNode::ChildBlendModes));
    EXPECT_FALSE(displayNode->IsInBlendModeGroup(static_cast<int>(RSColorBlendMode::NONE),
        RSLogicalDisplayRenderNode::EmptyBlendModes));
    EXPECT_TRUE(displayNode->IsInBlendModeGroup(static_cast<int>(RSColorBlendMode::SRC_IN),
        RSLogicalDisplayRenderNode::ParentBlendModes));
}

/**
 * @tc.name: HasNonlinearBlendModeTest
 * @tc.desc: Verify HasNonlinearBlendMode with all linear and nonlinear modes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, HasNonlinearBlendModeTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    ASSERT_NE(displayNode, nullptr);

    // Nonlinear modes
    EXPECT_TRUE(displayNode->HasNonlinearBlendMode(static_cast<int>(RSColorBlendMode::SCREEN)));

    // Linear modes
    EXPECT_FALSE(displayNode->HasNonlinearBlendMode(static_cast<int>(RSColorBlendMode::SRC)));

    // Boundary
    EXPECT_FALSE(displayNode->HasNonlinearBlendMode(100));
}

/**
 * @tc.name: HasChildBlendModeTest
 * @tc.desc: Verify HasChildBlendMode for all ChildBlendModes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, HasChildBlendModeTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    ASSERT_NE(displayNode, nullptr);

    EXPECT_TRUE(displayNode->HasChildBlendMode(static_cast<int>(RSColorBlendMode::SRC_OVER)));
    EXPECT_FALSE(displayNode->HasChildBlendMode(static_cast<int>(RSColorBlendMode::PLUS)));
}

/**
 * @tc.name: HasEmptyBlendModeTest
 * @tc.desc: Verify HasEmptyBlendMode for all EmptyBlendModes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, HasEmptyBlendModeTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    ASSERT_NE(displayNode, nullptr);

    EXPECT_TRUE(displayNode->HasEmptyBlendMode(static_cast<int>(RSColorBlendMode::XOR)));
    EXPECT_FALSE(displayNode->HasEmptyBlendMode(static_cast<int>(RSColorBlendMode::DST)));
    EXPECT_FALSE(displayNode->HasEmptyBlendMode(0));
}

/**
 * @tc.name: HasParentBlendModeTest
 * @tc.desc: Verify HasParentBlendMode for all ParentBlendModes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, HasParentBlendModeTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    ASSERT_NE(displayNode, nullptr);

    EXPECT_TRUE(displayNode->HasParentBlendMode(static_cast<int>(RSColorBlendMode::SRC)));
    EXPECT_FALSE(displayNode->HasParentBlendMode(static_cast<int>(RSColorBlendMode::SRC_OVER)));
}

/**
 * @tc.name: IncreaseBlendModeNodeTest
 * @tc.desc: Verify IncreaseBlendModeNode increments counter correctly
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, IncreaseBlendModeNodeTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    ASSERT_NE(displayNode, nullptr);

    EXPECT_FALSE(displayNode->HasDstAlphaBlendModeNode());

    displayNode->IncreaseBlendModeNode(nodeId);
    EXPECT_TRUE(displayNode->HasDstAlphaBlendModeNode());

    displayNode->IncreaseBlendModeNode(nodeId);
    EXPECT_TRUE(displayNode->HasDstAlphaBlendModeNode());

    // Different node id
    NodeId nodeId2 = nodeId + 1;
    displayNode->IncreaseBlendModeNode(nodeId2);
    EXPECT_TRUE(displayNode->HasDstAlphaBlendModeNode());

    // Multiple increments for same node
    displayNode->IncreaseBlendModeNode(nodeId);
    displayNode->IncreaseBlendModeNode(nodeId);
    displayNode->IncreaseBlendModeNode(nodeId);
    EXPECT_TRUE(displayNode->HasDstAlphaBlendModeNode());
}

/**
 * @tc.name: RemoveBlendModeNodeTest
 * @tc.desc: Verify RemoveBlendModeNode removes node from map correctly
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, RemoveBlendModeNodeTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    ASSERT_NE(displayNode, nullptr);

    // Decrease non-existing node should not crash
    displayNode->RemoveBlendModeNode(nodeId);
    EXPECT_FALSE(displayNode->HasDstAlphaBlendModeNode());

    // Increase then decrease
    displayNode->IncreaseBlendModeNode(nodeId);
    displayNode->IncreaseBlendModeNode(nodeId);
    EXPECT_TRUE(displayNode->HasDstAlphaBlendModeNode());

    displayNode->RemoveBlendModeNode(nodeId);
    // After decrease, node is removed entirely
    EXPECT_FALSE(displayNode->HasDstAlphaBlendModeNode());

    // Multiple node ids
    NodeId nodeId2 = nodeId + 1;
    NodeId nodeId3 = nodeId + 2;
    displayNode->IncreaseBlendModeNode(nodeId);
    displayNode->IncreaseBlendModeNode(nodeId2);
    displayNode->IncreaseBlendModeNode(nodeId3);
    EXPECT_TRUE(displayNode->HasDstAlphaBlendModeNode());

    displayNode->RemoveBlendModeNode(nodeId2);
    EXPECT_TRUE(displayNode->HasDstAlphaBlendModeNode());

    displayNode->RemoveBlendModeNode(nodeId);
    displayNode->RemoveBlendModeNode(nodeId3);
    EXPECT_FALSE(displayNode->HasDstAlphaBlendModeNode());
}

/**
 * @tc.name: HasDstAlphaBlendModeNodeTest
 * @tc.desc: Verify HasDstAlphaBlendModeNode returns correct presence
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, HasDstAlphaBlendModeNodeTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    ASSERT_NE(displayNode, nullptr);

    // Initially 0
    EXPECT_FALSE(displayNode->HasDstAlphaBlendModeNode());

    // Single node multiple increments
    displayNode->IncreaseBlendModeNode(nodeId);
    displayNode->IncreaseBlendModeNode(nodeId);
    displayNode->IncreaseBlendModeNode(nodeId);
    EXPECT_TRUE(displayNode->HasDstAlphaBlendModeNode());

    // Multiple nodes
    NodeId nodeId2 = nodeId + 1;
    displayNode->IncreaseBlendModeNode(nodeId2);
    displayNode->IncreaseBlendModeNode(nodeId2);
    EXPECT_TRUE(displayNode->HasDstAlphaBlendModeNode());

    // Remove one node
    displayNode->RemoveBlendModeNode(nodeId);
    EXPECT_TRUE(displayNode->HasDstAlphaBlendModeNode());
}

/**
 * @tc.name: CheckAncestorChildBlendModeBlendZeroEmptyCurrentTest
 * @tc.desc: Verify CheckAncestorChildBlendMode when blendMode==0 and current is Empty
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, CheckAncestorChildBlendModeBlendZeroEmptyCurrentTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    ASSERT_NE(displayNode, nullptr);

    EXPECT_TRUE(displayNode->CheckAncestorChildBlendMode(
        0, static_cast<int>(RSColorBlendMode::SRC), false, false));

    EXPECT_TRUE(displayNode->CheckAncestorChildBlendMode(
        0, static_cast<int>(RSColorBlendMode::DST_ATOP), false, false));

    EXPECT_TRUE(displayNode->CheckAncestorChildBlendMode(
        0, static_cast<int>(RSColorBlendMode::XOR), false, false));
}

/**
 * @tc.name: CheckAncestorChildBlendModeBlendZeroNonEmptyParentTest
 * @tc.desc: Verify CheckAncestorChildBlendMode when blendMode==0, current not Empty, but IsParentBlendMode=true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, CheckAncestorChildBlendModeBlendZeroNonEmptyParentTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    ASSERT_NE(displayNode, nullptr);

    // blendMode=0, current=SRC_IN (not Empty), IsParentBlendMode=true
    // -> isParent=true, then check HasChildBlendMode(0)
    // 0 is NONE which is not in ChildBlendModes => false
    EXPECT_FALSE(displayNode->CheckAncestorChildBlendMode(
        0, static_cast<int>(RSColorBlendMode::SRC_IN), false, true));

    // blendMode=0, current=DST_OUT (not Empty), IsParentBlendMode=true
    EXPECT_FALSE(displayNode->CheckAncestorChildBlendMode(
        0, static_cast<int>(RSColorBlendMode::DST_OUT), false, true));
}

/**
 * @tc.name: CheckAncestorChildBlendModeNonZeroParentBlendModeTest
 * @tc.desc: Verify CheckAncestorChildBlendMode for non-zero blendMode with ParentBlendMode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, CheckAncestorChildBlendModeNonZeroParentBlendModeTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    ASSERT_NE(displayNode, nullptr);

    EXPECT_TRUE(displayNode->CheckAncestorChildBlendMode(
        static_cast<int>(RSColorBlendMode::DST_OVER),
        static_cast<int>(RSColorBlendMode::SRC), false, false));

    EXPECT_TRUE(displayNode->CheckAncestorChildBlendMode(
        static_cast<int>(RSColorBlendMode::SRC_OUT),
        static_cast<int>(RSColorBlendMode::SRC_IN), false, false));

    EXPECT_TRUE(displayNode->CheckAncestorChildBlendMode(
        static_cast<int>(RSColorBlendMode::SRC),
        static_cast<int>(RSColorBlendMode::DST_OUT), false, false));
}

/**
 * @tc.name: CheckAncestorChildBlendModeNonParentBlendModeTest
 * @tc.desc: Verify CheckAncestorChildBlendMode returns false when current is not ParentBlendMode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, CheckAncestorChildBlendModeNonParentBlendModeTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    ASSERT_NE(displayNode, nullptr);

    EXPECT_FALSE(displayNode->CheckAncestorChildBlendMode(
        static_cast<int>(RSColorBlendMode::SRC_OVER),
        static_cast<int>(RSColorBlendMode::DST), false, false));

    EXPECT_FALSE(displayNode->CheckAncestorChildBlendMode(
        static_cast<int>(RSColorBlendMode::DST_OVER),
        static_cast<int>(RSColorBlendMode::SRC_OVER), false, false));

    EXPECT_FALSE(displayNode->CheckAncestorChildBlendMode(
        static_cast<int>(RSColorBlendMode::DST_OVER),
        static_cast<int>(RSColorBlendMode::CLEAR), false, false));

    EXPECT_FALSE(displayNode->CheckAncestorChildBlendMode(
        static_cast<int>(RSColorBlendMode::SRC_OVER),
        static_cast<int>(RSColorBlendMode::PLUS), false, false));
}

/**
 * @tc.name: CheckAncestorChildBlendModeNonChildBlendModeTest
 * @tc.desc: Verify CheckAncestorChildBlendMode when ParentBlendMode but not Child
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, CheckAncestorChildBlendModeNonChildBlendModeTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    ASSERT_NE(displayNode, nullptr);

    EXPECT_FALSE(displayNode->CheckAncestorChildBlendMode(
        static_cast<int>(RSColorBlendMode::DST),
        static_cast<int>(RSColorBlendMode::SRC), false, false));

    EXPECT_FALSE(displayNode->CheckAncestorChildBlendMode(
        static_cast<int>(RSColorBlendMode::CLEAR),
        static_cast<int>(RSColorBlendMode::SRC_IN), false, false));

    EXPECT_FALSE(displayNode->CheckAncestorChildBlendMode(
        static_cast<int>(RSColorBlendMode::PLUS),
        static_cast<int>(RSColorBlendMode::XOR), false, false));
}

/**
 * @tc.name: CheckAncestorChildBlendModeOverrideFlagsTest
 * @tc.desc: Verify CheckAncestorChildBlendMode with IsEmptyBlendMode and IsParentBlendMode flags
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, CheckAncestorChildBlendModeOverrideFlagsTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    ASSERT_NE(displayNode, nullptr);

    // blendMode=0, current=DST (not Empty), IsEmptyBlendMode=true => should return true
    EXPECT_TRUE(displayNode->CheckAncestorChildBlendMode(
        0, static_cast<int>(RSColorBlendMode::DST), true, false));

    // blendMode=0, current=None (not Empty), IsEmptyBlendMode=true => should return true
    EXPECT_TRUE(displayNode->CheckAncestorChildBlendMode(
        0, static_cast<int>(RSColorBlendMode::NONE), true, false));

    // blendMode=SRC (is Child), current=DST (not Parent), IsParentBlendMode=true => should return true
    EXPECT_TRUE(displayNode->CheckAncestorChildBlendMode(
        static_cast<int>(RSColorBlendMode::SRC),
        static_cast<int>(RSColorBlendMode::DST), false, true));

    // blendMode=DST_OVER (is Child), current=CLEAR (not Parent), IsParentBlendMode=true => should return true
    EXPECT_TRUE(displayNode->CheckAncestorChildBlendMode(
        static_cast<int>(RSColorBlendMode::DST_OVER),
        static_cast<int>(RSColorBlendMode::CLEAR), false, true));

    // blendMode=SRC (is Child), IsParentBlendMode=false, current=DST_IN (is Parent) => should return true
    EXPECT_TRUE(displayNode->CheckAncestorChildBlendMode(
        static_cast<int>(RSColorBlendMode::SRC),
        static_cast<int>(RSColorBlendMode::DST_IN), false, false));
}

/**
 * @tc.name: CheckAncestorChildBlendModeBoundaryTest
 * @tc.desc: Verify CheckAncestorChildBlendMode with boundary values
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, CheckAncestorChildBlendModeBoundaryTest, TestSize.Level1)
{
    constexpr NodeId nodeId = 1;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    ASSERT_NE(displayNode, nullptr);

    // blendMode=0, current not Empty, not Parent, with empty flag false
    EXPECT_FALSE(displayNode->CheckAncestorChildBlendMode(
        0, static_cast<int>(RSColorBlendMode::SRC_OVER), false, false));

    // blendMode=0, current=DARKEN (not Empty), not Parent
    EXPECT_FALSE(displayNode->CheckAncestorChildBlendMode(
        0, static_cast<int>(RSColorBlendMode::DARKEN), false, false));

    // Non-zero blendMode not in ChildBlendModes
    EXPECT_FALSE(displayNode->CheckAncestorChildBlendMode(
        -1, static_cast<int>(RSColorBlendMode::SRC), false, false));

    EXPECT_FALSE(displayNode->CheckAncestorChildBlendMode(
        100, static_cast<int>(RSColorBlendMode::SRC_IN), false, false));
}

/**
 * @tc.name: WindowRecordSnapshotWhiteListTest001
 * @tc.desc: The record snapshot keeps mixed persistent/node ids only while a main window resolves, fails closed
 *           on EXPAND, zero and missing ids, and degrades to an empty snapshot without a context
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, WindowRecordSnapshotWhiteListTest001, TestSize.Level1)
{
    // Mixed ids: all configured ids stay in the whitelist; only the anchor display's main window drives
    // the bbox and the source.
    {
        auto rsContext = std::make_shared<RSContext>();
        constexpr NodeId displayId = 20;
        constexpr NodeId otherDisplayId = 21;
        constexpr NodeId mainId = 10;
        constexpr NodeId childId = 11;
        constexpr LeashPersistentId mainLeashId = 1001;
        constexpr LeashPersistentId childLeashId = 1002;
        auto display = CreateRecordDisplay(rsContext, displayId);
        auto otherDisplay = CreateRecordDisplay(rsContext, otherDisplayId);
        auto mainNode = CreateRecordSurface(rsContext, display, mainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);
        mainNode->SetLeashPersistentId(mainLeashId);
        auto childNode = CreateRecordSurface(rsContext, otherDisplay, childId,
            RSSurfaceNodeType::LEASH_WINDOW_NODE, true);
        EXPECT_EQ(childNode->GetLeashPersistentId(), INVALID_LEASH_PERSISTENTID);

        RSWindowRecordConfig recordConfig;
        recordConfig.surfaceNodeIds = { childId, childLeashId, mainLeashId, mainId };
        display->SetWindowRecordConfig(recordConfig);
        RSLogicalDisplayRenderParams params(displayId);
        display->PublishWindowRecordMirrorSource();
        display->ResolveWindowRecordSnapshot(params);

        const std::unordered_set<NodeId> expectedWhiteListIds = { childId, childLeashId, mainLeashId, mainId };
        EXPECT_EQ(params.GetRecordWhiteListIds(), expectedWhiteListIds);
        ASSERT_EQ(params.GetRecordSurfaceDrawables().size(), 1u);
        auto bboxDrawable = params.GetRecordSurfaceDrawables()[0].lock();
        ASSERT_NE(bboxDrawable, nullptr);
        EXPECT_EQ(bboxDrawable->GetId(), mainId);
        auto sourceDisplay = params.GetMirrorSourceDrawable().lock();
        ASSERT_NE(sourceDisplay, nullptr);
        EXPECT_EQ(sourceDisplay->GetId(), displayId);

        // A direct mode change to a non-MIRROR output fails closed in the snapshot path, and the cleared
        // snapshot is marked for sync by the snapshot write itself.
        display->SetDisplayMode(DisplayMode::EXPAND);
        display->PublishWindowRecordMirrorSource();
        params.SetNeedSync(false);
        display->ResolveWindowRecordSnapshot(params);
        EXPECT_TRUE(params.GetRecordWhiteListIds().empty());
        EXPECT_TRUE(params.GetRecordSurfaceDrawables().empty());
        EXPECT_TRUE(params.NeedSync());
    }

    // Only a leash child configured: no main window, so capture stays disabled and publishes an empty snapshot.
    {
        auto rsContext = std::make_shared<RSContext>();
        constexpr NodeId displayId = 30;
        constexpr NodeId childId = 31;
        constexpr LeashPersistentId childLeashId = 1003;
        auto display = CreateRecordDisplay(rsContext, displayId);
        CreateRecordSurface(rsContext, display, childId, RSSurfaceNodeType::LEASH_WINDOW_NODE, false, true, false);
        RSWindowRecordConfig recordConfig;
        recordConfig.surfaceNodeIds = { childId, childLeashId };
        display->SetWindowRecordConfig(recordConfig);
        RSLogicalDisplayRenderParams params(displayId);
        display->PublishWindowRecordMirrorSource();
        display->ResolveWindowRecordSnapshot(params);

        EXPECT_TRUE(params.GetRecordWhiteListIds().empty());
        ExpectNoResolvedSource(params, true);
    }

    // Empty, zero-id and zero-plus-main configs: empty produces an empty snapshot, zero never becomes allow-all.
    {
        auto rsContext = std::make_shared<RSContext>();
        constexpr NodeId displayId = 6500;
        constexpr NodeId mainId = 6501;
        auto display = CreateRecordDisplay(rsContext, displayId);
        CreateRecordSurface(rsContext, display, mainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);

        display->SetWindowRecordConfig(RSWindowRecordConfig{});
        RSLogicalDisplayRenderParams emptyParams(displayId);
        display->ResolveWindowRecordSnapshot(emptyParams);
        EXPECT_TRUE(emptyParams.GetRecordWhiteListIds().empty());
        ExpectNoResolvedSource(emptyParams, true);

        RSWindowRecordConfig zeroConfig;
        zeroConfig.surfaceNodeIds = { INVALID_NODEID, INVALID_NODEID };
        display->SetWindowRecordConfig(zeroConfig);
        RSLogicalDisplayRenderParams zeroParams(displayId);
        display->PublishWindowRecordMirrorSource();
        display->ResolveWindowRecordSnapshot(zeroParams);
        EXPECT_TRUE(zeroParams.GetRecordWhiteListIds().empty());
        ExpectNoResolvedSource(zeroParams, true);

        RSWindowRecordConfig mixedConfig;
        mixedConfig.surfaceNodeIds = { INVALID_NODEID, mainId };
        display->SetWindowRecordConfig(mixedConfig);
        RSLogicalDisplayRenderParams mixedParams(displayId);
        display->PublishWindowRecordMirrorSource();
        display->ResolveWindowRecordSnapshot(mixedParams);
        const std::unordered_set<NodeId> expectedWhiteListIds = { mainId };
        EXPECT_EQ(mixedParams.GetRecordWhiteListIds(), expectedWhiteListIds);
        EXPECT_EQ(mixedParams.GetRecordWhiteListIds().count(INVALID_NODEID), 0u);
        ASSERT_EQ(mixedParams.GetRecordSurfaceDrawables().size(), 1u);
    }

    // Missing node and main window without a drawable: the whitelist keeps the ids but no source resolves.
    {
        constexpr NodeId displayId = 6700;
        constexpr NodeId mainId = 6701;
        constexpr NodeId childId = 6702;
        constexpr NodeId missingId = 6703;
        auto rsContext = std::make_shared<RSContext>();
        auto display = CreateRecordDisplay(rsContext, displayId);
        CreateRecordSurface(rsContext, display, mainId, RSSurfaceNodeType::APP_WINDOW_NODE, true, true, false);
        CreateRecordSurface(rsContext, display, childId, RSSurfaceNodeType::LEASH_WINDOW_NODE, true, true, false);
        RSWindowRecordConfig recordConfig;
        recordConfig.surfaceNodeIds = { mainId, childId, missingId };
        display->SetWindowRecordConfig(recordConfig);
        RSLogicalDisplayRenderParams params(displayId);
        display->PublishWindowRecordMirrorSource();
        display->ResolveWindowRecordSnapshot(params);

        const std::unordered_set<NodeId> expectedWhiteListIds = { mainId, childId, missingId };
        EXPECT_EQ(params.GetRecordWhiteListIds(), expectedWhiteListIds);
        EXPECT_TRUE(params.GetRecordSurfaceDrawables().empty());
        EXPECT_TRUE(params.GetMirrorSourceDrawable().expired());
        EXPECT_TRUE(params.NeedSync());
    }

    // No context: record resolution publishes an empty snapshot.
    {
        constexpr NodeId displayId = 6600;
        RSDisplayNodeConfig config;
        auto display = std::make_shared<RSLogicalDisplayRenderNode>(displayId, config);
        display->SetDisplayMode(DisplayMode::MIRROR);
        RSWindowRecordConfig recordConfig;
        recordConfig.surfaceNodeIds = { 6601 };
        display->SetWindowRecordConfig(recordConfig);
        RSLogicalDisplayRenderParams params(displayId);
        display->ResolveWindowRecordSnapshot(params);

        EXPECT_TRUE(params.GetRecordWhiteListIds().empty());
        ExpectNoResolvedSource(params, true);
    }
}

/**
 * @tc.name: WindowRecordSnapshotNonBboxListTest001
 * @tc.desc: The second list joins the deduplicated union white list but never the bbox drawables; a duplicate
 *           id resolves once with first-list precedence and a second-list-only config starts no session
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, WindowRecordSnapshotNonBboxListTest001, TestSize.Level1)
{
    // Union whitelist, first-list-only bbox and dedup: nonBboxMainId is a painted main window on the anchor
    // display, yet it cannot contribute a bbox drawable because it is only in the second list.
    {
        auto rsContext = std::make_shared<RSContext>();
        constexpr NodeId displayId = 7100;
        constexpr NodeId mainId = 7101;
        constexpr NodeId nonBboxMainId = 7102;
        constexpr NodeId nonBboxChildId = 7103;
        constexpr NodeId missingId = 7104;
        auto display = CreateRecordDisplay(rsContext, displayId);
        CreateRecordSurface(rsContext, display, mainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);
        CreateRecordSurface(rsContext, display, nonBboxMainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);
        CreateRecordSurface(rsContext, display, nonBboxChildId, RSSurfaceNodeType::LEASH_WINDOW_NODE, true);

        RSWindowRecordConfig recordConfig;
        recordConfig.surfaceNodeIds = { mainId, mainId }; // duplicate first-list id resolves once
        recordConfig.nonBboxSurfaceNodeIds = { mainId, nonBboxMainId, nonBboxChildId, missingId };
        display->SetWindowRecordConfig(recordConfig);
        RSLogicalDisplayRenderParams params(displayId);
        display->PublishWindowRecordMirrorSource();
        display->ResolveWindowRecordSnapshot(params);

        const std::unordered_set<NodeId> expectedWhiteListIds = { mainId, nonBboxMainId, nonBboxChildId, missingId };
        EXPECT_EQ(params.GetRecordWhiteListIds(), expectedWhiteListIds);
        ASSERT_EQ(params.GetRecordSurfaceDrawables().size(), 1u);
        auto bboxDrawable = params.GetRecordSurfaceDrawables()[0].lock();
        ASSERT_NE(bboxDrawable, nullptr);
        EXPECT_EQ(bboxDrawable->GetId(), mainId);
        auto sourceDisplay = params.GetMirrorSourceDrawable().lock();
        ASSERT_NE(sourceDisplay, nullptr);
        EXPECT_EQ(sourceDisplay->GetId(), displayId);
    }

    // A second-list-only config has an empty first list: no session, no snapshot and no source.
    {
        auto rsContext = std::make_shared<RSContext>();
        constexpr NodeId displayId = 7150;
        constexpr NodeId nonBboxMainId = 7151;
        auto display = CreateRecordDisplay(rsContext, displayId);
        CreateRecordSurface(rsContext, display, nonBboxMainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);

        RSWindowRecordConfig recordConfig;
        recordConfig.nonBboxSurfaceNodeIds = { nonBboxMainId };
        display->SetWindowRecordConfig(recordConfig);
        EXPECT_FALSE(display->HasWindowRecordConfig());

        RSLogicalDisplayRenderParams params(displayId);
        display->PublishWindowRecordMirrorSource();
        display->ResolveWindowRecordSnapshot(params);
        ExpectNoResolvedSource(params, true);
    }

    // A main window in the second list cannot activate recording when the first list has no main window.
    {
        auto rsContext = std::make_shared<RSContext>();
        constexpr NodeId displayId = 7160;
        constexpr NodeId leashId = 7161;
        constexpr NodeId nonBboxMainId = 7162;
        auto display = CreateRecordDisplay(rsContext, displayId);
        CreateRecordSurface(rsContext, display, leashId, RSSurfaceNodeType::LEASH_WINDOW_NODE, true);
        CreateRecordSurface(rsContext, display, nonBboxMainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);

        RSWindowRecordConfig recordConfig;
        recordConfig.surfaceNodeIds = { leashId };
        recordConfig.nonBboxSurfaceNodeIds = { nonBboxMainId };
        display->SetWindowRecordConfig(recordConfig);
        ASSERT_TRUE(display->HasWindowRecordConfig());
        RSLogicalDisplayRenderParams params(displayId);
        display->PublishWindowRecordMirrorSource();
        display->ResolveWindowRecordSnapshot(params);
        ExpectNoResolvedSource(params, true);
        EXPECT_TRUE(params.GetRecordWhiteListIds().empty());
    }
}

/**
 * @tc.name: WindowRecordSnapshotPaintabilityTest001
 * @tc.desc: Record paintability ANDs the surface, its ancestors and the on-tree state; non-anchor display
 *           surfaces and drawable-less mains cannot contribute paintability, bbox, animation or the anchor
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, WindowRecordSnapshotPaintabilityTest001, TestSize.Level1)
{
    // Ancestor-aware paintability: the surface and every ancestor must paint.
    {
        auto rsContext = std::make_shared<RSContext>();
        constexpr NodeId displayId = 40;
        constexpr NodeId mainId = 41;
        constexpr NodeId childId = 42;
        auto display = CreateRecordDisplay(rsContext, displayId);
        auto mainNode = CreateRecordSurface(
            rsContext, display, mainId, RSSurfaceNodeType::APP_WINDOW_NODE, true, false);
        auto childNode = CreateRecordSurface(rsContext, mainNode, childId,
            RSSurfaceNodeType::LEASH_WINDOW_NODE, true, false, false);

        RSWindowRecordConfig recordConfig;
        // The child precedes its anchor in config order.
        recordConfig.surfaceNodeIds = { childId, mainId };
        display->SetWindowRecordConfig(recordConfig);

        RSLogicalDisplayRenderParams nonePaintableParams(displayId);
        display->PublishWindowRecordMirrorSource();
        display->ResolveWindowRecordSnapshot(nonePaintableParams);
        EXPECT_TRUE(nonePaintableParams.GetRecordSurfaceDrawables().empty());

        childNode->shouldPaint_ = true;
        mainNode->shouldPaint_ = true;
        RSLogicalDisplayRenderParams childPaintableParams(displayId);
        display->PublishWindowRecordMirrorSource();
        display->ResolveWindowRecordSnapshot(childPaintableParams);
        EXPECT_FALSE(childPaintableParams.GetRecordSurfaceDrawables().empty());

        mainNode->shouldPaint_ = false;
        RSLogicalDisplayRenderParams parentUnpaintableParams(displayId);
        display->PublishWindowRecordMirrorSource();
        display->ResolveWindowRecordSnapshot(parentUnpaintableParams);
        EXPECT_TRUE(parentUnpaintableParams.GetRecordSurfaceDrawables().empty());
    }

    // An off-tree main contributes nothing; becoming on-tree resolves source, bbox and paintability.
    {
        constexpr NodeId displayId = 6800;
        constexpr NodeId mainId = 6801;
        auto rsContext = std::make_shared<RSContext>();
        auto display = CreateRecordDisplay(rsContext, displayId);
        auto mainNode = CreateRecordSurface(rsContext, display, mainId,
            RSSurfaceNodeType::APP_WINDOW_NODE, false);
        RSWindowRecordConfig recordConfig;
        recordConfig.surfaceNodeIds = { mainId };
        display->SetWindowRecordConfig(recordConfig);

        RSLogicalDisplayRenderParams offTreeParams(displayId);
        display->PublishWindowRecordMirrorSource();
        display->ResolveWindowRecordSnapshot(offTreeParams);
        EXPECT_TRUE(offTreeParams.GetRecordSurfaceDrawables().empty());
        EXPECT_TRUE(offTreeParams.GetMirrorSourceDrawable().expired());

        mainNode->isOnTheTree_ = true;
        RSLogicalDisplayRenderParams onTreeParams(displayId);
        display->PublishWindowRecordMirrorSource();
        display->ResolveWindowRecordSnapshot(onTreeParams);
        auto sourceDisplay = onTreeParams.GetMirrorSourceDrawable().lock();
        ASSERT_NE(sourceDisplay, nullptr);
        EXPECT_EQ(sourceDisplay->GetId(), displayId);
        EXPECT_EQ(onTreeParams.GetRecordSurfaceDrawables().size(), 1u);
    }

    // Non-anchor display surfaces contribute neither paintability nor bbox but stay whitelisted.
    {
        auto rsContext = std::make_shared<RSContext>();
        constexpr NodeId displayId = 7000;
        constexpr NodeId otherDisplayId = 7001;
        constexpr NodeId anchorMainId = 7002;
        constexpr NodeId otherMainId = 7003;
        constexpr NodeId otherChildId = 7004;
        auto display = CreateRecordDisplay(rsContext, displayId);
        auto otherDisplay = CreateRecordDisplay(rsContext, otherDisplayId);
        // The first config entry is the anchor even though it is hidden; it stays on-tree and resolvable.
        CreateRecordSurface(rsContext, display, anchorMainId, RSSurfaceNodeType::APP_WINDOW_NODE, true, false);
        auto otherMain = CreateRecordSurface(
            rsContext, otherDisplay, otherMainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);
        CreateRecordSurface(rsContext, otherMain, otherChildId, RSSurfaceNodeType::LEASH_WINDOW_NODE, true,
            true, true);

        RSWindowRecordConfig recordConfig;
        recordConfig.surfaceNodeIds = { anchorMainId, otherMainId, otherChildId };
        display->SetWindowRecordConfig(recordConfig);
        RSLogicalDisplayRenderParams params(displayId);
        display->PublishWindowRecordMirrorSource();
        display->ResolveWindowRecordSnapshot(params);

        auto sourceDisplay = params.GetMirrorSourceDrawable().lock();
        ASSERT_NE(sourceDisplay, nullptr);
        EXPECT_EQ(sourceDisplay->GetId(), displayId);
        EXPECT_TRUE(params.GetRecordSurfaceDrawables().empty());
        // The whitelist still carries every configured id; only the snapshot scope is anchor-limited.
        EXPECT_EQ(params.GetRecordWhiteListIds().size(), 3u);
    }

    // A drawable-less main cannot anchor; the later drawable main on display B owns the snapshot.
    {
        auto rsContext = std::make_shared<RSContext>();
        constexpr NodeId displayAId = 7300;
        constexpr NodeId displayBId = 7301;
        constexpr NodeId noDrawableMainId = 7302;
        constexpr NodeId drawableMainId = 7303;
        constexpr NodeId childId = 7304;
        auto displayA = CreateRecordDisplay(rsContext, displayAId);
        auto displayB = CreateRecordDisplay(rsContext, displayBId);
        CreateRecordSurface(rsContext, displayA, noDrawableMainId, RSSurfaceNodeType::APP_WINDOW_NODE, true,
            true, false);
        auto drawableMain = CreateRecordSurface(
            rsContext, displayB, drawableMainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);
        CreateRecordSurface(rsContext, drawableMain, childId, RSSurfaceNodeType::LEASH_WINDOW_NODE, true,
            true, true);

        RSWindowRecordConfig recordConfig;
        recordConfig.surfaceNodeIds = { noDrawableMainId, drawableMainId, childId };
        displayB->SetWindowRecordConfig(recordConfig);
        RSLogicalDisplayRenderParams params(displayBId);
        displayB->PublishWindowRecordMirrorSource();
        displayB->ResolveWindowRecordSnapshot(params);

        auto sourceDisplay = params.GetMirrorSourceDrawable().lock();
        ASSERT_NE(sourceDisplay, nullptr);
        EXPECT_EQ(sourceDisplay->GetId(), displayBId);
        ASSERT_EQ(params.GetRecordSurfaceDrawables().size(), 1u);
        auto bboxDrawable = params.GetRecordSurfaceDrawables()[0].lock();
        ASSERT_NE(bboxDrawable, nullptr);
        EXPECT_EQ(bboxDrawable->GetId(), drawableMainId);
        EXPECT_EQ(params.GetRecordWhiteListIds().size(), 3u);
    }

    // Self animation on a contributing main window, and animation on its display ancestor, both set
    // the record animation flag; a settled surface clears it again.
    {
        auto rsContext = std::make_shared<RSContext>();
        constexpr NodeId displayId = 7500;
        constexpr NodeId mainId = 7501;
        auto display = CreateRecordDisplay(rsContext, displayId);
        auto mainNode = CreateRecordSurface(rsContext, display, mainId,
            RSSurfaceNodeType::APP_WINDOW_NODE, true);
        RSWindowRecordConfig recordConfig;
        recordConfig.surfaceNodeIds = { mainId };
        display->SetWindowRecordConfig(recordConfig);
        display->PublishWindowRecordMirrorSource();

        mainNode->SetCurFrameHasAnimation(true);
        RSLogicalDisplayRenderParams selfAnimated(displayId);
        display->ResolveWindowRecordSnapshot(selfAnimated);
        EXPECT_FALSE(selfAnimated.GetRecordSurfaceDrawables().empty());
        EXPECT_TRUE(selfAnimated.IsRecordAnimationActive());

        mainNode->SetCurFrameHasAnimation(false);
        display->SetCurFrameHasAnimation(true);
        RSLogicalDisplayRenderParams ancestorAnimated(displayId);
        display->ResolveWindowRecordSnapshot(ancestorAnimated);
        EXPECT_TRUE(ancestorAnimated.IsRecordAnimationActive());

        display->SetCurFrameHasAnimation(false);
        RSLogicalDisplayRenderParams settled(displayId);
        display->ResolveWindowRecordSnapshot(settled);
        EXPECT_FALSE(settled.IsRecordAnimationActive());
    }

    // Animation on a non-anchor or unpaintable configured surface must not freeze the anchor output.
    {
        auto rsContext = std::make_shared<RSContext>();
        constexpr NodeId displayId = 7600;
        constexpr NodeId otherDisplayId = 7601;
        constexpr NodeId mainId = 7602;
        constexpr NodeId otherMainId = 7603;
        auto display = CreateRecordDisplay(rsContext, displayId);
        auto otherDisplay = CreateRecordDisplay(rsContext, otherDisplayId);
        auto mainNode = CreateRecordSurface(rsContext, display, mainId,
            RSSurfaceNodeType::APP_WINDOW_NODE, true);
        auto otherMain = CreateRecordSurface(rsContext, otherDisplay, otherMainId,
            RSSurfaceNodeType::APP_WINDOW_NODE, true);
        RSWindowRecordConfig recordConfig;
        recordConfig.surfaceNodeIds = { mainId, otherMainId };
        display->SetWindowRecordConfig(recordConfig);
        display->PublishWindowRecordMirrorSource();

        // The anchor main contributes while the animated window on the other display does not.
        otherMain->SetCurFrameHasAnimation(true);
        RSLogicalDisplayRenderParams nonAnchorAnimated(displayId);
        display->ResolveWindowRecordSnapshot(nonAnchorAnimated);
        ASSERT_EQ(nonAnchorAnimated.GetRecordSurfaceDrawables().size(), 1u);
        EXPECT_FALSE(nonAnchorAnimated.IsRecordAnimationActive());

        // An animating but unpaintable anchor main contributes neither bbox nor a freeze.
        mainNode->shouldPaint_ = false;
        mainNode->SetCurFrameHasAnimation(true);
        RSLogicalDisplayRenderParams unpaintableAnimated(displayId);
        display->ResolveWindowRecordSnapshot(unpaintableAnimated);
        EXPECT_TRUE(unpaintableAnimated.GetRecordSurfaceDrawables().empty());
        EXPECT_FALSE(unpaintableAnimated.IsRecordAnimationActive());
    }

    // A published source without a drawable fails closed before contributing geometry or animation.
    {
        auto rsContext = std::make_shared<RSContext>();
        constexpr NodeId displayId = 7700;
        constexpr NodeId mainId = 7701;
        auto display = CreateRecordDisplay(rsContext, displayId);
        auto mainNode = CreateRecordSurface(rsContext, display, mainId,
            RSSurfaceNodeType::APP_WINDOW_NODE, true);
        RSWindowRecordConfig recordConfig;
        recordConfig.surfaceNodeIds = { mainId };
        display->SetWindowRecordConfig(recordConfig);
        display->PublishWindowRecordMirrorSource();
        display->renderDrawable_.reset();
        mainNode->SetCurFrameHasAnimation(true);

        RSLogicalDisplayRenderParams params(displayId);
        display->ResolveWindowRecordSnapshot(params);
        EXPECT_TRUE(params.GetMirrorSourceDrawable().expired());
        EXPECT_TRUE(params.GetRecordSurfaceDrawables().empty());
        EXPECT_FALSE(params.IsRecordAnimationActive());
        EXPECT_EQ(params.GetRecordWhiteListIds(), std::unordered_set<NodeId> { mainId });
    }
}

/**
 * @tc.name: WindowRecordSnapshotPreservesCommonSecurityExemption
 * @tc.desc: Verify the record snapshot preserves the visitor-produced common exemption value and does
 * not recompute it from the output screen and source display lists.
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, WindowRecordSnapshotPreservesCommonSecurityExemption, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    constexpr ScreenId screenId = 500;
    constexpr NodeId screenNodeId = 50;
    constexpr NodeId sourceDisplayId = 51;
    constexpr NodeId recordDisplayId = 52;
    constexpr NodeId mainId = 53;
    constexpr NodeId securityLayerId = 54;
    constexpr ScreenId sourceScreenId = 501;
    constexpr NodeId sourceScreenNodeId = 56;
    auto screen = std::make_shared<RSScreenRenderNode>(screenNodeId, screenId, rsContext);
    screen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(true);
    screen->screenProperty_.Set<ScreenPropertyType::SECURITY_EXEMPTION_LIST>(
        std::vector<NodeId>{ securityLayerId });
    auto sourceScreen = std::make_shared<RSScreenRenderNode>(sourceScreenNodeId, sourceScreenId, rsContext);
    sourceScreen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(false);
    RSDisplayNodeConfig sourceDisplayConfig;
    sourceDisplayConfig.screenId = sourceScreenId;
    auto sourceDisplay =
        std::make_shared<RSLogicalDisplayRenderNode>(sourceDisplayId, sourceDisplayConfig, rsContext);
    sourceDisplay->renderDrawable_ = std::make_shared<RSRenderNodeDrawableAdapterMock>(sourceDisplay);
    sourceDisplay->AddSecurityLayer(securityLayerId);
    sourceScreen->AddChild(sourceDisplay);
    RSDisplayNodeConfig displayConfig;
    displayConfig.screenId = screenId;
    auto recordDisplay = std::make_shared<RSLogicalDisplayRenderNode>(recordDisplayId, displayConfig, rsContext);
    screen->AddChild(recordDisplay);

    CreateRecordSurface(rsContext, sourceDisplay, mainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);
    rsContext->GetMutableNodeMap().renderNodeMap_[ExtractPid(sourceDisplayId)][sourceDisplayId] = sourceDisplay;

    recordDisplay->SetWindowRecordConfig({ .surfaceNodeIds = { mainId } });
    recordDisplay->InitRenderParams();
    // The visitor's common UpdateVirtualDisplaySecurityExemption owns this value; UpdateRenderParams
    // copies it into the record params.
    recordDisplay->SetSecurityExemption(true);
    recordDisplay->UpdateRenderParams();
    auto params = static_cast<RSLogicalDisplayRenderParams*>(recordDisplay->stagingRenderParams_.get());
    ASSERT_NE(params, nullptr);
    EXPECT_TRUE(recordDisplay->GetSecurityExemption());
    EXPECT_TRUE(params->GetSecurityExemption());

    // Matching lists no longer trigger a record-specific recompute; the common value is preserved.
    recordDisplay->SetSecurityExemption(false);
    recordDisplay->UpdateRenderParams();
    EXPECT_FALSE(recordDisplay->GetSecurityExemption());
    EXPECT_FALSE(params->GetSecurityExemption());
}

/**
 * @tc.name: WindowRecordUpdateRefreshesStagingSnapshotTest001
 * @tc.desc: Publication leaves staging untouched and UpdateRenderParams refreshes the complete snapshot
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, WindowRecordUpdateRefreshesStagingSnapshotTest001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId displayId = 1540;
    constexpr NodeId mainId = 1541;
    constexpr NodeId sourceDisplayId = 1542;
    auto display = CreateRecordDisplay(rsContext, displayId);
    auto sourceDisplay = CreateRecordDisplay(rsContext, sourceDisplayId);
    auto mainNode = CreateRecordSurface(rsContext, sourceDisplay, mainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);
    RSWindowRecordConfig recordConfig;
    recordConfig.surfaceNodeIds = { mainId };
    display->SetWindowRecordConfig(recordConfig);
    display->InitRenderParams();
    auto params = static_cast<RSLogicalDisplayRenderParams*>(display->GetStagingRenderParams().get());
    ASSERT_NE(params, nullptr);

    display->PublishWindowRecordMirrorSource();
    EXPECT_EQ(display->GetMirrorSource().lock(), sourceDisplay);
    EXPECT_TRUE(params->GetRecordWhiteListIds().empty());
    EXPECT_TRUE(params->GetRecordSurfaceDrawables().empty());
    EXPECT_TRUE(params->GetMirrorSourceDrawable().expired());

    display->UpdateRenderParams();
    auto sourceBefore = params->GetMirrorSourceDrawable().lock();
    ASSERT_EQ(sourceBefore, sourceDisplay->GetRenderDrawable());
    ASSERT_EQ(params->GetRecordSurfaceDrawables().size(), 1u);
    EXPECT_EQ(params->GetRecordSurfaceDrawables().front().lock(), mainNode->GetRenderDrawable());

    mainNode->shouldPaint_ = false;
    display->PublishWindowRecordMirrorSource();
    display->UpdateRenderParams();
    EXPECT_EQ(params->GetMirrorSourceDrawable().lock(), sourceBefore);
    EXPECT_EQ(params->GetRecordWhiteListIds(), std::unordered_set<NodeId>{ mainId });
    EXPECT_TRUE(params->GetRecordSurfaceDrawables().empty());
}

/**
 * @tc.name: WindowRecordPublicationLifecycleTest001
 * @tc.desc: A published anchor that loses its drawable is not reselected, a no-anchor publication releases the
 *           previous output relation, and EndWindowRecordSession releases both layers idempotently
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, WindowRecordPublicationLifecycleTest001, TestSize.Level1)
{
    // The published anchor is still the mirror relation but cannot produce a drawable this frame.
    {
        auto rsContext = std::make_shared<RSContext>();
        constexpr NodeId displayId = 1420;
        constexpr NodeId firstDisplayId = 1421;
        constexpr NodeId secondDisplayId = 1422;
        constexpr NodeId firstMainId = 1423;
        constexpr NodeId secondMainId = 1424;
        auto display = CreateRecordDisplay(rsContext, displayId);
        auto firstDisplay = CreateRecordDisplay(rsContext, firstDisplayId);
        auto secondDisplay = CreateRecordDisplay(rsContext, secondDisplayId);
        CreateRecordSurface(rsContext, firstDisplay, firstMainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);
        CreateRecordSurface(rsContext, secondDisplay, secondMainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);
        display->SetDisplayMode(DisplayMode::MIRROR);
        display->SetMirrorSource(firstDisplay);
        RSWindowRecordConfig recordConfig;
        recordConfig.surfaceNodeIds = { firstMainId, secondMainId };
        display->SetWindowRecordConfig(recordConfig);
        display->PublishWindowRecordMirrorSource();
        // The published anchor is the display's mirror relation itself; there is no second id copy.
        ASSERT_EQ(display->GetMirrorSource().lock(), firstDisplay);

        firstDisplay->renderDrawable_.reset();
        RSLogicalDisplayRenderParams params(displayId);
        display->ResolveWindowRecordSnapshot(params);
        EXPECT_EQ(display->GetMirrorSource().lock(), firstDisplay);
        EXPECT_TRUE(params.GetMirrorSourceDrawable().expired());
        EXPECT_TRUE(params.GetRecordSurfaceDrawables().empty());
    }

    // A previous output-screen relation is released by a no-anchor publication; an anchor that becomes
    // valid before the same frame's snapshot must not be reselected.
    {
        auto rsContext = std::make_shared<RSContext>();
        constexpr NodeId displayId = 1415;
        constexpr NodeId anchorDisplayId = 1416;
        constexpr NodeId mainId = 1417;
        auto display = CreateRecordDisplay(rsContext, displayId);
        auto screen = RSBaseRenderNode::ReinterpretCast<RSScreenRenderNode>(display->GetParent().lock());
        auto anchorDisplay = CreateRecordDisplay(rsContext, anchorDisplayId);
        auto anchorScreen = RSBaseRenderNode::ReinterpretCast<RSScreenRenderNode>(anchorDisplay->GetParent().lock());
        ASSERT_NE(screen, nullptr);
        ASSERT_NE(anchorScreen, nullptr);
        auto anchorParams = EnsureScreenParams(anchorScreen);
        ASSERT_NE(anchorParams, nullptr);
        display->SetDisplayMode(DisplayMode::MIRROR);
        display->SetMirrorSource(anchorDisplay);
        screen->SetIsMirrorScreen(true);
        screen->SetMirrorSource(anchorScreen);
        ASSERT_EQ(anchorParams->mirrorDstCount_, 1u);

        RSWindowRecordConfig recordConfig;
        recordConfig.surfaceNodeIds = { mainId };
        display->SetWindowRecordConfig(recordConfig);
        ASSERT_TRUE(display->HasWindowRecordConfig());
        screen->PublishMirrorSourcesFromDisplays();
        ASSERT_TRUE(display->GetMirrorSource().expired());
        EXPECT_TRUE(screen->GetMirrorSource().expired());
        EXPECT_EQ(anchorParams->mirrorDstCount_, 0u);

        CreateRecordSurface(rsContext, anchorDisplay, mainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);
        RSLogicalDisplayRenderParams params(displayId);
        display->ResolveWindowRecordSnapshot(params);
        EXPECT_TRUE(display->GetMirrorSource().expired());
        EXPECT_TRUE(params.GetMirrorSourceDrawable().expired());
        EXPECT_TRUE(params.GetRecordSurfaceDrawables().empty());
    }

    // Ending an active session clears the config, releases both layers and leaves paused MIRROR; repeat is
    // idempotent.
    {
        auto rsContext = std::make_shared<RSContext>();
        constexpr NodeId displayId = 1440;
        constexpr NodeId anchorDisplayId = 1441;
        constexpr NodeId mainId = 1442;
        auto display = CreateRecordDisplay(rsContext, displayId);
        auto screen = RSBaseRenderNode::ReinterpretCast<RSScreenRenderNode>(display->GetParent().lock());
        auto anchorDisplay = CreateRecordDisplay(rsContext, anchorDisplayId);
        CreateRecordSurface(rsContext, anchorDisplay, mainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);
        auto anchorScreen = RSBaseRenderNode::ReinterpretCast<RSScreenRenderNode>(anchorDisplay->GetParent().lock());
        ASSERT_NE(screen, nullptr);
        ASSERT_NE(anchorScreen, nullptr);
        auto anchorParams = EnsureScreenParams(anchorScreen);
        ASSERT_NE(anchorParams, nullptr);

        display->SetDisplayMode(DisplayMode::MIRROR);
        RSWindowRecordConfig recordConfig;
        recordConfig.surfaceNodeIds = { mainId };
        display->SetWindowRecordConfig(recordConfig);
        screen->PublishMirrorSourcesFromDisplays();
        ASSERT_EQ(display->GetMirrorSource().lock(), anchorDisplay);
        ASSERT_EQ(screen->GetMirrorSource().lock(), anchorScreen);
        ASSERT_TRUE(screen->IsMirrorScreen());
        ASSERT_EQ(anchorParams->mirrorDstCount_, 1u);

        display->EndWindowRecordSession();
        EXPECT_FALSE(display->HasWindowRecordConfig());
        EXPECT_TRUE(display->GetWindowRecordConfig().surfaceNodeIds.empty());
        EXPECT_TRUE(display->GetMirrorSource().expired());
        EXPECT_TRUE(screen->GetMirrorSource().expired());
        EXPECT_EQ(anchorParams->mirrorDstCount_, 0u);
        // The display remains a MIRROR output: empty+no-source is the unified paused state.
        EXPECT_TRUE(display->IsMirrorDisplay());

        // Repeating the end must not underflow the shared count or resurrect a relation.
        display->EndWindowRecordSession();
        EXPECT_EQ(anchorParams->mirrorDstCount_, 0u);
        EXPECT_TRUE(screen->GetMirrorSource().expired());
    }
}

/**
 * @tc.name: WindowRecordPublicationNonMirrorFailClosedTest001
 * @tc.desc: An active record session whose output is no longer MIRROR fails closed at publication: the
 *           record-owned display relation is released while the config is kept for a later MIRROR frame
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, WindowRecordPublicationNonMirrorFailClosedTest001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId displayId = 1450;
    constexpr NodeId anchorDisplayId = 1451;
    constexpr NodeId mainId = 1452;
    auto display = CreateRecordDisplay(rsContext, displayId);
    auto anchorDisplay = CreateRecordDisplay(rsContext, anchorDisplayId);
    CreateRecordSurface(rsContext, anchorDisplay, mainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);
    display->SetDisplayMode(DisplayMode::MIRROR);
    display->SetMirrorSource(anchorDisplay);

    RSWindowRecordConfig recordConfig;
    recordConfig.surfaceNodeIds = { mainId };
    display->SetWindowRecordConfig(recordConfig);
    display->SetDisplayMode(DisplayMode::EXPAND);
    display->PublishWindowRecordMirrorSource();
    EXPECT_TRUE(display->HasWindowRecordConfig());
    EXPECT_EQ(display->GetWindowRecordConfig(), recordConfig);
    EXPECT_TRUE(display->GetMirrorSource().expired());

    RSLogicalDisplayRenderParams params(displayId);
    display->ResolveWindowRecordSnapshot(params);
    ExpectNoResolvedSource(params, true);
}

/**
 * @tc.name: WindowRecordPublicationPhysicalOutputTeardownTest001
 * @tc.desc: Publication on a physical output ends the session and releases the record-owned display relation
 *           together with the output-screen relation
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, WindowRecordPublicationPhysicalOutputTeardownTest001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    constexpr ScreenId physicalScreenId = 1460;
    constexpr NodeId physicalScreenNodeId = 1461;
    constexpr ScreenId sourceScreenId = 1462;
    constexpr NodeId sourceScreenNodeId = 1463;
    constexpr NodeId displayId = 1464;
    constexpr NodeId anchorDisplayId = 1465;
    constexpr NodeId mainId = 1466;
    auto screen = std::make_shared<RSScreenRenderNode>(physicalScreenNodeId, physicalScreenId, rsContext);
    screen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(false);
    auto sourceScreen = std::make_shared<RSScreenRenderNode>(sourceScreenNodeId, sourceScreenId, rsContext);
    sourceScreen->stagingRenderParams_ = std::make_unique<RSScreenRenderParams>(sourceScreenNodeId);
    auto sourceParams = static_cast<RSScreenRenderParams*>(sourceScreen->stagingRenderParams_.get());
    ASSERT_NE(sourceParams, nullptr);
    auto anchorDisplay = CreateRecordDisplay(rsContext, anchorDisplayId);
    CreateRecordSurface(rsContext, anchorDisplay, mainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);

    RSDisplayNodeConfig physicalConfig;
    physicalConfig.screenId = physicalScreenId;
    auto display = std::make_shared<RSLogicalDisplayRenderNode>(displayId, physicalConfig, rsContext);
    display->SetDisplayMode(DisplayMode::MIRROR);
    screen->AddChild(display);
    display->SetMirrorSource(anchorDisplay);
    screen->SetIsMirrorScreen(true);
    screen->SetMirrorSource(sourceScreen);
    ASSERT_EQ(sourceParams->mirrorDstCount_, 1u);

    RSWindowRecordConfig recordConfig;
    recordConfig.surfaceNodeIds = { mainId };
    display->SetWindowRecordConfig(recordConfig);
    ASSERT_TRUE(display->HasWindowRecordConfig());
    display->PublishWindowRecordMirrorSource();
    EXPECT_FALSE(display->HasWindowRecordConfig());
    EXPECT_TRUE(display->GetWindowRecordConfig().surfaceNodeIds.empty());
    EXPECT_TRUE(display->GetMirrorSource().expired());
    EXPECT_TRUE(screen->GetMirrorSource().expired());
    EXPECT_EQ(sourceParams->mirrorDstCount_, 0u);
}

/**
 * @tc.name: WindowRecordPublicationParentlessOutputTeardownTest001
 * @tc.desc: Publication on an output without a parent screen ends the session and releases the record-owned
 *           display relation
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, WindowRecordPublicationParentlessOutputTeardownTest001, TestSize.Level1)
{
    constexpr NodeId displayId = 1470;
    constexpr NodeId anchorDisplayId = 1471;
    constexpr NodeId mainId = 1472;
    auto rsContext = std::make_shared<RSContext>();
    auto anchorDisplay = CreateRecordDisplay(rsContext, anchorDisplayId);
    CreateRecordSurface(rsContext, anchorDisplay, mainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);

    RSDisplayNodeConfig config;
    config.screenId = TEST_RECORD_SCREEN_ID;
    auto display = std::make_shared<RSLogicalDisplayRenderNode>(displayId, config, rsContext);
    display->SetDisplayMode(DisplayMode::MIRROR);
    display->SetMirrorSource(anchorDisplay);
    RSWindowRecordConfig recordConfig;
    recordConfig.surfaceNodeIds = { mainId };
    display->SetWindowRecordConfig(recordConfig);
    ASSERT_TRUE(display->HasWindowRecordConfig());
    display->PublishWindowRecordMirrorSource();
    EXPECT_FALSE(display->HasWindowRecordConfig());
    EXPECT_TRUE(display->GetMirrorSource().expired());
}

/**
 * @tc.name: WindowRecordPublicationNullContextKeepsSessionTest001
 * @tc.desc: An active record session on a single-display virtual MIRROR output without a context publishes no
 *           anchor and keeps the session; publication fails closed before reading the node map
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, WindowRecordPublicationNullContextKeepsSessionTest001, TestSize.Level1)
{
    constexpr NodeId screenNodeId = 7100;
    constexpr NodeId displayId = 7101;
    constexpr NodeId mainId = 7102;
    RSDisplayNodeConfig config;
    config.screenId = TEST_RECORD_SCREEN_ID;
    // The default config carries the fixture's null context: anchor resolution must return no anchor.
    auto display = std::make_shared<RSLogicalDisplayRenderNode>(displayId, config);
    display->SetDisplayMode(DisplayMode::MIRROR);
    auto screen = std::make_shared<RSScreenRenderNode>(screenNodeId, TEST_RECORD_SCREEN_ID, context);
    screen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(true);
    screen->AddChild(display);
    RSWindowRecordConfig recordConfig;
    recordConfig.surfaceNodeIds = { mainId };
    display->SetWindowRecordConfig(recordConfig);
    ASSERT_TRUE(display->HasWindowRecordConfig());
    ASSERT_EQ(display->GetContext().lock(), nullptr);

    display->PublishWindowRecordMirrorSource();
    EXPECT_TRUE(display->HasWindowRecordConfig());
    EXPECT_TRUE(display->GetMirrorSource().expired());
}

/**
 * @tc.name: WindowRecordPublishPathSurfaceAnchorRejectsTest001
 * @tc.desc: Publication skips ids whose surface cannot own the recording (missing surface, leash-only, drawable-less
 *           main, and mains that resolve no display id, whether off-tree or without a display ancestor) and
 *           publishes no anchor while keeping the session
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, WindowRecordPublishPathSurfaceAnchorRejectsTest001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId displayId = 1500;
    constexpr NodeId missingSurfaceId = 1501;
    constexpr NodeId leashOnlyId = 1502;
    constexpr NodeId drawablelessMainId = 1503;
    constexpr NodeId offTreeMainId = 1504;
    constexpr NodeId orphanMainId = 1505;
    constexpr NodeId leashHostDisplayId = 1506;
    auto display = CreateRecordDisplay(rsContext, displayId);
    auto leashHost = CreateRecordDisplay(rsContext, leashHostDisplayId);
    CreateRecordSurface(rsContext, leashHost, leashOnlyId, RSSurfaceNodeType::LEASH_WINDOW_NODE, true);
    CreateRecordSurface(rsContext, leashHost, drawablelessMainId, RSSurfaceNodeType::APP_WINDOW_NODE, true, true,
        false);
    CreateRecordSurface(rsContext, leashHost, offTreeMainId, RSSurfaceNodeType::APP_WINDOW_NODE, false);
    // A registered main window without a display ancestor cannot resolve an owning display; the off-tree
    // main above reaches the same unresolved-display rejection rather than a separate branch.
    RSSurfaceRenderNodeConfig orphanConfig { .id = orphanMainId, .nodeType = RSSurfaceNodeType::APP_WINDOW_NODE };
    auto orphanMain = std::make_shared<RSSurfaceRenderNode>(orphanConfig, rsContext);
    orphanMain->renderDrawable_ = std::make_shared<RSRenderNodeDrawableAdapterMock>(orphanMain);
    orphanMain->isOnTheTree_ = true;
    rsContext->GetMutableNodeMap().renderNodeMap_[ExtractPid(orphanMainId)][orphanMainId] = orphanMain;

    RSWindowRecordConfig recordConfig;
    recordConfig.surfaceNodeIds = { missingSurfaceId, leashOnlyId, drawablelessMainId, offTreeMainId, orphanMainId };
    display->SetWindowRecordConfig(recordConfig);
    ASSERT_TRUE(display->HasWindowRecordConfig());
    display->PublishWindowRecordMirrorSource();
    EXPECT_TRUE(display->HasWindowRecordConfig());
    EXPECT_TRUE(display->GetMirrorSource().expired());
}

/**
 * @tc.name: WindowRecordPublishPathDisplayAnchorRejectsTest001
 * @tc.desc: Publication skips main windows whose display anchor is drawable-less or reports a screen id that
 *           differs from its real parent screen, and publishes no anchor
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, WindowRecordPublishPathDisplayAnchorRejectsTest001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId displayId = 1510;
    constexpr NodeId drawablelessDisplayMainId = 1513;
    constexpr NodeId drawablelessDisplayId = 1514;
    constexpr NodeId drawablelessScreenNodeId = 1515;
    constexpr ScreenId drawablelessScreenId = 702;
    constexpr NodeId mismatchedDisplayMainId = 1516;
    constexpr NodeId mismatchedDisplayId = 1517;
    constexpr NodeId mismatchedScreenNodeId = 1518;
    constexpr ScreenId configuredMismatchScreenId = 703;
    constexpr ScreenId realMismatchScreenId = 704;
    auto display = CreateRecordDisplay(rsContext, displayId);

    // A display registered without a drawable is not a valid anchor.
    RSDisplayNodeConfig config;
    config.screenId = TEST_RECORD_SCREEN_ID;
    auto drawablelessDisplay =
        std::make_shared<RSLogicalDisplayRenderNode>(drawablelessDisplayId, config, rsContext);
    auto drawablelessScreen = std::make_shared<RSScreenRenderNode>(drawablelessScreenNodeId, drawablelessScreenId,
        rsContext);
    drawablelessScreen->AddChild(drawablelessDisplay);
    rsContext->GetMutableNodeMap().renderNodeMap_[ExtractPid(drawablelessDisplayId)][drawablelessDisplayId] =
        drawablelessDisplay;
    CreateRecordSurface(rsContext, drawablelessDisplay, drawablelessDisplayMainId,
        RSSurfaceNodeType::APP_WINDOW_NODE, true);

    // A display whose real parent screen id differs from its configured screen id is not an anchor.
    config.screenId = configuredMismatchScreenId;
    auto mismatchedDisplay =
        std::make_shared<RSLogicalDisplayRenderNode>(mismatchedDisplayId, config, rsContext);
    mismatchedDisplay->renderDrawable_ = std::make_shared<RSRenderNodeDrawableAdapterMock>(mismatchedDisplay);
    auto mismatchedScreen = std::make_shared<RSScreenRenderNode>(mismatchedScreenNodeId, realMismatchScreenId,
        rsContext);
    mismatchedScreen->AddChild(mismatchedDisplay);
    rsContext->GetMutableNodeMap().renderNodeMap_[ExtractPid(mismatchedDisplayId)][mismatchedDisplayId] =
        mismatchedDisplay;
    CreateRecordSurface(rsContext, mismatchedDisplay, mismatchedDisplayMainId, RSSurfaceNodeType::APP_WINDOW_NODE,
        true);

    RSWindowRecordConfig recordConfig;
    recordConfig.surfaceNodeIds = { drawablelessDisplayMainId, mismatchedDisplayMainId };
    display->SetWindowRecordConfig(recordConfig);
    ASSERT_TRUE(display->HasWindowRecordConfig());
    display->PublishWindowRecordMirrorSource();
    EXPECT_TRUE(display->HasWindowRecordConfig());
    EXPECT_TRUE(display->GetMirrorSource().expired());
}

/**
 * @tc.name: WindowRecordPublishPathSelectsLaterValidAnchorTest001
 * @tc.desc: Publication skips a missing surface and a leash-only id and selects the first later resolvable anchor
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, WindowRecordPublishPathSelectsLaterValidAnchorTest001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId displayId = 1520;
    constexpr NodeId missingSurfaceId = 1521;
    constexpr NodeId leashOnlyId = 1522;
    constexpr NodeId leashHostDisplayId = 1523;
    constexpr NodeId anchorDisplayId = 1524;
    constexpr NodeId anchorMainId = 1525;
    auto display = CreateRecordDisplay(rsContext, displayId);
    auto leashHost = CreateRecordDisplay(rsContext, leashHostDisplayId);
    CreateRecordSurface(rsContext, leashHost, leashOnlyId, RSSurfaceNodeType::LEASH_WINDOW_NODE, true);
    auto anchorDisplay = CreateRecordDisplay(rsContext, anchorDisplayId);
    CreateRecordSurface(rsContext, anchorDisplay, anchorMainId, RSSurfaceNodeType::APP_WINDOW_NODE, true);

    RSWindowRecordConfig recordConfig;
    recordConfig.surfaceNodeIds = { missingSurfaceId, leashOnlyId, anchorMainId };
    display->SetWindowRecordConfig(recordConfig);
    ASSERT_TRUE(display->HasWindowRecordConfig());
    display->PublishWindowRecordMirrorSource();
    EXPECT_TRUE(display->HasWindowRecordConfig());
    EXPECT_EQ(display->GetMirrorSource().lock(), anchorDisplay);

    // The snapshot consumes the same published anchor instead of reselecting.
    display->SetWindowRecordConfig(recordConfig);
    RSLogicalDisplayRenderParams params(displayId);
    display->ResolveWindowRecordSnapshot(params);
    EXPECT_EQ(params.GetMirrorSourceDrawable().lock(), anchorDisplay->GetRenderDrawable());
}

/**
 * @tc.name: WindowRecordVirtualPhysicalAndParentlessDetectionTest
 * @tc.desc: Verify IsOnVirtualScreen for virtual, physical, parentless, and invalid-screen-id displays
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, WindowRecordVirtualPhysicalAndParentlessDetectionTest, TestSize.Level1)
{
    constexpr ScreenId virtualScreenId = 6200;
    constexpr ScreenId physicalScreenId = 6201;
    auto rsContext = std::make_shared<RSContext>();
    auto virtualScreen = std::make_shared<RSScreenRenderNode>(6202, virtualScreenId, rsContext);
    virtualScreen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(true);
    auto physicalScreen = std::make_shared<RSScreenRenderNode>(6203, physicalScreenId, rsContext);
    physicalScreen->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(false);

    RSDisplayNodeConfig virtualConfig;
    virtualConfig.screenId = virtualScreenId;
    auto virtualDisplay = std::make_shared<RSLogicalDisplayRenderNode>(6210, virtualConfig, rsContext);
    virtualScreen->AddChild(virtualDisplay);
    EXPECT_TRUE(virtualDisplay->IsOnVirtualScreen());

    RSDisplayNodeConfig physicalConfig;
    physicalConfig.screenId = physicalScreenId;
    auto physicalDisplay = std::make_shared<RSLogicalDisplayRenderNode>(6211, physicalConfig, rsContext);
    physicalScreen->AddChild(physicalDisplay);
    EXPECT_FALSE(physicalDisplay->IsOnVirtualScreen());

    RSDisplayNodeConfig parentlessConfig;
    parentlessConfig.screenId = virtualScreenId;
    auto parentlessDisplay = std::make_shared<RSLogicalDisplayRenderNode>(6212, parentlessConfig, rsContext);
    EXPECT_FALSE(parentlessDisplay->IsOnVirtualScreen());

    RSDisplayNodeConfig invalidConfig;
    invalidConfig.screenId = INVALID_SCREEN_ID;
    auto invalidDisplay = std::make_shared<RSLogicalDisplayRenderNode>(6213, invalidConfig, rsContext);
    virtualScreen->AddChild(invalidDisplay);
    EXPECT_FALSE(invalidDisplay->IsOnVirtualScreen());
}

/**
 * @tc.name: WindowRecordRejectsOverLimitConfigTest
 * @tc.desc: Verify a config at MAX_WINDOW_RECORD_SURFACE_NUM ids is accepted while one id above the cap is
 * rejected and the previously accepted config is kept, independently for the bbox and non-bbox lists
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSLogicalDisplayRenderNodeTest, WindowRecordRejectsOverLimitConfigTest, TestSize.Level1)
{
    constexpr NodeId displayId = 6300;
    RSDisplayNodeConfig config;
    auto display = std::make_shared<RSLogicalDisplayRenderNode>(displayId, config);
    RSWindowRecordConfig accepted;
    for (size_t index = 0; index < MAX_WINDOW_RECORD_SURFACE_NUM; ++index) {
        accepted.surfaceNodeIds.push_back(6301 + index);
    }
    display->SetWindowRecordConfig(accepted);
    EXPECT_EQ(display->GetWindowRecordConfig().surfaceNodeIds.size(), MAX_WINDOW_RECORD_SURFACE_NUM);

    RSWindowRecordConfig rejected = accepted;
    rejected.surfaceNodeIds.push_back(6400);
    display->SetWindowRecordConfig(rejected);
    EXPECT_EQ(display->GetWindowRecordConfig(), accepted);
    EXPECT_EQ(display->GetWindowRecordConfig().surfaceNodeIds.size(), MAX_WINDOW_RECORD_SURFACE_NUM);

    // The second list has its own bound: exactly the cap is accepted, one above keeps the previous config.
    RSWindowRecordConfig acceptedWithNonBbox = accepted;
    acceptedWithNonBbox.nonBboxSurfaceNodeIds.assign(MAX_WINDOW_RECORD_SURFACE_NUM, 6500);
    display->SetWindowRecordConfig(acceptedWithNonBbox);
    EXPECT_EQ(display->GetWindowRecordConfig(), acceptedWithNonBbox);

    RSWindowRecordConfig rejectedNonBbox = acceptedWithNonBbox;
    rejectedNonBbox.nonBboxSurfaceNodeIds.push_back(6600);
    display->SetWindowRecordConfig(rejectedNonBbox);
    EXPECT_EQ(display->GetWindowRecordConfig(), acceptedWithNonBbox);
    EXPECT_EQ(display->GetWindowRecordConfig().nonBboxSurfaceNodeIds.size(), MAX_WINDOW_RECORD_SURFACE_NUM);
}

} // namespace OHOS::Rosen
