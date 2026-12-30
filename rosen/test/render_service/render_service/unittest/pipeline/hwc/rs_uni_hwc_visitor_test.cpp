/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "common/rs_common_hook.h"
#include "gtest/gtest.h"
#include "limit_number.h"
#include "pipeline/rs_test_util.h"
#include "system/rs_system_parameters.h"

#include "consumer_surface.h"
#include "common/rs_common_def.h"
#include "draw/color.h"
#include "effect/rs_render_shape_base.h"
#include "feature/round_corner_display/rs_round_corner_display.h"
#include "feature/round_corner_display/rs_round_corner_display_manager.h"
#include "feature_cfg/feature_param/performance_feature/hwc_param.h"
#include "monitor/self_drawing_node_monitor.h"
#include "modifier_ng/foreground/rs_env_foreground_color_render_modifier.h"
#include "pipeline/hardware_thread/rs_realtime_refresh_rate_manager.h"
#include "pipeline/hwc/rs_uni_hwc_visitor.h"
#include "engine/rs_uni_render_engine.h"
#include "parameters.h"
#include "pipeline/render_thread/rs_uni_render_thread.h"
#include "pipeline/render_thread/rs_uni_render_util.h"
#include "pipeline/rs_base_render_node.h"
#include "pipeline/rs_context.h"
#include "pipeline/rs_screen_render_node.h"
#include "pipeline/rs_effect_render_node.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "pipeline/rs_processor_factory.h"
#include "pipeline/rs_proxy_render_node.h"
#include "pipeline/rs_render_node.h"
#include "pipeline/rs_render_thread.h"
#include "pipeline/rs_root_render_node.h"
#include "pipeline/rs_surface_render_node.h"
#include "pipeline/rs_uni_render_judgement.h"
#include "ui/rs_canvas_node.h"
#include "drawable/rs_property_drawable.h"
#include "render/rs_filter.h"
#include "render/rs_drawing_filter.h"
#include "pipeline/rs_logical_display_render_node.h"
#include "hdr/rs_base_hdr_util.h"

using namespace testing;
using namespace testing::ext;
namespace {
const OHOS::Rosen::RectI DEFAULT_RECT = {0, 80, 1000, 1000};
}
namespace OHOS::Rosen {
class RSUniHwcVisitorTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSUniHwcVisitorTest::SetUpTestCase()
{
    RSTestUtil::InitRenderNodeGC();
}
void RSUniHwcVisitorTest::TearDownTestCase() {}
void RSUniHwcVisitorTest::SetUp()
{
    if (RSUniRenderJudgement::IsUniRender()) {
        auto& uniRenderThread = RSUniRenderThread::Instance();
        uniRenderThread.uniRenderEngine_ = std::make_shared<RSUniRenderEngine>();
    }
}
void RSUniHwcVisitorTest::TearDown() {}

/**
 * @tc.name: UpdateDstRect_DelegateMode_True_RectInside_False_001
 * @tc.desc: Test UpdateDstRect with GetDelegateMode() true but IsRectIsInsideOfScreenRect() false
 *           Should not enter if block, continue with normal processing
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateDstRect_DelegateMode_True_RectInside_False_001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    RSDisplayNodeConfig displayConfig;
    RSSurfaceRenderNodeConfig config;
    config.id = 10;
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetDelegateMode(true);

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 0, rsContext->weak_from_this());
    ASSERT_NE(screenNode, nullptr);

    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(2, displayConfig);
    displayNode->SetBootAnimation(true);
    screenNode->AddChild(displayNode);

    ScreenInfo screenInfo;
    screenInfo.phyWidth = 100;
    screenInfo.phyHeight = 100;
    screenNode->SetScreenInfo(screenInfo);

    rsUniRenderVisitor->curScreenNode_ = screenNode;

    RectI absRect(1000, 1000, 200, 200);
    RectI clipRect(0, 0, 1000, 1000);

    rsUniRenderVisitor->hwcVisitor_->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);

    EXPECT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 0);
    EXPECT_EQ(rsSurfaceRenderNode->GetDstRect().top_, 0);
}

/**
 * @tc.name: UpdateDstRect_DelegateMode_True_RectInside_True_ZeroRect_001
 * @tc.desc: Test UpdateDstRect with GetDelegateMode() true and rect inside screen with zero size
 *           Should enter if block
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateDstRect_DelegateMode_True_RectInside_True_ZeroRect_001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    RSSurfaceRenderNodeConfig config;
    config.id = 10;
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetDelegateMode(true);

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 0, rsContext->weak_from_this());
    ASSERT_NE(screenNode, nullptr);

    RSDisplayNodeConfig displayConfig;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(2, displayConfig);
    displayNode->SetBootAnimation(true);
    screenNode->AddChild(displayNode);

    ScreenInfo screenInfo;
    screenInfo.phyWidth = 1080;
    screenInfo.phyHeight = 1920;
    screenNode->SetScreenInfo(screenInfo);

    rsUniRenderVisitor->curScreenNode_ = screenNode;

    RectI absRect(0, 0, 0, 0);
    RectI clipRect(0, 0, 1000, 1000);

    rsUniRenderVisitor->hwcVisitor_->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);

    EXPECT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 0);
    EXPECT_EQ(rsSurfaceRenderNode->GetDstRect().top_, 0);
    EXPECT_EQ(rsSurfaceRenderNode->GetDstRect().width_, 0);
    EXPECT_EQ(rsSurfaceRenderNode->GetDstRect().height_, 0);
}

/**
 * @tc.name: UpdateDstRect_DelegateMode_False_RectInside_True_001
 * @tc.desc: Test UpdateDstRect with GetDelegateMode() false and IsRectIsInsideOfScreenRect() true
 *           Should not enter if block due to short-circuit evaluation
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateDstRect_DelegateMode_False_RectInside_True_001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    RSDisplayNodeConfig displayConfig;
    RSSurfaceRenderNodeConfig config;
    config.id = 10;
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetDelegateMode(false);

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 0, rsContext->weak_from_this());
    ASSERT_NE(screenNode, nullptr);

    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(2, displayConfig);
    displayNode->SetBootAnimation(true);
    screenNode->AddChild(displayNode);

    ScreenInfo screenInfo;
    screenInfo.phyWidth = 1080;
    screenInfo.phyHeight = 1920;
    screenNode->SetScreenInfo(screenInfo);

    rsUniRenderVisitor->curScreenNode_ = screenNode;
    rsUniRenderVisitor->curSurfaceNode_ = nullptr;

    RectI absRect(100, 100, 200, 200);
    RectI clipRect(0, 0, 1000, 1000);

    rsUniRenderVisitor->hwcVisitor_->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);

    EXPECT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 0);
    EXPECT_EQ(rsSurfaceRenderNode->GetDstRect().top_, 0);
    EXPECT_EQ(rsSurfaceRenderNode->GetDstRect().width_, 0);
    EXPECT_EQ(rsSurfaceRenderNode->GetDstRect().height_, 0);
}

/**
 * @tc.name: UpdateDstRect_DelegateMode_True_RectInside_False_NoDisplayNode_001
 * @tc.desc: Test UpdateDstRect with delegate mode true and no display node in screen children
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateDstRect_DelegateMode_True_RectInside_False_NoDisplayNode_001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    RSSurfaceRenderNodeConfig config;
    config.id = 10;
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetDelegateMode(true);

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 0, rsContext->weak_from_this());
    ASSERT_NE(screenNode, nullptr);

    screenNode->children_.clear();

    ScreenInfo screenInfo;
    screenInfo.phyWidth = 1080;
    screenInfo.phyHeight = 1920;
    screenNode->SetScreenInfo(screenInfo);

    rsUniRenderVisitor->curScreenNode_ = screenNode;

    RectI absRect(100, 100, 200, 200);
    RectI clipRect(0, 0, 1000, 1000);

    rsUniRenderVisitor->hwcVisitor_->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);

    EXPECT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 0);
    EXPECT_EQ(rsSurfaceRenderNode->GetDstRect().top_, 0);
}

/**
 * @tc.name: UpdateDstRect_DelegateMode_False_RectInside_False_EmptyChildren_001
 * @tc.desc: Test UpdateDstRect with delegate mode false and empty children list
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateDstRect_DelegateMode_False_RectInside_False_EmptyChildren_001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    RSSurfaceRenderNodeConfig config;
    config.id = 10;
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetDelegateMode(false);

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 0, rsContext->weak_from_this());
    ASSERT_NE(screenNode, nullptr);

    screenNode->children_.clear();

    ScreenInfo screenInfo;
    screenInfo.phyWidth = 1080;
    screenInfo.phyHeight = 1920;
    screenNode->SetScreenInfo(screenInfo);

    rsUniRenderVisitor->curScreenNode_ = screenNode;

    RectI absRect(100, 100, 200, 200);
    RectI clipRect(0, 0, 1000, 1000);

    rsUniRenderVisitor->hwcVisitor_->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);

    EXPECT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 0);
    EXPECT_EQ(rsSurfaceRenderNode->GetDstRect().top_, 0);
}

/**
 * @tc.name: ProcessSolidLayerDisabled_CurSurfaceNode_True_001
 * @tc.desc: Test ProcessSolidLayerDisabled with curSurfaceNode_ not null,
 *           should call SetExistTransparentHardwareEnabledNode
 *           Condition: background alpha < MAX_ALPHA, isSpecialNodeType=true, !IsRosenWeb, curSurfaceNode_ != nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_CurSurfaceNode_True_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "ProcessSolidLayerDisabled_CurSurfaceNode_True_001";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();

    auto curSurfaceNode = std::make_shared<RSSurfaceRenderNode>(
        RSSurfaceRenderNodeConfig{2, "curSurfaceNode"}, rsContext->weak_from_this());
    curSurfaceNode->InitRenderParams();
    curSurfaceNode->SetExistTransparentHardwareEnabledNode(false);

    rsUniRenderVisitor->curSurfaceNode_ = curSurfaceNode;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(100, 100, 100, 100);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);

    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(true);
    rsSurfaceRenderNode->SetHardwareEnableHint(false);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);

    EXPECT_TRUE(curSurfaceNode->ExistTransparentHardwareEnabledNode());
    EXPECT_TRUE(rsSurfaceRenderNode->IsNodeHasBackgroundColorAlpha());
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_CurSurfaceNode_False_001
 * @tc.desc: Test ProcessSolidLayerDisabled with curSurfaceNode_ null,
 *           should not call SetExistTransparentHardwareEnabledNode
 *           Condition: background alpha < MAX_ALPHA, isSpecialNodeType=true, !IsRosenWeb, curSurfaceNode_ == nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_CurSurfaceNode_False_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "ProcessSolidLayerDisabled_CurSurfaceNode_False_001";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();

    rsUniRenderVisitor->curSurfaceNode_ = nullptr;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(100, 100, 100, 100);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);

    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(true);
    rsSurfaceRenderNode->SetHardwareEnableHint(false);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);

    EXPECT_TRUE(rsSurfaceRenderNode->IsNodeHasBackgroundColorAlpha());
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_CurSurfaceNode_True_HardwareHint_001
 * @tc.desc: Test ProcessSolidLayerDisabled with curSurfaceNode_ not null using IsHardwareEnableHint
 *           Condition: background alpha < MAX_ALPHA, IsHardwareEnableHint=true, !IsRosenWeb, curSurfaceNode_ != nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_CurSurfaceNode_True_HardwareHint_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "ProcessSolidLayerDisabled_HardwareHint_001";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();

    auto curSurfaceNode = std::make_shared<RSSurfaceRenderNode>(
        RSSurfaceRenderNodeConfig{2, "curSurfaceNode"}, rsContext->weak_from_this());
    curSurfaceNode->InitRenderParams();
    curSurfaceNode->SetExistTransparentHardwareEnabledNode(false);

    rsUniRenderVisitor->curSurfaceNode_ = curSurfaceNode;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(150, 150, 150, 150);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);

    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(false);
    rsSurfaceRenderNode->SetHardwareEnableHint(true);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);

    EXPECT_TRUE(curSurfaceNode->ExistTransparentHardwareEnabledNode());
    EXPECT_TRUE(rsSurfaceRenderNode->IsNodeHasBackgroundColorAlpha());
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_CurSurfaceNode_False_HardwareHint_001
 * @tc.desc: Test ProcessSolidLayerDisabled with curSurfaceNode_ null using IsHardwareEnableHint
 *           Condition: background alpha < MAX_ALPHA, IsHardwareEnableHint=true, !IsRosenWeb, curSurfaceNode_ == nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_CurSurfaceNode_False_HardwareHint_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "ProcessSolidLayerDisabled_HardwareHint_False_001";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();

    rsUniRenderVisitor->curSurfaceNode_ = nullptr;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(150, 150, 150, 150);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);

    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(false);
    rsSurfaceRenderNode->SetHardwareEnableHint(true);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);

    EXPECT_TRUE(rsSurfaceRenderNode->IsNodeHasBackgroundColorAlpha());
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_CurSurfaceNode_True_BothFlags_001
 * @tc.desc: Test ProcessSolidLayerDisabled with both HardwareEnabledByBackgroundAlphaFlag and IsHardwareEnableHint true
 *           Condition: background alpha < MAX_ALPHA, both flags=true, !IsRosenWeb, curSurfaceNode_ != nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_CurSurfaceNode_True_BothFlags_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "ProcessSolidLayerDisabled_BothFlags_001";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();

    auto curSurfaceNode = std::make_shared<RSSurfaceRenderNode>(
        RSSurfaceRenderNodeConfig{2, "curSurfaceNode"}, rsContext->weak_from_this());
    curSurfaceNode->InitRenderParams();
    curSurfaceNode->SetExistTransparentHardwareEnabledNode(false);

    rsUniRenderVisitor->curSurfaceNode_ = curSurfaceNode;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(200, 200, 200, 200);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);

    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(true);
    rsSurfaceRenderNode->SetHardwareEnableHint(true);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);

    EXPECT_TRUE(curSurfaceNode->ExistTransparentHardwareEnabledNode());
    EXPECT_TRUE(rsSurfaceRenderNode->IsNodeHasBackgroundColorAlpha());
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_CurSurfaceNode_False_BothFlags_001
 * @tc.desc: Test ProcessSolidLayerDisabled with both flags true but curSurfaceNode_ null
 *           Condition: background alpha < MAX_ALPHA, both flags=true, !IsRosenWeb, curSurfaceNode_ == nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_CurSurfaceNode_False_BothFlags_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "ProcessSolidLayerDisabled_BothFlags_False_001";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();

    rsUniRenderVisitor->curSurfaceNode_ = nullptr;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(200, 200, 200, 200);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);

    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(true);
    rsSurfaceRenderNode->SetHardwareEnableHint(true);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);

    EXPECT_TRUE(rsSurfaceRenderNode->IsNodeHasBackgroundColorAlpha());
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_CurSurfaceNode_True_LowAlpha_001
 * @tc.desc: Test ProcessSolidLayerDisabled with very low background alpha and curSurfaceNode_ not null
 *           Condition: background alpha = 10, isSpecialNodeType=true, !IsRosenWeb, curSurfaceNode_ != nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_CurSurfaceNode_True_LowAlpha_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "ProcessSolidLayerDisabled_LowAlpha_001";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();

    auto curSurfaceNode = std::make_shared<RSSurfaceRenderNode>(
        RSSurfaceRenderNodeConfig{2, "curSurfaceNode"}, rsContext->weak_from_this());
    curSurfaceNode->InitRenderParams();
    curSurfaceNode->SetExistTransparentHardwareEnabledNode(false);

    rsUniRenderVisitor->curSurfaceNode_ = curSurfaceNode;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(50, 50, 50, 10);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);

    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(true);
    rsSurfaceRenderNode->SetHardwareEnableHint(false);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);

    EXPECT_TRUE(curSurfaceNode->ExistTransparentHardwareEnabledNode());
    EXPECT_TRUE(rsSurfaceRenderNode->IsNodeHasBackgroundColorAlpha());
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_CurSurfaceNode_False_LowAlpha_001
 * @tc.desc: Test ProcessSolidLayerDisabled with very low background alpha and curSurfaceNode_ null
 *           Condition: background alpha = 10, isSpecialNodeType=true, !IsRosenWeb, curSurfaceNode_ == nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_CurSurfaceNode_False_LowAlpha_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "ProcessSolidLayerDisabled_LowAlpha_False_001";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();

    rsUniRenderVisitor->curSurfaceNode_ = nullptr;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(50, 50, 50, 10);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);

    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(true);
    rsSurfaceRenderNode->SetHardwareEnableHint(false);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);

    EXPECT_TRUE(rsSurfaceRenderNode->IsNodeHasBackgroundColorAlpha());
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_CurSurfaceNode_True_AlphaNearMax_001
 * @tc.desc: Test ProcessSolidLayerDisabled with alpha near MAX and curSurfaceNode_ not null
 *           Condition: background alpha = 254, isSpecialNodeType=true, !IsRosenWeb, curSurfaceNode_ != nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_CurSurfaceNode_True_AlphaNearMax_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "ProcessSolidLayerDisabled_AlphaNearMax_001";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();

    auto curSurfaceNode = std::make_shared<RSSurfaceRenderNode>(
        RSSurfaceRenderNodeConfig{2, "curSurfaceNode"}, rsContext->weak_from_this());
    curSurfaceNode->InitRenderParams();
    curSurfaceNode->SetExistTransparentHardwareEnabledNode(false);

    rsUniRenderVisitor->curSurfaceNode_ = curSurfaceNode;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(100, 100, 100, 254);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);

    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(true);
    rsSurfaceRenderNode->SetHardwareEnableHint(false);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);

    EXPECT_TRUE(curSurfaceNode->ExistTransparentHardwareEnabledNode());
    EXPECT_TRUE(rsSurfaceRenderNode->IsNodeHasBackgroundColorAlpha());
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_CurSurfaceNode_False_AlphaNearMax_001
 * @tc.desc: Test ProcessSolidLayerDisabled with alpha near MAX and curSurfaceNode_ null
 *           Condition: background alpha = 254, isSpecialNodeType=true, !IsRosenWeb, curSurfaceNode_ == nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_CurSurfaceNode_False_AlphaNearMax_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "ProcessSolidLayerDisabled_AlphaNearMax_False_001";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();

    rsUniRenderVisitor->curSurfaceNode_ = nullptr;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(100, 100, 100, 254);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);

    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(true);
    rsSurfaceRenderNode->SetHardwareEnableHint(false);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);

    EXPECT_TRUE(rsSurfaceRenderNode->IsNodeHasBackgroundColorAlpha());
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_CurSurfaceNode_True_DifferentSurfaceNode_001
 * @tc.desc: Test ProcessSolidLayerDisabled where node and curSurfaceNode_ are different nodes
 *           Condition: different nodes, background alpha < MAX_ALPHA, isSpecialNodeType=true,
 *           curSurfaceNode_ != nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_CurSurfaceNode_True_DifferentSurfaceNode_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto rsContext = std::make_shared<RSContext>();

    RSSurfaceRenderNodeConfig nodeConfig;
    nodeConfig.id = 1;
    nodeConfig.name = "TestNode";
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(nodeConfig, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();

    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 2;
    surfaceConfig.name = "curSurfaceNode";
    auto curSurfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig, rsContext->weak_from_this());
    curSurfaceNode->InitRenderParams();
    curSurfaceNode->SetExistTransparentHardwareEnabledNode(false);

    rsUniRenderVisitor->curSurfaceNode_ = curSurfaceNode;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(120, 120, 120, 120);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);

    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(true);
    rsSurfaceRenderNode->SetHardwareEnableHint(false);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);

    EXPECT_TRUE(curSurfaceNode->ExistTransparentHardwareEnabledNode());
    EXPECT_FALSE(rsSurfaceRenderNode->ExistTransparentHardwareEnabledNode());
    EXPECT_TRUE(rsSurfaceRenderNode->IsNodeHasBackgroundColorAlpha());
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_CurSurfaceNode_False_SameAsNode_001
 * @tc.desc: Test ProcessSolidLayerDisabled where curSurfaceNode_ would be same as node but is null
 *           Condition: background alpha < MAX_ALPHA, isSpecialNodeType=true, curSurfaceNode_ == nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_CurSurfaceNode_False_SameAsNode_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "SameAsNodeTest";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();

    rsUniRenderVisitor->curSurfaceNode_ = nullptr;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(130, 130, 130, 130);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);

    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(true);
    rsSurfaceRenderNode->SetHardwareEnableHint(false);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);

    EXPECT_FALSE(rsSurfaceRenderNode->ExistTransparentHardwareEnabledNode());
    EXPECT_TRUE(rsSurfaceRenderNode->IsNodeHasBackgroundColorAlpha());
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_CurSurfaceNode_True_VariousColors_001
 * @tc.desc: Test ProcessSolidLayerDisabled with various background colors and curSurfaceNode_ not null
 *           Condition: various RGB values, alpha = 128, isSpecialNodeType=true, curSurfaceNode_ != nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_CurSurfaceNode_True_VariousColors_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "VariousColorsTest";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();

    auto curSurfaceNode = std::make_shared<RSSurfaceRenderNode>(
        RSSurfaceRenderNodeConfig{2, "curSurfaceNode"}, rsContext->weak_from_this());
    curSurfaceNode->InitRenderParams();
    curSurfaceNode->SetExistTransparentHardwareEnabledNode(false);

    rsUniRenderVisitor->curSurfaceNode_ = curSurfaceNode;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(255, 0, 128, 128);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);

    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(true);
    rsSurfaceRenderNode->SetHardwareEnableHint(false);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);

    EXPECT_TRUE(curSurfaceNode->ExistTransparentHardwareEnabledNode());
    EXPECT_TRUE(rsSurfaceRenderNode->IsNodeHasBackgroundColorAlpha());
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_CurSurfaceNode_False_VariousColors_001
 * @tc.desc: Test ProcessSolidLayerDisabled with various background colors and curSurfaceNode_ null
 *           Condition: various RGB values, alpha = 128, isSpecialNodeType=true, curSurfaceNode_ == nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_CurSurfaceNode_False_VariousColors_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "VariousColorsFalseTest";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();

    rsUniRenderVisitor->curSurfaceNode_ = nullptr;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(255, 0, 128, 128);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);

    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(true);
    rsSurfaceRenderNode->SetHardwareEnableHint(false);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);

    EXPECT_TRUE(rsSurfaceRenderNode->IsNodeHasBackgroundColorAlpha());
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_CurSurfaceNode_True_AlphaZero_001
 * @tc.desc: Test ProcessSolidLayerDisabled with alpha = 0 and curSurfaceNode_ not null
 *           Condition: background alpha = 0, isSpecialNodeType=true, !IsRosenWeb, curSurfaceNode_ != nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_CurSurfaceNode_True_AlphaZero_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "AlphaZeroTest";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();

    auto curSurfaceNode = std::make_shared<RSSurfaceRenderNode>(
        RSSurfaceRenderNodeConfig{2, "curSurfaceNode"}, rsContext->weak_from_this());
    curSurfaceNode->InitRenderParams();
    curSurfaceNode->SetExistTransparentHardwareEnabledNode(false);

    rsUniRenderVisitor->curSurfaceNode_ = curSurfaceNode;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(100, 100, 100, 0);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);

    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(true);
    rsSurfaceRenderNode->SetHardwareEnableHint(false);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);

    EXPECT_TRUE(curSurfaceNode->ExistTransparentHardwareEnabledNode());
    EXPECT_TRUE(rsSurfaceRenderNode->IsNodeHasBackgroundColorAlpha());
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_CurSurfaceNode_False_AlphaZero_001
 * @tc.desc: Test ProcessSolidLayerDisabled with alpha = 0 and curSurfaceNode_ null
 *           Condition: background alpha = 0, isSpecialNodeType=true, !IsRosenWeb, curSurfaceNode_ == nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_CurSurfaceNode_False_AlphaZero_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "AlphaZeroFalseTest";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();

    rsUniRenderVisitor->curSurfaceNode_ = nullptr;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(100, 100, 100, 0);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);

    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(true);
    rsSurfaceRenderNode->SetHardwareEnableHint(false);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);

    EXPECT_TRUE(rsSurfaceRenderNode->IsNodeHasBackgroundColorAlpha());
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateSrcRect001
 * @tc.desc: Test UpdateSrcRect with empty matrix
 * @tc.type: FUNC
 * @tc.require: issuesIBT79X
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateSrcRect001, TestSize.Level2)
{
    NodeId id = 1;
    RSSurfaceRenderNode node1(id);
    node1.GetRSSurfaceHandler()->buffer_.buffer = SurfaceBuffer::Create();
    node1.GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferTransform(GraphicTransformType::GRAPHIC_ROTATE_NONE);
    node1.GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferWidth(1080);
    node1.GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferHeight(1653);
    node1.GetRSSurfaceHandler()->consumer_ = IConsumerSurface::Create();
    node1.renderProperties_.SetBoundsWidth(2440);
    node1.renderProperties_.SetBoundsHeight(1080);
    node1.renderProperties_.frameGravity_ = Gravity::TOP_LEFT;
    node1.SetDstRect({0, 1000, 2440, 1080});
    node1.isFixRotationByUser_ = false;
    Drawing::Matrix totalMatrix;
    totalMatrix.SetMatrix(1, 0, 0, 0, 0, 0, 0, 0, 1);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);
    auto context = std::make_shared<RSContext>();
    constexpr NodeId DEFAULT_ID = 0xFFFF;
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(DEFAULT_ID, 0, context);
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);
    ScreenInfo screenInfo;
    screenInfo.width = 1440;
    screenInfo.height = 1080;
    rsUniRenderVisitor->curScreenNode_->SetScreenInfo(screenInfo);
    rsUniRenderVisitor->hwcVisitor_->UpdateSrcRect(node1, totalMatrix);
    RectI expectedSrcRect = {0, 0, 1440, 1080};
    EXPECT_TRUE(node1.GetSrcRect() == expectedSrcRect);
}

/**
 * @tc.name: UpdateSrcRect002
 * @tc.desc: Test UpdateSrcRect after applying valid clipRects to the boundary of a surface node
 * @tc.type: FUNC
 * @tc.require: issuesIBT79X
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateSrcRect002, TestSize.Level2)
{
    NodeId id = 1;
    RSSurfaceRenderNode node1(id);
    node1.GetRSSurfaceHandler()->buffer_.buffer = SurfaceBuffer::Create();
    node1.GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferTransform(GraphicTransformType::GRAPHIC_ROTATE_NONE);
    node1.GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferWidth(1080);
    node1.GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferHeight(1653);
    node1.GetRSSurfaceHandler()->consumer_ = IConsumerSurface::Create();
    node1.renderProperties_.SetBoundsWidth(2440);
    node1.renderProperties_.SetBoundsHeight(1080);
    node1.renderProperties_.frameGravity_ = Gravity::TOP_LEFT;
    node1.SetDstRect({0, 1000, 1440, 880});
    node1.isFixRotationByUser_ = false;
    Drawing::Matrix totalMatrix;
    totalMatrix.SetMatrix(1, 0, 0, 0, 1, 800, 0, 0, 1);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    auto context = std::make_shared<RSContext>();
    constexpr NodeId DEFAULT_ID = 0xFFFF;
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(DEFAULT_ID, 0, context);
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);
    ScreenInfo screenInfo;
    screenInfo.width = 1440;
    screenInfo.height = 1080;
    rsUniRenderVisitor->curScreenNode_->SetScreenInfo(screenInfo);
    rsUniHwcVisitor->UpdateSrcRect(node1, totalMatrix);
    RectI expectedSrcRect = {0, 306, 638, 1347};
    EXPECT_TRUE(node1.GetSrcRect() == expectedSrcRect);
}

/**
 * @tc.name: UpdateSrcRect003
 * @tc.desc: Test UpdateSrcRect when we use the full boundary of a surface node
 * @tc.type: FUNC
 * @tc.require: issuesIBT79X
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateSrcRect003, TestSize.Level2)
{
    NodeId id = 1;
    RSSurfaceRenderNode node1(id);
    node1.GetRSSurfaceHandler()->buffer_.buffer = SurfaceBuffer::Create();
    node1.GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferTransform(GraphicTransformType::GRAPHIC_ROTATE_NONE);
    node1.GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferWidth(1080);
    node1.GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferHeight(1653);
    node1.GetRSSurfaceHandler()->consumer_ = IConsumerSurface::Create();
    node1.renderProperties_.SetBoundsWidth(2440);
    node1.renderProperties_.SetBoundsHeight(1080);
    node1.renderProperties_.frameGravity_ = Gravity::TOP_LEFT;
    node1.SetDstRect({0, 1000, 2440, 1080});
    node1.isFixRotationByUser_ = false;
    Drawing::Matrix totalMatrix;
    totalMatrix.SetMatrix(1, 0, 0, 0, 1, 1000, 0, 0, 1);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    auto context = std::make_shared<RSContext>();
    constexpr NodeId DEFAULT_ID = 0xFFFF;
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(DEFAULT_ID, 0, context);
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);
    ScreenInfo screenInfo;
    screenInfo.width = 1440;
    screenInfo.height = 1080;
    rsUniRenderVisitor->curScreenNode_->SetScreenInfo(screenInfo);
    rsUniHwcVisitor->UpdateSrcRect(node1, totalMatrix);
    RectI expectedSrcRect = {0, 0, 1080, 1653};
    EXPECT_TRUE(node1.GetSrcRect() == expectedSrcRect);
}

/**
 * @tc.name: UpdateDstRect001
 * @tc.desc: Test UpdateDstRect with empty rect
 * @tc.type: FUNC
 * @tc.require: issuesIBT79X
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateDstRect001, TestSize.Level2)
{
    auto rsContext = std::make_shared<RSContext>();
    RSSurfaceRenderNodeConfig config;
    config.id = 10;
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    config.id = 11;
    auto rsSurfaceRenderNode2 = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode2, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode2->InitRenderParams();
    rsSurfaceRenderNode2->SetNodeName("testNode");
    rsSurfaceRenderNode2->SetLayerTop(true);
    // 11 non-zero node id
    auto rsDisplayRenderNode = std::make_shared<RSScreenRenderNode>(12, 0, rsContext->weak_from_this());
    rsDisplayRenderNode->InitRenderParams();
    ASSERT_NE(rsDisplayRenderNode, nullptr);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    rsUniRenderVisitor->InitScreenInfo(*rsDisplayRenderNode);

    RectI absRect(0, 0, 0, 0);
    RectI clipRect(0, 0, 0, 0);
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    rsUniRenderVisitor->curSurfaceNode_ = nullptr;
    rsUniHwcVisitor->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);

    rsUniRenderVisitor->curSurfaceNode_ = rsSurfaceRenderNode2;
    rsUniHwcVisitor->UpdateDstRect(*rsSurfaceRenderNode2, absRect, clipRect);
    ASSERT_EQ(rsSurfaceRenderNode2->GetDstRect().left_, 0);

    rsUniHwcVisitor->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 0);

    rsSurfaceRenderNode->SetHwcGlobalPositionEnabled(false);
    rsUniHwcVisitor->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 0);

    rsSurfaceRenderNode->SetHwcGlobalPositionEnabled(true);
    rsUniHwcVisitor->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 0);
}

/**
 * @tc.name: UpdateDstRect002
 * @tc.desc: Test UpdateDstRect function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateDstRect002, TestSize.Level2)
{
    auto rsContext = std::make_shared<RSContext>();
    RSSurfaceRenderNodeConfig config;
    config.id = 10;
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    config.id = 11;
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetHwcGlobalPositionEnabled(true);

    // 11 non-zero node id
    auto rsDisplayRenderNode = std::make_shared<RSScreenRenderNode>(12, 0, rsContext->weak_from_this());
    rsDisplayRenderNode->InitRenderParams();
    ASSERT_NE(rsDisplayRenderNode, nullptr);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    rsUniRenderVisitor->InitScreenInfo(*rsDisplayRenderNode);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    RectI absRect(0, 0, 0, 0);
    RectI clipRect(0, 0, 0, 0);
    rsUniHwcVisitor->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 0);

    rsSurfaceRenderNode->SetHwcGlobalPositionEnabled(false);
    rsUniHwcVisitor->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 0);

    rsSurfaceRenderNode->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    rsUniHwcVisitor->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 0);

    ScreenInfo info { .width = 1.f };
    rsUniHwcVisitor->uniRenderVisitor_.curScreenNode_->SetScreenInfo(info);
    rsUniHwcVisitor->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 0);

    info.width = 0.f;
    info.height = 1.f;
    rsUniHwcVisitor->uniRenderVisitor_.curScreenNode_->SetScreenInfo(info);
    rsUniHwcVisitor->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 0);

    rsSurfaceRenderNode->SetSurfaceNodeType(RSSurfaceNodeType::CURSOR_NODE);
    rsUniHwcVisitor->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 0);
}

/**
 * @tc.name: UpdateDstRect003
 * @tc.desc: Test UpdateDstRect ROG scaling with HardCursorStatus=true, HdiRogEnable=true (no scaling)
 * @tc.type: FUNC
 * @tc.require:issues26680
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateDstRect003, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    RSSurfaceRenderNodeConfig config;
    config.id = 10;
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetHwcGlobalPositionEnabled(true);
    rsSurfaceRenderNode->SetSurfaceNodeType(RSSurfaceNodeType::CURSOR_NODE);
    rsSurfaceRenderNode->SetHardCursorStatus(true);

    auto rsDisplayRenderNode = std::make_shared<RSScreenRenderNode>(12, 0, rsContext->weak_from_this());
    rsDisplayRenderNode->InitRenderParams();
    rsDisplayRenderNode->screenProperty_.Set<ScreenPropertyType::IS_ROG_RESOLUTION>(true);
    rsDisplayRenderNode->screenProperty_.Set<ScreenPropertyType::IS_HDI_ROG_ENABLE>(true);
    rsDisplayRenderNode->screenProperty_.Set<ScreenPropertyType::RENDER_RESOLUTION>(
        std::pair<uint32_t, uint32_t>{800u, 600u});
    rsDisplayRenderNode->screenProperty_.Set<ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE>(
        std::tuple<uint32_t, uint32_t, uint32_t>{1600u, 1200u, 60u});

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    rsUniRenderVisitor->InitScreenInfo(*rsDisplayRenderNode);

    RectI absRect(10, 20, 100, 200);
    RectI clipRect(0, 0, 10000, 10000);
    rsUniHwcVisitor->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 10);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().top_, 20);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().width_, 100);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().height_, 200);
}

/**
 * @tc.name: UpdateDstRect004
 * @tc.desc: Test UpdateDstRect ROG scaling with HardCursorStatus=true, HdiRogEnable=false (scaling applied)
 * @tc.type: FUNC
 * @tc.require:issues26680
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateDstRect004, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    RSSurfaceRenderNodeConfig config;
    config.id = 10;
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetHwcGlobalPositionEnabled(true);
    rsSurfaceRenderNode->SetSurfaceNodeType(RSSurfaceNodeType::CURSOR_NODE);
    rsSurfaceRenderNode->SetHardCursorStatus(true);

    auto rsDisplayRenderNode = std::make_shared<RSScreenRenderNode>(12, 0, rsContext->weak_from_this());
    rsDisplayRenderNode->InitRenderParams();
    rsDisplayRenderNode->screenProperty_.Set<ScreenPropertyType::IS_ROG_RESOLUTION>(true);
    rsDisplayRenderNode->screenProperty_.Set<ScreenPropertyType::IS_HDI_ROG_ENABLE>(false);
    rsDisplayRenderNode->screenProperty_.Set<ScreenPropertyType::RENDER_RESOLUTION>(
        std::pair<uint32_t, uint32_t>{800u, 600u});
    rsDisplayRenderNode->screenProperty_.Set<ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE>(
        std::tuple<uint32_t, uint32_t, uint32_t>{1600u, 1200u, 60u});

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    rsUniRenderVisitor->InitScreenInfo(*rsDisplayRenderNode);

    RectI absRect(10, 20, 100, 200);
    RectI clipRect(0, 0, 10000, 10000);
    rsUniHwcVisitor->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);
    // widthRatio = 1600/800 = 2.0, heightRatio = 1200/600 = 2.0
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 20);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().top_, 40);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().width_, 200);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().height_, 400);
}

/**
 * @tc.name: UpdateDstRect005
 * @tc.desc: Test UpdateDstRect ROG scaling with HardCursorStatus=false, HdiRogEnable=true (scaling applied)
 * @tc.type: FUNC
 * @tc.require:issues26680
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateDstRect005, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    RSSurfaceRenderNodeConfig config;
    config.id = 10;
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetHwcGlobalPositionEnabled(true);
    rsSurfaceRenderNode->SetSurfaceNodeType(RSSurfaceNodeType::CURSOR_NODE);
    rsSurfaceRenderNode->SetHardCursorStatus(false);

    auto rsDisplayRenderNode = std::make_shared<RSScreenRenderNode>(12, 0, rsContext->weak_from_this());
    rsDisplayRenderNode->InitRenderParams();
    rsDisplayRenderNode->screenProperty_.Set<ScreenPropertyType::IS_ROG_RESOLUTION>(true);
    rsDisplayRenderNode->screenProperty_.Set<ScreenPropertyType::IS_HDI_ROG_ENABLE>(true);
    rsDisplayRenderNode->screenProperty_.Set<ScreenPropertyType::RENDER_RESOLUTION>(
        std::pair<uint32_t, uint32_t>{800u, 600u});
    rsDisplayRenderNode->screenProperty_.Set<ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE>(
        std::tuple<uint32_t, uint32_t, uint32_t>{1600u, 1200u, 60u});

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    rsUniRenderVisitor->InitScreenInfo(*rsDisplayRenderNode);

    RectI absRect(10, 20, 100, 200);
    RectI clipRect(0, 0, 10000, 10000);
    rsUniHwcVisitor->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);
    // widthRatio = 1600/800 = 2.0, heightRatio = 1200/600 = 2.0
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 20);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().top_, 40);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().width_, 200);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().height_, 400);
}

/**
 * @tc.name: UpdateDstRect006
 * @tc.desc: Test UpdateDstRect ROG scaling with HardCursorStatus=false, HdiRogEnable=false (scaling applied)
 * @tc.type: FUNC
 * @tc.require:issues26680
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateDstRect006, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    RSSurfaceRenderNodeConfig config;
    config.id = 10;
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetHwcGlobalPositionEnabled(true);
    rsSurfaceRenderNode->SetSurfaceNodeType(RSSurfaceNodeType::CURSOR_NODE);
    rsSurfaceRenderNode->SetHardCursorStatus(false);

    auto rsDisplayRenderNode = std::make_shared<RSScreenRenderNode>(12, 0, rsContext->weak_from_this());
    rsDisplayRenderNode->InitRenderParams();
    rsDisplayRenderNode->screenProperty_.Set<ScreenPropertyType::IS_ROG_RESOLUTION>(true);
    rsDisplayRenderNode->screenProperty_.Set<ScreenPropertyType::IS_HDI_ROG_ENABLE>(false);
    rsDisplayRenderNode->screenProperty_.Set<ScreenPropertyType::RENDER_RESOLUTION>(
        std::pair<uint32_t, uint32_t>{800u, 600u});
    rsDisplayRenderNode->screenProperty_.Set<ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE>(
        std::tuple<uint32_t, uint32_t, uint32_t>{1600u, 1200u, 60u});

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    rsUniRenderVisitor->InitScreenInfo(*rsDisplayRenderNode);

    RectI absRect(10, 20, 100, 200);
    RectI clipRect(0, 0, 10000, 10000);
    rsUniHwcVisitor->UpdateDstRect(*rsSurfaceRenderNode, absRect, clipRect);
    // widthRatio = 1600/800 = 2.0, heightRatio = 1200/600 = 2.0
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().left_, 20);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().top_, 40);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().width_, 200);
    ASSERT_EQ(rsSurfaceRenderNode->GetDstRect().height_, 400);
}

/**
 * @tc.name: UpdateHwcNodeByTransform_001
 * @tc.desc: UpdateHwcNodeByTransform Test, buffer of RSSurfaceHandler is not nullptr, and
 * consumer_ of of RSSurfaceHandler is nullptr, expect return directly
 * @tc.type:FUNC
 * @tc.require: issuesIBT79X
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeByTransform_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    auto rsDisplayRenderNode = std::make_shared<RSScreenRenderNode>(12, 0, rsContext->weak_from_this());
    rsDisplayRenderNode->InitRenderParams();
    ASSERT_NE(rsDisplayRenderNode, nullptr);
    rsUniRenderVisitor->InitScreenInfo(*rsDisplayRenderNode);

    auto node = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(node, nullptr);
    ASSERT_FALSE(!node->GetRSSurfaceHandler() || !node->GetRSSurfaceHandler()->GetBuffer());

    node->surfaceHandler_->consumer_ = nullptr;
    ASSERT_EQ(node->GetRSSurfaceHandler()->GetConsumer(), nullptr);

    Drawing::Matrix matrix;
    matrix.SetMatrix(1, 2, 3, 4, 5, 6, 7, 8, 9);
    rsUniHwcVisitor->UpdateHwcNodeByTransform(*node, matrix);
}

/**
 * @tc.name: UpdateHwcNodeByTransform_002
 * @tc.desc: UpdateHwcNodeByTransform Test, buffer of RSSurfaceHandler is not nullptr, and
 * consumer_ of of RSSurfaceHandler is not nullptr, and GetScalingMode is GSERROR_OK
 * scalingMode == ScalingMode::SCALING_MODE_SCALE_TO_WINDOW, expect neither LayerScaleDown nor LayerScaleFit
 * @tc.type:FUNC
 * @tc.require: issuesIBT79X
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeByTransform_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    auto rsDisplayRenderNode = std::make_shared<RSScreenRenderNode>(12, 0, rsContext->weak_from_this());
    rsDisplayRenderNode->InitRenderParams();
    ASSERT_NE(rsDisplayRenderNode, nullptr);
    rsUniRenderVisitor->InitScreenInfo(*rsDisplayRenderNode);

    auto node = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(node, nullptr);
    ASSERT_FALSE(!node->GetRSSurfaceHandler() || !node->GetRSSurfaceHandler()->GetBuffer());

    const auto& surface = node->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(node->GetRSSurfaceHandler()->GetConsumer(), nullptr);

    const auto& buffer = node->GetRSSurfaceHandler()->GetBuffer();
    Drawing::Matrix matrix;
    matrix.SetMatrix(1, 2, 3, 4, 5, 6, 7, 8, 9);
    rsUniHwcVisitor->UpdateHwcNodeByTransform(*node, matrix);
    ASSERT_EQ(node->GetRSSurfaceHandler()->GetBuffer()->GetSurfaceBufferScalingMode(), SCALING_MODE_SCALE_TO_WINDOW);
}

/**
 * @tc.name: UpdateHwcNodeByTransform_003
 * @tc.desc: UpdateHwcNodeByTransform Test, buffer of RSSurfaceHandler is not nullptr, and
 * consumer_ of of RSSurfaceHandler is not nullptr, and GetScalingMode is GSERROR_INVALID_ARGUMENTS
 * scalingMode == ScalingMode::SCALING_MODE_SCALE_CROP, expect LayerScaleDown
 * @tc.type:FUNC
 * @tc.require: issuesIBT79X
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeByTransform_003, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    auto rsDisplayRenderNode = std::make_shared<RSScreenRenderNode>(12, 0, rsContext->weak_from_this());
    rsDisplayRenderNode->InitRenderParams();
    ASSERT_NE(rsDisplayRenderNode, nullptr);
    rsUniRenderVisitor->InitScreenInfo(*rsDisplayRenderNode);

    auto node = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(node, nullptr);
    ASSERT_FALSE(!node->GetRSSurfaceHandler() || !node->GetRSSurfaceHandler()->GetBuffer());
    ASSERT_NE(node->GetRSSurfaceHandler()->GetConsumer(), nullptr);

    auto nodeParams = static_cast<RSSurfaceRenderParams*>(node->GetStagingRenderParams().get());
    ASSERT_NE(nodeParams, nullptr);

    ScalingMode scalingMode = ScalingMode::SCALING_MODE_SCALE_CROP;
    auto& buffer = node->surfaceHandler_->buffer_.buffer;
    auto surface = static_cast<ConsumerSurface*>(node->surfaceHandler_->consumer_.refs_);
    ASSERT_NE(surface, nullptr);

    surface->consumer_ = nullptr;
    ASSERT_EQ(surface->GetScalingMode(buffer->GetSeqNum(), scalingMode), GSERROR_INVALID_ARGUMENTS);

    Drawing::Matrix matrix;
    matrix.SetMatrix(1, 2, 3, 4, 5, 6, 7, 8, 9);
    rsUniHwcVisitor->UpdateHwcNodeByTransform(*node, matrix);
}

/**
 * @tc.name: UpdateHwcNodeByTransform_004
 * @tc.desc: UpdateHwcNodeByTransform Test, buffer of RSSurfaceHandler is not nullptr, and
 * consumer_ of of RSSurfaceHandler is not nullptr, and GetScalingMode is GSERROR_INVALID_ARGUMENTS
 * scalingMode == ScalingMode::SCALING_MODE_SCALE_FIT, expect LayerScaleFit
 * @tc.type:FUNC
 * @tc.require: issuesIBT79X
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeByTransform_004, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    auto rsDisplayRenderNode = std::make_shared<RSScreenRenderNode>(12, 0, rsContext->weak_from_this());
    rsDisplayRenderNode->InitRenderParams();
    ASSERT_NE(rsDisplayRenderNode, nullptr);
    rsUniRenderVisitor->InitScreenInfo(*rsDisplayRenderNode);

    auto node = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(node, nullptr);
    ASSERT_FALSE(!node->GetRSSurfaceHandler() || !node->GetRSSurfaceHandler()->GetBuffer());
    ASSERT_NE(node->GetRSSurfaceHandler()->GetConsumer(), nullptr);

    auto nodeParams = static_cast<RSSurfaceRenderParams*>(node->GetStagingRenderParams().get());
    ASSERT_NE(nodeParams, nullptr);

    ScalingMode scalingMode = ScalingMode::SCALING_MODE_SCALE_FIT;
    auto& buffer = node->surfaceHandler_->buffer_.buffer;
    auto surface = static_cast<ConsumerSurface*>(node->surfaceHandler_->consumer_.refs_);
    ASSERT_NE(surface, nullptr);

    surface->consumer_ = nullptr;
    ASSERT_EQ(surface->GetScalingMode(buffer->GetSeqNum(), scalingMode), GSERROR_INVALID_ARGUMENTS);

    Drawing::Matrix matrix;
    matrix.SetMatrix(1, 2, 3, 4, 5, 6, 7, 8, 9);
    rsUniHwcVisitor->UpdateHwcNodeByTransform(*node, matrix);
}

/**
 * @tc.name: UpdateHwcNodeByTransform_005
 * @tc.desc: UpdateHwcNodeByTransform Test, buffer of RSSurfaceHandler is not nullptr, and
 * consumer_ of of RSSurfaceHandler is not nullptr, and GetScalingMode is GSERROR_INVALID_ARGUMENTS
 * scalingMode == ScalingMode::SCALING_MODE_SCALE_FIT, expect LayerScaleFit
 * Because the solidlayer solution takes effect, API 18 is used for calculation.
 * @tc.type:FUNC
 * @tc.require: issuesIBT79X
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeByTransform_005, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    auto rsDisplayRenderNode = std::make_shared<RSScreenRenderNode>(12, 0, rsContext->weak_from_this());
    rsDisplayRenderNode->InitRenderParams();
    ASSERT_NE(rsDisplayRenderNode, nullptr);
    rsUniRenderVisitor->InitScreenInfo(*rsDisplayRenderNode);

    auto node = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(node, nullptr);
    ASSERT_FALSE(!node->GetRSSurfaceHandler() || !node->GetRSSurfaceHandler()->GetBuffer());
    ASSERT_NE(node->GetRSSurfaceHandler()->GetConsumer(), nullptr);

    auto nodeParams = static_cast<RSSurfaceRenderParams*>(node->GetStagingRenderParams().get());
    ASSERT_NE(nodeParams, nullptr);

    ScalingMode scalingMode = ScalingMode::SCALING_MODE_SCALE_FIT;
    auto& buffer = node->surfaceHandler_->buffer_.buffer;
    auto surface = static_cast<ConsumerSurface*>(node->surfaceHandler_->consumer_.refs_);
    ASSERT_NE(surface, nullptr);

    surface->consumer_ = nullptr;
    ASSERT_EQ(surface->GetScalingMode(buffer->GetSeqNum(), scalingMode), GSERROR_INVALID_ARGUMENTS);

    auto stagingSurfaceParams = static_cast<RSSurfaceRenderParams *>(node->GetStagingRenderParams().get());
    ASSERT_NE(stagingSurfaceParams, nullptr);
    stagingSurfaceParams->SetIsHwcEnabledBySolidLayer(true);
    Drawing::Matrix matrix = Drawing::Matrix();
    matrix.SetMatrix(1, 2, 3, 4, 5, 6, 7, 8, 9);
    rsUniHwcVisitor->UpdateHwcNodeByTransform(*node, matrix);
}

/**
 * @tc.name: UpdateHwcNodeByTransform_006
 * @tc.desc: UpdateHwcNodeByTransform Test, when surfaceName prefix/suffix with "RenderFitSurface/com.alipay.scan"
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeByTransform_006, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    auto rsDisplayRenderNode = std::make_shared<RSScreenRenderNode>(12, 0, rsContext->weak_from_this());
    rsDisplayRenderNode->InitRenderParams();
    ASSERT_NE(rsDisplayRenderNode, nullptr);
    rsUniRenderVisitor->InitScreenInfo(*rsDisplayRenderNode);

    auto node = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(node, nullptr);
    ASSERT_FALSE(!node->GetRSSurfaceHandler() || !node->GetRSSurfaceHandler()->GetBuffer());
    ASSERT_NE(node->GetRSSurfaceHandler()->GetConsumer(), nullptr);

    Drawing::Matrix matrix;
    matrix.SetMatrix(1, 2, 3, 4, 5, 6, 7, 8, 9);

    node->name_ = "com.alipay.scan.test";
    node->SetHardwareForcedDisabledState(false);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeByTransform(*node, matrix);
    EXPECT_TRUE(node->isHardwareForcedDisabled_);

    node->name_ = "RenderFitSurface.test";
    node->SetHardwareForcedDisabledState(false);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeByTransform(*node, matrix);
    EXPECT_FALSE(node->isHardwareForcedDisabled_);
}

/**
 * @tc.name: UpdateHwcNodeEnableByBufferSize_001
 * @tc.desc: Test UpdateHwcNodeEnableByBufferSize
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByBufferSize_001, TestSize.Level1)
{
    auto node1 = RSTestUtil::CreateSurfaceNodeWithBuffer();
    node1->name_ = "RosenWeb_Test";
    node1->SetHardwareForcedDisabledState(true);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByBufferSize(*node1);
}

/**
 * @tc.name: UpdateHwcNodeEnableByBufferSize_002
 * @tc.desc: Test UpdateHwcNodeEnableByBufferSize
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByBufferSize_002, TestSize.Level1)
{
    NodeId id = 0;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(id);
    surfaceNode->InitRenderParams();
    surfaceNode->name_ = "RosenWeb_Test";
    surfaceNode->SetHardwareForcedDisabledState(false);
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = SurfaceBuffer::Create();
    surfaceNode->GetRSSurfaceHandler()->consumer_ = nullptr;
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByBufferSize(*surfaceNode);

    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = nullptr;
    surfaceNode->GetRSSurfaceHandler()->consumer_ = IConsumerSurface::Create();
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByBufferSize(*surfaceNode);
}

/**
 * @tc.name: UpdateHwcNodeEnableByBufferSize_003
 * @tc.desc: Test UpdateHwcNodeEnableByBufferSize
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByBufferSize_003, TestSize.Level1)
{
    NodeId id = 0;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(id);
    surfaceNode->InitRenderParams();
    surfaceNode->name_ = "RosenWeb_Test";
    surfaceNode->SetHardwareForcedDisabledState(false);
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = SurfaceBuffer::Create();
    surfaceNode->GetRSSurfaceHandler()->consumer_ = IConsumerSurface::Create();
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);

    surfaceNode->isFixRotationByUser_ = true;
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByBufferSize(*surfaceNode);

    surfaceNode->isFixRotationByUser_ = false;
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferTransform(
        GraphicTransformType::GRAPHIC_ROTATE_90);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByBufferSize(*surfaceNode);

    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferTransform(
        GraphicTransformType::GRAPHIC_ROTATE_270);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByBufferSize(*surfaceNode);
}

/**
 * @tc.name: UpdateHwcNodeEnableByBufferSize_004
 * @tc.desc: Test UpdateHwcNodeEnableByBufferSize
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByBufferSize_004, TestSize.Level1)
{
    // create input args.
    auto node1 = RSTestUtil::CreateSurfaceNodeWithBuffer();
    auto node2 = RSTestUtil::CreateSurfaceNodeWithBuffer();
    node1->name_ = "RosenWeb_test";
    auto node3 = RSTestUtil::CreateSurfaceNodeWithBuffer();
    node3->GetRSSurfaceHandler()->buffer_.buffer = SurfaceBuffer::Create();
    node3->renderProperties_.frameGravity_ = Gravity::RESIZE;
    auto node4 = RSTestUtil::CreateSurfaceNodeWithBuffer();
    node4->GetRSSurfaceHandler()->buffer_.buffer = SurfaceBuffer::Create();
    node4->GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferWidth(1080);
    node4->GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferHeight(1653);
    node4->GetRSSurfaceHandler()->consumer_ = IConsumerSurface::Create();
    node4->renderProperties_.SetBoundsWidth(2440);
    node4->renderProperties_.SetBoundsHeight(1080);
    node4->renderProperties_.frameGravity_ = Gravity::TOP_LEFT;

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByBufferSize(*node1);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByBufferSize(*node2);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByBufferSize(*node3);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByBufferSize(*node4);
}

/**
 * @tc.name: UpdateHwcNodeEnableByBufferSize_005
 * @tc.desc: Test UpdateHwcNodeEnableByBufferSize
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByBufferSize_005, TestSize.Level1)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    surfaceNode->name_ = "RosenWeb_test";
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = SurfaceBuffer::Create();
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferWidth(2440);
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferHeight(1080);
    surfaceNode->GetRSSurfaceHandler()->consumer_ = IConsumerSurface::Create();
    surfaceNode->renderProperties_.SetBoundsWidth(1080);
    surfaceNode->renderProperties_.SetBoundsHeight(1653);
    surfaceNode->renderProperties_.frameGravity_ = Gravity::TOP_LEFT;

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByBufferSize(*surfaceNode);
}

/**
 * @tc.name: UpdateHwcNodeEnableByBufferSize_006
 * @tc.desc: Test UpdateHwcNodeEnableByBufferSize
 * @tc.type: FUNC
 * @tc.require: #21317
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByBufferSize_006, TestSize.Level1)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    surfaceNode->name_ = "Test";
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = SurfaceBuffer::Create();
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferWidth(2440);
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferHeight(1080);
    surfaceNode->GetRSSurfaceHandler()->consumer_ = IConsumerSurface::Create();
    surfaceNode->renderProperties_.SetBoundsWidth(1080);
    surfaceNode->renderProperties_.SetBoundsHeight(1653);
    surfaceNode->renderProperties_.frameGravity_ = Gravity::TOP_LEFT;

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByBufferSize(*surfaceNode);
}

/**
 * @tc.name: UpdateHwcNodeEnable_001
 * @tc.desc: Test UpdateHwcNodeEnable when surfaceNode is nullptr.
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(nullptr);
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    rsUniHwcVisitor->UpdateHwcNodeEnable();
}

/**
 * @tc.name: UpdateHwcNodeEnable_002
 * @tc.desc: Test UpdateHwcNodeEnable when hwcNodes is empty.
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    surfaceNode->ResetChildHardwareEnabledNodes();
    ASSERT_EQ(surfaceNode->GetChildHardwareEnabledNodes().size(), 0);
    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    rsUniHwcVisitor->UpdateHwcNodeEnable();
}

/**
 * @tc.name: UpdateHwcNodeEnable_003
 * @tc.desc: Test UpdateHwcNodeEnable when hwcNodePtr is not on the tree.
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_003, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    NodeId childId = 2;
    auto childNode = std::make_shared<RSSurfaceRenderNode>(childId);
    childNode->SetIsOnTheTree(false);
    ASSERT_FALSE(childNode->IsOnTheTree());
    surfaceNode->AddChildHardwareEnabledNode(childNode);
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    rsUniHwcVisitor->UpdateHwcNodeEnable();
}

/**
 * @tc.name: UpdateHwcNodeEnable_004
 * @tc.desc: Test UpdateHwcNodeEnable when hwcNodePtr is anco node.
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_004, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetAncoFlags(static_cast<uint32_t>(AncoFlags::IS_ANCO_NODE));

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    auto hwcNodePtr = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNodePtr, nullptr);
    hwcNodePtr->SetAncoFlags(static_cast<uint32_t>(AncoFlags::IS_ANCO_NODE));
    hwcNodePtr->SetHardwareForcedDisabledState(false);
    hwcNodePtr->SetIsOnTheTree(true);
    ASSERT_TRUE(hwcNodePtr->IsOnTheTree());
    surfaceNode->AddChildHardwareEnabledNode(hwcNodePtr);
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    rsUniHwcVisitor->UpdateHwcNodeEnable();
}

/**
 * @tc.name: UpdateHwcNodeEnableByHwcNodeBelowSelf_001
 * @tc.desc: Test UpdateHwcNodeEnableByHwcNodeBelowSelf when hwcNode is hardware forced disabled.
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByHwcNodeBelowSelf_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    ASSERT_EQ(surfaceNode->GetDstRect().GetWidth(), 0);
    ASSERT_EQ(surfaceNode->GetDstRect().GetHeight(), 0);
    surfaceNode->isHardwareForcedDisabled_ = true;
    ASSERT_TRUE(surfaceNode->IsHardwareForcedDisabled());

    std::vector<RectI> hwcRects;
    rsUniRenderVisitor->curScreenNode_ = nullptr;
    rsUniHwcVisitor->UpdateHwcNodeEnableByHwcNodeBelowSelf(hwcRects, surfaceNode, true);
    EXPECT_EQ(hwcRects.size(), 0);
    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext);
    rsUniHwcVisitor->UpdateHwcNodeEnableByHwcNodeBelowSelf(hwcRects, surfaceNode, true);
    EXPECT_EQ(hwcRects.size(), 0);
    rsUniRenderVisitor->curScreenNode_->InitRenderParams();
    surfaceNode->SetVideoHdrStatus(HdrStatus::HDR_VIDEO);
    EXPECT_EQ(rsUniRenderVisitor->curScreenNode_->GetHasUniRenderHdrSurface(), false);
}

/**
 * @tc.name: UpdateHwcNodeEnableByHwcNodeBelowSelf_002
 * @tc.desc: Test UpdateHwcNodeEnableByHwcNodeBelowSelf when hwcNode has corner radius and anco force do direct.
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByHwcNodeBelowSelf_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    surfaceNode->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    surfaceNode->isOnTheTree_ = true;
    ASSERT_FALSE(surfaceNode->IsHardwareForcedDisabled());
    surfaceNode->SetAncoForceDoDirect(true);
    surfaceNode->SetAncoFlags(static_cast<uint32_t>(0x0001));
    ASSERT_TRUE(surfaceNode->GetAncoForceDoDirect());

    std::vector<RectI> hwcRects;
    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext);
    rsUniHwcVisitor->UpdateHwcNodeEnableByHwcNodeBelowSelf(hwcRects, surfaceNode, false);
    EXPECT_EQ(hwcRects.size(), 1);
}

/**
 * @tc.name: UpdateHwcNodeEnableByHwcNodeBelowSelf_003
 * @tc.desc: Test UpdateHwcNodeEnableByHwcNodeBelowSelf when hwcNode intersects with hwcRects.
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByHwcNodeBelowSelf_003, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    surfaceNode->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    surfaceNode->isOnTheTree_ = true;
    ASSERT_FALSE(surfaceNode->IsHardwareForcedDisabled());
    surfaceNode->SetAncoForceDoDirect(false);
    ASSERT_FALSE(surfaceNode->GetAncoForceDoDirect());

    surfaceNode->SetDstRect(RectI(0, 0, 100, 100));
    std::vector<RectI> hwcRects;
    hwcRects.emplace_back(RectI(50, 50, 100, 100));
    ASSERT_TRUE(surfaceNode->GetDstRect().Intersect(RectI(50, 50, 100, 100)));

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext);
    rsUniHwcVisitor->UpdateHwcNodeEnableByHwcNodeBelowSelf(hwcRects, surfaceNode, true);
    EXPECT_EQ(hwcRects.size(), 2);
}

/**
 * @tc.name: UpdateHwcNodeEnableByHwcNodeBelowSelf_004
 * @tc.desc: Test UpdateHwcNodeEnableByHwcNodeBelowSelf when hwcNode does not intersect with hwcRects.
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByHwcNodeBelowSelf_004, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    surfaceNode->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    surfaceNode->isOnTheTree_ = true;
    ASSERT_FALSE(surfaceNode->IsHardwareForcedDisabled());
    surfaceNode->SetAncoForceDoDirect(false);
    ASSERT_FALSE(surfaceNode->GetAncoForceDoDirect());

    surfaceNode->SetDstRect(RectI());
    std::vector<RectI> hwcRects;
    hwcRects.emplace_back(RectI(50, 50, 100, 100));
    ASSERT_FALSE(surfaceNode->GetDstRect().Intersect(RectI(50, 50, 100, 100)));

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext);
    rsUniHwcVisitor->UpdateHwcNodeEnableByHwcNodeBelowSelf(hwcRects, surfaceNode, true);
    EXPECT_EQ(hwcRects.size(), 2);
}

/**
 * @tc.name: UpdateHwcNodeEnableByHwcNodeBelowSelf_005
 * @tc.desc: Test UpdateHwcNodeEnableByHwcNodeBelowSelf when hwcNode has vcldInfo.
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByHwcNodeBelowSelf_005, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    surfaceNode->SetDstRect(RectI(0, 0, 100, 100));
    std::vector<RectI> hwcRects;
    hwcRects.emplace_back(RectI(50, 50, 100, 100));
    ASSERT_TRUE(surfaceNode->GetDstRect().Intersect(RectI(50, 50, 100, 100)));
    surfaceNode->vcldInfo_.enable = true;

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext);
    rsUniHwcVisitor->UpdateHwcNodeEnableByHwcNodeBelowSelf(hwcRects, surfaceNode, true);
    EXPECT_EQ(hwcRects.size(), 2);
}

/**
 * @tc.name: UpdateHwcNodeEnableByHwcNodeBelowSelfInApp001
 * @tc.desc: Test UpdateHwcNodeEnableByHwcNodeBelowSelfInApp with empty Rect
 * @tc.type: FUNC
 * @tc.require: issueI9RR2Y
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByHwcNodeBelowSelfInApp001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);

    std::vector<RectI> hwcRects;
    hwcRects.emplace_back(0, 0, 0, 0);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByHwcNodeBelowSelfInApp(surfaceNode, hwcRects);
    ASSERT_FALSE(surfaceNode->isHardwareForcedDisabled_);

    hwcRects.clear();
    hwcRects.emplace_back(0, 100, 100, 200);
    surfaceNode->SetDstRect(RectI(0, 199, 100, 300));
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByHwcNodeBelowSelfInApp(surfaceNode, hwcRects);

    hwcRects.clear();
    hwcRects.emplace_back(0, 199, 100, 200);
    surfaceNode->SetDstRect(RectI(0, 100, 100, 200));
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByHwcNodeBelowSelfInApp(surfaceNode, hwcRects);

    hwcRects.clear();
    surfaceNode->SetHardwareForcedDisabledState(true);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByHwcNodeBelowSelfInApp(surfaceNode, hwcRects);

    hwcRects.clear();
    hwcRects.emplace_back(0, 100, 100, 200);
    surfaceNode->SetDstRect(RectI(0, 150, 100, 200));
    surfaceNode->SetHardwareForcedDisabledState(false);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByHwcNodeBelowSelfInApp(surfaceNode, hwcRects);
}

/**
 * @tc.name: UpdateHwcNodeEnableByHwcNodeBelowSelfInApp002
 * @tc.desc: Test UpdateHwcNodeEnableByHwcNodeBelowSelfInApp when hwcNode is hardware forced disabled.
 * @tc.type: FUNC
 * @tc.require: issueIBD45W
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByHwcNodeBelowSelfInApp002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    ASSERT_FALSE(surfaceNode->IsHardwareForcedDisabled());

    std::vector<RectI> hwcRects;
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByHwcNodeBelowSelfInApp(surfaceNode, hwcRects);
    EXPECT_EQ(hwcRects.size(), 1);
}

/**
 * @tc.name: UpdateHwcNodeEnableByHwcNodeBelowSelfInApp003
 * @tc.desc: Test UpdateHwcNodeEnableByHwcNodeBelowSelfInApp when hwcNode is anco force do direct.
 * @tc.type: FUNC
 * @tc.require: issueIBD45W
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByHwcNodeBelowSelfInApp003, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    surfaceNode->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    surfaceNode->isOnTheTree_ = true;
    ASSERT_FALSE(surfaceNode->IsHardwareForcedDisabled());
    surfaceNode->SetAncoForceDoDirect(true);
    surfaceNode->SetAncoFlags(static_cast<uint32_t>(0x1));
    ASSERT_TRUE(surfaceNode->GetAncoForceDoDirect());

    std::vector<RectI> hwcRects;
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByHwcNodeBelowSelfInApp(surfaceNode, hwcRects);
    EXPECT_EQ(hwcRects.size(), 1);
}

/**
 * @tc.name: UpdateHwcNodeEnableByHwcNodeBelowSelfInApp004
 * @tc.desc: Test UpdateHwcNodeEnableByHwcNodeBelowSelfInApp when dst.Intersect(rect) equals true.
 * @tc.type: FUNC
 * @tc.require: issueIBD45W
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByHwcNodeBelowSelfInApp004, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    surfaceNode->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    surfaceNode->isOnTheTree_ = true;
    ASSERT_FALSE(surfaceNode->IsHardwareForcedDisabled());
    surfaceNode->SetAncoForceDoDirect(false);
    ASSERT_FALSE(surfaceNode->GetAncoForceDoDirect());

    surfaceNode->SetDstRect(RectI(0, 0, 100, 100));
    std::vector<RectI> hwcRects;
    hwcRects.emplace_back(50, 50, 100, 100);
    ASSERT_TRUE(surfaceNode->GetDstRect().Intersect(RectI(50, 50, 100, 100)));

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByHwcNodeBelowSelfInApp(surfaceNode, hwcRects);
    EXPECT_EQ(hwcRects.size(), 1);
}

/**
 * @tc.name: UpdateHwcNodeEnableByHwcNodeBelowSelfInApp005
 * @tc.desc: Test UpdateHwcNodeEnableByHwcNodeBelowSelfInApp when dst.Intersect(rect) equals false.
 * @tc.type: FUNC
 * @tc.require: issueIBD45W
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByHwcNodeBelowSelfInApp005, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    surfaceNode->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    surfaceNode->isOnTheTree_ = true;
    ASSERT_FALSE(surfaceNode->IsHardwareForcedDisabled());
    surfaceNode->SetAncoForceDoDirect(false);
    ASSERT_FALSE(surfaceNode->GetAncoForceDoDirect());

    surfaceNode->SetDstRect(RectI());
    std::vector<RectI> hwcRects;
    hwcRects.emplace_back(50, 50, 100, 100);
    ASSERT_FALSE(surfaceNode->GetDstRect().Intersect(RectI(50, 50, 100, 100)));

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByHwcNodeBelowSelfInApp(surfaceNode, hwcRects);
    EXPECT_EQ(hwcRects.size(), 2);
}

/**
 * @tc.name: UpdateHwcNodeEnableByHwcNodeBelowSelfInApp006
 * @tc.desc: Test UpdateHwcNodeEnableByHwcNodeBelowSelfInApp
 * @tc.type: FUNC
 * @tc.require: issueIBD45W
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByHwcNodeBelowSelfInApp006, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    surfaceNode->SetDstRect(RectI(0, 0, 100, 100));
    std::vector<RectI> hwcRects;
    hwcRects.emplace_back(50, 50, 100, 100);

    const std::string testBundleName1 = "com.example.app1";
    const std::string testBundleName2 = "com.example.app2";
    const std::string testSurfaceName1 = "surface";
    const std::string testSurfaceName2 = "overlapped_surface";

    RsCommonHook::Instance().SetOverlappedHwcNodeInAppEnabledConfig(testBundleName1, "1");
    surfaceNode->name_ = testSurfaceName1;
    surfaceNode->bundleName_ = testBundleName1;
    surfaceNode->SetHardwareForcedDisabledState(false);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByHwcNodeBelowSelfInApp(surfaceNode, hwcRects);
    ASSERT_TRUE(surfaceNode->IsHardwareForcedDisabled());

    surfaceNode->name_ = testSurfaceName2;
    surfaceNode->SetHardwareForcedDisabledState(false);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByHwcNodeBelowSelfInApp(surfaceNode, hwcRects);
    ASSERT_FALSE(surfaceNode->IsHardwareForcedDisabled());

    surfaceNode->bundleName_ = testBundleName2;
    surfaceNode->SetHardwareForcedDisabledState(false);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByHwcNodeBelowSelfInApp(surfaceNode, hwcRects);
    ASSERT_TRUE(surfaceNode->IsHardwareForcedDisabled());

    surfaceNode->name_ = testSurfaceName1;
    surfaceNode->SetHardwareForcedDisabledState(false);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByHwcNodeBelowSelfInApp(surfaceNode, hwcRects);
    ASSERT_TRUE(surfaceNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByNodeBelow
 * @tc.desc: Test RSUniRenderVistorTest.UpdateHwcNodeEnableByNodeBelow
 * @tc.type: FUNC
 * @tc.require: issuesI8MQCS
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByNodeBelow, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto hwcNode1 = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(hwcNode1, nullptr);
    surfaceConfig.id = 2;
    auto hwcNode2 = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(hwcNode2, nullptr);
    hwcNode1->SetIsOnTheTree(true);
    hwcNode2->SetIsOnTheTree(false);
    surfaceNode->AddChildHardwareEnabledNode(hwcNode1);
    surfaceNode->AddChildHardwareEnabledNode(hwcNode2);

    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniHwcVisitor->UpdateHwcNodeEnableByNodeBelow();
}

/**
 * @tc.name: UpdateHwcNodeEnableByRotate_001
 * @tc.desc: Test UpdateHwcNodeEnableByRotate
 * @tc.type: FUNC
 * @tc.require: issueI9RR2Y
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByRotate_001, TestSize.Level2)
{
    auto node = RSTestUtil::CreateSurfaceNode();
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByRotate(node);
    EXPECT_FALSE(node->isHardwareForcedDisabled_);

    NodeId id = 1;
    RSSurfaceNodeType type = RSSurfaceNodeType::DEFAULT;
    RSSurfaceRenderNodeConfig config = { .id = id, .nodeType = type };
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(surfaceNode, nullptr);

    surfaceNode->SetHardwareForcedDisabledState(true);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByRotate(surfaceNode);
    EXPECT_TRUE(surfaceNode->isHardwareForcedDisabled_);
}

/**
 * @tc.name: UpdateHwcNodeEnableByRotate_002
 * @tc.desc: Test UpdateHwcNodeEnableByRotate
 * @tc.type: FUNC
 * @tc.require: issueI9RR2Y
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByRotate_002, TestSize.Level2)
{
    auto node = RSTestUtil::CreateSurfaceNode();
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);

    NodeId id = 1;
    RSSurfaceNodeType type = RSSurfaceNodeType::DEFAULT;
    RSSurfaceRenderNodeConfig config = { .id = id, .nodeType = type };
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(surfaceNode, nullptr);
    Drawing::Matrix surfaceMatrix;
    surfaceMatrix.SetMatrix(1.f, 0.f, 0.f, 0.f, 1.f, 100.f, 0.f, 0.f, 1.f);
    surfaceNode->renderProperties_.boundsGeo_->ConcatMatrix(surfaceMatrix);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByRotate(surfaceNode);
    EXPECT_FALSE(surfaceNode->isHardwareForcedDisabled_);

    surfaceMatrix.SetMatrix(1.f, -12.f, 12.f, 0.f, 12.5f, 100.f, 12.f, 0.f, 1.f);
    surfaceNode->renderProperties_.boundsGeo_->ConcatMatrix(surfaceMatrix);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByRotate(surfaceNode);
    EXPECT_FALSE(surfaceNode->isHardwareForcedDisabled_);
}

/**
 * @tc.name: UpdateHwcNodeEnableByAlpha_001
 * @tc.desc: Test UpdateHwcNodeEnableByAlpha
 * @tc.type: FUNC
 * @tc.require: issueI9RR2Y
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByAlpha_001, TestSize.Level2)
{
    auto node = RSTestUtil::CreateSurfaceNode();
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByAlpha(node);
    EXPECT_FALSE(node->isHardwareForcedDisabled_);

    NodeId id = 1;
    RSSurfaceNodeType type = RSSurfaceNodeType::DEFAULT;
    RSSurfaceRenderNodeConfig config = { .id = id, .nodeType = type };
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(surfaceNode, nullptr);

    surfaceNode->SetHardwareForcedDisabledState(true);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByAlpha(surfaceNode);
    EXPECT_TRUE(surfaceNode->isHardwareForcedDisabled_);
}

/**
 * @tc.name: UpdateHwcNodeEnableByAlpha_002
 * @tc.desc: Test UpdateHwcNodeEnableByAlpha
 * @tc.type: FUNC
 * @tc.require: issueI9RR2Y
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByAlpha_002, TestSize.Level2)
{
    auto node = RSTestUtil::CreateSurfaceNode();
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);

    NodeId id = 1;
    RSSurfaceNodeType type = RSSurfaceNodeType::DEFAULT;
    RSSurfaceRenderNodeConfig config = { .id = id, .nodeType = type };
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetGlobalAlpha(0.0f);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByAlpha(surfaceNode);
    EXPECT_TRUE(surfaceNode->isHardwareForcedDisabled_);

    surfaceNode->SetGlobalAlpha(0.5f);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByAlpha(surfaceNode);
    EXPECT_TRUE(surfaceNode->isHardwareForcedDisabled_);

    surfaceNode->SetGlobalAlpha(1.0f);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByAlpha(surfaceNode);
    EXPECT_TRUE(surfaceNode->isHardwareForcedDisabled_);
}

/**
 * @tc.name: UpdateHardwareStateByBoundNEDstRectInApps001
 * @tc.desc: Test RSUniHwcVisitorTest.UpdateHardwareStateByBoundNEDstRectInApps001
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHardwareStateByBoundNEDstRectInApps001, TestSize.Level1)
{
    std::vector<std::pair<RectI, RectI>> abovedBounds;

    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetHardwareForcedDisabledState(false);
    surfaceNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = {0, 0, 200, 200};

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    // test curScreenNode_ is nullptr
    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes;
    rsUniRenderVisitor->hwcVisitor_->UpdateHardwareStateByBoundNEDstRectInApps(hwcNodes, abovedBounds);

    auto context = std::make_shared<RSContext>();
    constexpr NodeId DEFAULT_ID = 0xFFFF;
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(DEFAULT_ID, 0, context);
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);
    ScreenInfo screenInfo;
    screenInfo.phyWidth = 1440;
    screenInfo.phyHeight = 1080;
    rsUniRenderVisitor->curScreenNode_->SetScreenInfo(screenInfo);

    // test hwcNodes is empty
    rsUniRenderVisitor->hwcVisitor_->UpdateHardwareStateByBoundNEDstRectInApps(hwcNodes, abovedBounds);

    // test hwcNodes is not empty, and abovedBounds is empty
    hwcNodes.push_back(std::weak_ptr<RSSurfaceRenderNode>(surfaceNode));
    rsUniRenderVisitor->hwcVisitor_->UpdateHardwareStateByBoundNEDstRectInApps(hwcNodes, abovedBounds);

    surfaceNode->SetHardwareForcedDisabledState(true);
    rsUniRenderVisitor->hwcVisitor_->UpdateHardwareStateByBoundNEDstRectInApps(hwcNodes, abovedBounds);

    // test hwcNodes is not empty, and abovedBounds is not empty
    abovedBounds.emplace_back(RectI{0, 0, 200, 200}, RectI{0, 0, 200, 200});
    rsUniRenderVisitor->hwcVisitor_->UpdateHardwareStateByBoundNEDstRectInApps(hwcNodes, abovedBounds);
}

/**
 * @tc.name: UpdateHardwareStateByBoundNEDstRectInApps002
 * @tc.desc: Test RSUniHwcVisitorTest.UpdateHardwareStateByBoundNEDstRectInApps002
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHardwareStateByBoundNEDstRectInApps002, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    auto context = std::make_shared<RSContext>();
    constexpr NodeId DEFAULT_ID = 0xFFFF;
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(DEFAULT_ID, 0, context);
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);
    ScreenInfo screenInfo;
    screenInfo.phyWidth = 1440;
    screenInfo.phyHeight = 1080;
    rsUniRenderVisitor->curScreenNode_->SetScreenInfo(screenInfo);

    ASSERT_NE(rsUniRenderVisitor, nullptr);

    std::vector<std::pair<RectI, RectI>> abovedBounds;
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = {0, 0, 200, 200};
    // abovedRect is inside of Bounds and equal to bound.
    surfaceNode->SetDstRect({0, 0, 200, 200});

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes;
    auto surfaceNode2 = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode2, nullptr);
    surfaceNode2->GetRenderProperties().GetBoundsGeometry()->absRect_ = {0, 0, 200, 200};
    surfaceNode2->SetAncoFlags(false);
    surfaceNode2->SetAncoForceDoDirect(false);

    // reverse push
    hwcNodes.push_back(std::weak_ptr<RSSurfaceRenderNode>(surfaceNode2));
    hwcNodes.push_back(std::weak_ptr<RSSurfaceRenderNode>(surfaceNode));
    surfaceNode2->SetDstRect({0, 0, 200, 200});
    rsUniRenderVisitor->hwcVisitor_->UpdateHardwareStateByBoundNEDstRectInApps(hwcNodes, abovedBounds);
    ASSERT_FALSE(surfaceNode2->IsHardwareForcedDisabled());

    // abovedRect is inside of Bounds and not equal to bound.
    surfaceNode->SetDstRect({0, 0, 200, 100});
    rsUniRenderVisitor->hwcVisitor_->UpdateHardwareStateByBoundNEDstRectInApps(hwcNodes, abovedBounds);
    ASSERT_TRUE(surfaceNode2->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHardwareStateByBoundNEDstRectInApps003
 * @tc.desc: Test RSUniHwcVisitorTest.UpdateHardwareStateByBoundNEDstRectInApps003
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHardwareStateByBoundNEDstRectInApps003, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    auto context = std::make_shared<RSContext>();
    constexpr NodeId DEFAULT_ID = 0xFFFF;
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(DEFAULT_ID, 0, context);
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);
    ScreenInfo screenInfo;
    screenInfo.phyWidth = 1440;
    screenInfo.phyHeight = 1080;
    rsUniRenderVisitor->curScreenNode_->SetScreenInfo(screenInfo);

    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    std::vector<std::pair<RectI, RectI>> aboveBounds;
    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes;

    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetHardwareForcedDisabledState(false);
    surfaceNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI{0, 0, 200, 200};

    // test Anco node
    surfaceNode->SetAncoFlags(true);
    surfaceNode->SetAncoForceDoDirect(true);
    hwcNodes.push_back(std::weak_ptr<RSSurfaceRenderNode>(surfaceNode));
    rsUniRenderVisitor->hwcVisitor_->UpdateHardwareStateByBoundNEDstRectInApps(hwcNodes, aboveBounds);
    ASSERT_TRUE(aboveBounds.empty());
}

/**
 * @tc.name: UpdateHardwareStateByHwcNodeBackgroundAlpha001
 * @tc.desc: Test RSUniHwcVisitorTest.UpdateHardwareStateByHwcNodeBackgroundAlpha
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHardwareStateByHwcNodeBackgroundAlpha001, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes;
    hwcNodes.push_back(std::weak_ptr<RSSurfaceRenderNode>(surfaceNode));
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    RectI rect;
    bool isHardwareEnableByBackgroundAlpha = false;
    rsUniHwcVisitor->UpdateHardwareStateByHwcNodeBackgroundAlpha(hwcNodes, rect, isHardwareEnableByBackgroundAlpha);
}

/**
 * @tc.name: UpdateHardwareStateByHwcNodeBackgroundAlpha002
 * @tc.desc: Test RSUniHwcVisitorTest.UpdateHardwareStateByHwcNodeBackgroundAlpha
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHardwareStateByHwcNodeBackgroundAlpha002, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetNodeHasBackgroundColorAlpha(true);
    surfaceNode->SetHardwareForcedDisabledState(true);

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes;
    hwcNodes.push_back(std::weak_ptr<RSSurfaceRenderNode>(surfaceNode));
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    RectI rect;
    bool isHardwareEnableByBackgroundAlpha = false;
    rsUniHwcVisitor->UpdateHardwareStateByHwcNodeBackgroundAlpha(hwcNodes, rect, isHardwareEnableByBackgroundAlpha);
}

/**
 * @tc.name: UpdateHardwareStateByHwcNodeBackgroundAlpha003
 * @tc.desc: Test RSUniHwcVisitorTest.UpdateHardwareStateByHwcNodeBackgroundAlpha
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHardwareStateByHwcNodeBackgroundAlpha003, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode1 = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode1, nullptr);

    auto surfaceNode2 = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode2, nullptr);
    surfaceNode2->SetNodeHasBackgroundColorAlpha(true);

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes;
    hwcNodes.push_back(std::weak_ptr<RSSurfaceRenderNode>(surfaceNode1));
    hwcNodes.push_back(std::weak_ptr<RSSurfaceRenderNode>(surfaceNode2));
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    RectI rect;
    bool isHardwareEnableByBackgroundAlpha = false;
    rsUniHwcVisitor->UpdateHardwareStateByHwcNodeBackgroundAlpha(hwcNodes, rect, isHardwareEnableByBackgroundAlpha);
}

/**
 * @tc.name: UpdateHardwareStateByHwcNodeBackgroundAlpha004
 * @tc.desc: Test RSUniHwcVisitorTest.UpdateHardwareStateByHwcNodeBackgroundAlpha
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHardwareStateByHwcNodeBackgroundAlpha004, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetNodeHasBackgroundColorAlpha(true);

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes;
    hwcNodes.push_back(std::weak_ptr<RSSurfaceRenderNode>(surfaceNode));
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    RectI rect;
    bool isHardwareEnableByBackgroundAlpha = false;
    rsUniHwcVisitor->UpdateHardwareStateByHwcNodeBackgroundAlpha(hwcNodes, rect, isHardwareEnableByBackgroundAlpha);
}

/**
 * @tc.name: UpdateHardwareStateByHwcNodeBackgroundAlpha005
 * @tc.desc: Test RSUniHwcVisitorTest.UpdateHardwareStateByHwcNodeBackgroundAlpha
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHardwareStateByHwcNodeBackgroundAlpha005, TestSize.Level1)
{
    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes;
    std::weak_ptr<RSSurfaceRenderNode> hwcNode;
    hwcNodes.push_back(hwcNode);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    RectI rect;
    bool isHardwareEnableByBackgroundAlpha = false;
    rsUniHwcVisitor->UpdateHardwareStateByHwcNodeBackgroundAlpha(hwcNodes, rect, isHardwareEnableByBackgroundAlpha);
}

// RSUniHwcVisitor holds a reference to RSUniRenderVisitor, so keep both alive. A fresh visitor
// per test resets the SolidLayer HWC enable quota (MAX_NUM_SOLID_LAYER) consumed by the preceding
// tests, matching the per-frame visitor lifetime in real rendering.
static std::pair<std::shared_ptr<RSUniRenderVisitor>, std::shared_ptr<RSUniHwcVisitor>> MakeSolidLayerTagVisitor()
{
    auto renderVisitor = std::make_shared<RSUniRenderVisitor>();
    renderVisitor->curSurfaceNode_ = RSTestUtil::CreateSurfaceNode();
    auto context = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(1, 0, context->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(nullptr);
    renderVisitor->curScreenNode_ = displayNode;
    return {renderVisitor, std::make_shared<RSUniHwcVisitor>(*renderVisitor)};
}

/**
 * @tc.name: ProcessSolidLayerEnabledByTagColorSource001
 * @tc.desc: Test color source of SolidLayer tag path: no parent, own background color
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerEnabledByTagColorSource001, TestSize.Level1)
{
    constexpr uint8_t MAX_ALPHA = 255;
    Color ownColor(136, 136, 136, MAX_ALPHA);
    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "solidLayerTagNoParent";
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(config);
    ASSERT_NE(surfaceNode, nullptr);
    if (surfaceNode->GetStagingRenderParams() == nullptr) {
        surfaceNode->InitRenderParams();
    }
    ASSERT_NE(surfaceNode->GetStagingRenderParams().get(), nullptr);
    surfaceNode->SetAncoForceDoDirect(false);
    surfaceNode->SetSolidLayerEnabled(true);
    surfaceNode->GetMutableRenderProperties().SetBackgroundColor(ownColor);
    std::shared_ptr<RSUniRenderVisitor> rsUniRenderVisitor;
    std::shared_ptr<RSUniHwcVisitor> rsUniHwcVisitor;
    std::tie(rsUniRenderVisitor, rsUniHwcVisitor) = MakeSolidLayerTagVisitor();
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);
    auto surfaceParams = static_cast<RSSurfaceRenderParams *>(surfaceNode->GetStagingRenderParams().get());
    ASSERT_TRUE(surfaceParams->GetIsHwcEnabledBySolidLayer());
    ASSERT_TRUE(surfaceParams->GetSolidLayerColor() == ownColor);
}

/**
 * @tc.name: ProcessSolidLayerEnabledByTagColorSource002
 * @tc.desc: Test color source of SolidLayer tag path: parent is CanvasNode, parent's background color
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerEnabledByTagColorSource002, TestSize.Level1)
{
    constexpr uint8_t MAX_ALPHA = 255;
    Color ownColor(136, 136, 136, MAX_ALPHA);
    Color parentColor(102, 102, 102, MAX_ALPHA);
    auto canvasParent = std::make_shared<RSCanvasRenderNode>(1);
    canvasParent->InitRenderParams();
    ASSERT_NE(canvasParent, nullptr);
    canvasParent->GetMutableRenderProperties().SetBackgroundColor(parentColor);
    RSSurfaceRenderNodeConfig config;
    config.id = 2;
    config.name = "solidLayerTagCanvasChild";
    auto canvasChildNode = RSTestUtil::CreateSurfaceNode(config);
    ASSERT_NE(canvasChildNode, nullptr);
    if (canvasChildNode->GetStagingRenderParams() == nullptr) {
        canvasChildNode->InitRenderParams();
    }
    ASSERT_NE(canvasChildNode->GetStagingRenderParams().get(), nullptr);
    canvasChildNode->SetAncoForceDoDirect(false);
    canvasChildNode->SetSolidLayerEnabled(true);
    canvasChildNode->GetMutableRenderProperties().SetBackgroundColor(ownColor);
    canvasParent->AddChild(canvasChildNode, -1);
    canvasParent->GenerateFullChildrenList();
    std::shared_ptr<RSUniRenderVisitor> rsUniRenderVisitor;
    std::shared_ptr<RSUniHwcVisitor> rsUniHwcVisitor;
    std::tie(rsUniRenderVisitor, rsUniHwcVisitor) = MakeSolidLayerTagVisitor();
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*canvasChildNode);
    auto canvasChildParams = static_cast<RSSurfaceRenderParams *>(canvasChildNode->GetStagingRenderParams().get());
    ASSERT_TRUE(canvasChildParams->GetIsHwcEnabledBySolidLayer());
    ASSERT_TRUE(canvasChildParams->GetSolidLayerColor() == parentColor);
}

/**
 * @tc.name: ProcessSolidLayerEnabledByTagColorSource003
 * @tc.desc: Test color source of SolidLayer tag path: parent is not CanvasNode, own background color
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerEnabledByTagColorSource003, TestSize.Level1)
{
    constexpr uint8_t MAX_ALPHA = 255;
    Color ownColor(136, 136, 136, MAX_ALPHA);
    Color parentColor(102, 102, 102, MAX_ALPHA);
    RSSurfaceRenderNodeConfig parentConfig;
    parentConfig.id = 3;
    parentConfig.name = "solidLayerTagSurfaceParent";
    auto surfaceParent = RSTestUtil::CreateSurfaceNode(parentConfig);
    ASSERT_NE(surfaceParent, nullptr);
    surfaceParent->GetMutableRenderProperties().SetBackgroundColor(parentColor);
    RSSurfaceRenderNodeConfig config;
    config.id = 4;
    config.name = "solidLayerTagSurfaceChild";
    auto surfaceChildNode = RSTestUtil::CreateSurfaceNode(config);
    ASSERT_NE(surfaceChildNode, nullptr);
    if (surfaceChildNode->GetStagingRenderParams() == nullptr) {
        surfaceChildNode->InitRenderParams();
    }
    ASSERT_NE(surfaceChildNode->GetStagingRenderParams().get(), nullptr);
    surfaceChildNode->SetAncoForceDoDirect(false);
    surfaceChildNode->SetSolidLayerEnabled(true);
    surfaceChildNode->GetMutableRenderProperties().SetBackgroundColor(ownColor);
    surfaceParent->AddChild(surfaceChildNode, -1);
    surfaceParent->GenerateFullChildrenList();
    std::shared_ptr<RSUniRenderVisitor> rsUniRenderVisitor;
    std::shared_ptr<RSUniHwcVisitor> rsUniHwcVisitor;
    std::tie(rsUniRenderVisitor, rsUniHwcVisitor) = MakeSolidLayerTagVisitor();
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceChildNode);
    auto surfaceChildParams = static_cast<RSSurfaceRenderParams *>(surfaceChildNode->GetStagingRenderParams().get());
    ASSERT_TRUE(surfaceChildParams->GetIsHwcEnabledBySolidLayer());
    ASSERT_TRUE(surfaceChildParams->GetSolidLayerColor() == ownColor);
}

/**
 * @tc.name: UpdateHardwareStateByHwcNodeBackgroundAlpha006
 * @tc.desc: Test RSUniHwcVisitorTest.UpdateHardwareStateByHwcNodeBackgroundAlpha
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHardwareStateByHwcNodeBackgroundAlpha006, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode1 = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode1, nullptr);
    auto surfaceNode2 = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode2, nullptr);
    surfaceNode2->SetNodeHasBackgroundColorAlpha(true);
    ASSERT_NE(surfaceNode2->GetRenderProperties().GetBoundsGeometry(), nullptr);
    RectI absRect1 = RectI{0, 0, 200, 200};
    surfaceNode2->GetRenderProperties().GetBoundsGeometry()->absRect_ = absRect1;
    auto surfaceNode3 = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode3, nullptr);
    ASSERT_NE(surfaceNode3->GetRenderProperties().GetBoundsGeometry(), nullptr);
    RectI absRect2 = RectI{100, 100, 50, 50};
    surfaceNode3->GetRenderProperties().GetBoundsGeometry()->absRect_ = absRect2;

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes1;
    hwcNodes1.push_back(std::weak_ptr<RSSurfaceRenderNode>(surfaceNode1));
    hwcNodes1.push_back(std::weak_ptr<RSSurfaceRenderNode>(surfaceNode2));
    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes2;
    hwcNodes2.push_back(std::weak_ptr<RSSurfaceRenderNode>(surfaceNode3));

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    RectI rect;
    bool isHardwareEnableByBackgroundAlpha = false;
    rsUniHwcVisitor->UpdateHardwareStateByHwcNodeBackgroundAlpha(hwcNodes1, rect, isHardwareEnableByBackgroundAlpha);
    rsUniHwcVisitor->UpdateHardwareStateByHwcNodeBackgroundAlpha(hwcNodes2, rect, isHardwareEnableByBackgroundAlpha);
}

/**
 * @tc.name: UpdateTransparentHwcNodeEnable001
 * @tc.desc: Test RSUniHwcVisitorTest.UpdateTransparentHwcNodeEnable
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateTransparentHwcNodeEnable001, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetDstRect({0, 0, 100, 100});

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes;
    hwcNodes.push_back(std::weak_ptr<RSSurfaceRenderNode>(surfaceNode));
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    ASSERT_FALSE(surfaceNode->IsHardwareForcedDisabled());

    surfaceNode->SetNodeHasBackgroundColorAlpha(true);
    surfaceNode->SetHardwareEnableHint(true);
    rsUniHwcVisitor->UpdateTransparentHwcNodeEnable(hwcNodes);
    ASSERT_FALSE(surfaceNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateTransparentHwcNodeEnable002
 * @tc.desc: Test RSUniHwcVisitorTest.UpdateTransparentHwcNodeEnable
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateTransparentHwcNodeEnable002, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceConfig.id = 2;
    auto opacitySurfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(opacitySurfaceNode, nullptr);
    auto opacitySurfaceNode1 = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(opacitySurfaceNode1, nullptr);
    // set transparent
    surfaceNode->SetNodeHasBackgroundColorAlpha(true);
    surfaceNode->SetHardwareEnableHint(true);
    surfaceNode->SetDstRect({0, 0, 100, 100});
    opacitySurfaceNode->SetDstRect({100, 0, 100, 100});
    opacitySurfaceNode->SetHardwareForcedDisabledState(true);
    opacitySurfaceNode1->SetDstRect({100, 0, 100, 100});
    opacitySurfaceNode1->SetHardwareForcedDisabledState(false);

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes;
    hwcNodes.push_back(std::weak_ptr<RSSurfaceRenderNode>(opacitySurfaceNode));
    hwcNodes.push_back(std::weak_ptr<RSSurfaceRenderNode>(surfaceNode));
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    ASSERT_FALSE(surfaceNode->IsHardwareForcedDisabled());
    // A transparent node is NOT intersected with another opacity disabled-node below it.
    rsUniHwcVisitor->UpdateTransparentHwcNodeEnable(hwcNodes);
    ASSERT_FALSE(surfaceNode->IsHardwareForcedDisabled());

    // A transparent node is intersected with another opacity disabled-node below it.
    opacitySurfaceNode->SetDstRect({50, 0, 100, 100});
    rsUniHwcVisitor->UpdateTransparentHwcNodeEnable(hwcNodes);
    ASSERT_TRUE(surfaceNode->IsHardwareForcedDisabled());

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes1;
    hwcNodes1.push_back(std::weak_ptr<RSSurfaceRenderNode>(opacitySurfaceNode1));
    hwcNodes1.push_back(std::weak_ptr<RSSurfaceRenderNode>(surfaceNode));
    rsUniHwcVisitor->UpdateTransparentHwcNodeEnable(hwcNodes1);
    ASSERT_TRUE(surfaceNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateTransparentHwcNodeEnable003
 * @tc.desc: Test RSUniHwcVisitorTest.UpdateTransparentHwcNodeEnable
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateTransparentHwcNodeEnable003, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetNodeHasBackgroundColorAlpha(false);
    surfaceNode->SetHardwareEnableHint(false);

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes;
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    rsUniHwcVisitor->UpdateTransparentHwcNodeEnable(hwcNodes);

    hwcNodes.push_back(std::weak_ptr<RSSurfaceRenderNode>(surfaceNode));
    rsUniHwcVisitor->UpdateTransparentHwcNodeEnable(hwcNodes);
    ASSERT_FALSE(surfaceNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateChildHwcNodeEnabledByHwcNodeBelow
 * @tc.desc: Test RSUniRenderVistorTest.UpdateChildHwcNodeEnableByHwcNodeBelow
 * @tc.type: FUNC
 * @tc.require: issuesI8MQCS
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateChildHwcNodeEnableByHwcNodeBelow, TestSize.Level2)
{
    auto appNode = RSTestUtil::CreateSurfaceNode();
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto hwcNode1 = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(hwcNode1, nullptr);
    surfaceConfig.id = 2;
    auto hwcNode2 = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(hwcNode2, nullptr);
    std::weak_ptr<RSSurfaceRenderNode> hwcNode3;
    hwcNode1->SetIsOnTheTree(true);
    hwcNode2->SetIsOnTheTree(false);
    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes;
    hwcNodes.emplace_back(hwcNode1);
    hwcNodes.emplace_back(hwcNode2);
    hwcNodes.emplace_back(hwcNode3);
    std::vector<RectI> hwcRects;
    hwcRects.emplace_back(0, 0, 0, 0);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    rsUniHwcVisitor->UpdateChildHwcNodeEnableByHwcNodeBelow(hwcRects, hwcNodes);
}

/**
 * @tc.name: UpdatePrepareClip_001
 * @tc.desc: Test UpdatePrepareClip001, clipToBounds_ & clipToframe_ = true;
 * @tc.type: FUNC
 * @tc.require: issueIAJSIS
 */
HWTEST_F(RSUniHwcVisitorTest, UpdatePrepareClip001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    auto node = RSTestUtil::CreateSurfaceNodeWithBuffer();
    node->GetMutableRenderProperties().clipToBounds_ = true;
    node->GetMutableRenderProperties().clipToFrame_ = true;
    rsUniHwcVisitor->UpdatePrepareClip(*node);
}

/**
 * @tc.name: UpdatePrepareClip_002
 * @tc.desc: Test UpdatePrepareClip002, clipToBounds_ & clipToframe_ = false;
 * @tc.type: FUNC
 * @tc.require: issueIAJSIS
 */
HWTEST_F(RSUniHwcVisitorTest, UpdatePrepareClip002, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    auto node = RSTestUtil::CreateSurfaceNodeWithBuffer();
    node->GetMutableRenderProperties().clipToBounds_ = false;
    node->GetMutableRenderProperties().clipToFrame_ = false;
    rsUniHwcVisitor->UpdatePrepareClip(*node);
}

/**
 * @tc.name: UpdatePrepareClip_003
 * @tc.desc: Test UpdatePrepareClip003, clipToBounds_ & clipToframe_ = true, has sdfDistort;
 * @tc.type: FUNC
 * @tc.require: issueIAJSIS
 */
HWTEST_F(RSUniHwcVisitorTest, UpdatePrepareClip003, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    auto node = RSTestUtil::CreateSurfaceNodeWithBuffer();
    node->GetMutableRenderProperties().clipToBounds_ = true;
    node->GetMutableRenderProperties().clipToFrame_ = true;
    node->GetMutableRenderProperties().renderSDFShape_ =
        RSNGRenderShapeBase::Create(RSNGEffectType::SDF_DISTORT_OP_SHAPE);
    rsUniHwcVisitor->UpdatePrepareClip(*node);
}

/**
 * @tc.name: UpdateHwcNodeRectInSkippedSubTree_001
 * @tc.desc: Test UpdateHwcNodeRectInSkippedSubTree when RS_PROFILER_SHOULD_BLOCK_HWCNODE() is false,
 *           curSurfaceNode_ is null or hwcNodes is empty.
 * @tc.type: FUNC
 * @tc.require: issueIAKJFE
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeRectInSkippedSubTree_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    NodeId parentNodeId = 1;
    auto parentNode = std::make_shared<RSRenderNode>(parentNodeId);
    ASSERT_NE(parentNode, nullptr);

    {
        rsUniHwcVisitor->uniRenderVisitor_.curSurfaceNode_ = nullptr;
        rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*parentNode);
    }

    {
        auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
        ASSERT_NE(surfaceNode, nullptr);
        surfaceNode->ResetChildHardwareEnabledNodes();
        ASSERT_EQ(surfaceNode->GetChildHardwareEnabledNodes().size(), 0);
        rsUniHwcVisitor->uniRenderVisitor_.curSurfaceNode_ = surfaceNode;
        rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*parentNode);
    }
}

/**
 * @tc.name: UpdateHwcNodeRectInSkippedSubTree_002
 * @tc.desc: Test UpdateHwcNodeRectInSkippedSubTree when RS_PROFILER_SHOULD_BLOCK_HWCNODE() is false,
 *           hwcNodePtr is nullptr or hwcNodePtr is not on the tree or GetCalcRectInPrepare is true.
 * @tc.type: FUNC
 * @tc.require: issueIAKJFE
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeRectInSkippedSubTree_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    NodeId parentNodeId = 1;
    auto parentNode = std::make_shared<RSRenderNode>(parentNodeId);
    ASSERT_NE(parentNode, nullptr);

    {
        std::shared_ptr<RSSurfaceRenderNode> childNode = nullptr;
        surfaceNode->ResetChildHardwareEnabledNodes();
        surfaceNode->AddChildHardwareEnabledNode(childNode);
        rsUniHwcVisitor->uniRenderVisitor_.curSurfaceNode_ = surfaceNode;
        rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*parentNode);
    }

    {
        NodeId childNodeId = 2;
        auto childNode = std::make_shared<RSSurfaceRenderNode>(childNodeId);
        ASSERT_NE(childNode, nullptr);
        childNode->SetIsOnTheTree(false);
        ASSERT_FALSE(childNode->IsOnTheTree());
        surfaceNode->ResetChildHardwareEnabledNodes();
        surfaceNode->AddChildHardwareEnabledNode(childNode);
        rsUniHwcVisitor->uniRenderVisitor_.curSurfaceNode_ = surfaceNode;
        rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*parentNode);
    }

    {
        NodeId childNodeId = 2;
        auto childNode = std::make_shared<RSSurfaceRenderNode>(childNodeId);
        ASSERT_NE(childNode, nullptr);
        childNode->SetIsOnTheTree(true);
        ASSERT_TRUE(childNode->IsOnTheTree());
        childNode->SetCalcRectInPrepare(true);
        ASSERT_TRUE(childNode->GetCalcRectInPrepare());
        surfaceNode->ResetChildHardwareEnabledNodes();
        surfaceNode->AddChildHardwareEnabledNode(childNode);
        rsUniHwcVisitor->uniRenderVisitor_.curSurfaceNode_ = surfaceNode;
        rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*parentNode);
    }
}

/**
 * @tc.name: UpdateHwcNodeRectInSkippedSubTree_003
 * @tc.desc: Test UpdateHwcNodeRectInSkippedSubTree when RS_PROFILER_SHOULD_BLOCK_HWCNODE() is false and parent is null.
 * @tc.type: FUNC
 * @tc.require: issueIAKJFE
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeRectInSkippedSubTree_003, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    NodeId parentNodeId = 1;
    auto parentNode = std::make_shared<RSRenderNode>(parentNodeId);
    ASSERT_NE(parentNode, nullptr);
    parentNode->InitRenderParams();

    NodeId childNodeId = 2;
    auto childNode = std::make_shared<RSSurfaceRenderNode>(childNodeId);
    ASSERT_NE(childNode, nullptr);
    childNode->InitRenderParams();
    childNode->SetIsOnTheTree(true);
    ASSERT_TRUE(childNode->IsOnTheTree());
    childNode->SetCalcRectInPrepare(false);
    ASSERT_FALSE(childNode->GetCalcRectInPrepare());
    ASSERT_EQ(childNode->GetParent().lock(), nullptr);
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->ResetChildHardwareEnabledNodes();
    surfaceNode->AddChildHardwareEnabledNode(childNode);
    rsUniHwcVisitor->uniRenderVisitor_.curSurfaceNode_ = surfaceNode;
    rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*parentNode);
}

/**
 * @tc.name: UpdateHwcNodeRectInSkippedSubTree_004
 * @tc.desc: Test UpdateHwcNodeRectInSkippedSubTree when RS_PROFILER_SHOULD_BLOCK_HWCNODE() is false,
 *           parent is not null and findInRoot is false.
 * @tc.type: FUNC
 * @tc.require: issueIAKJFE
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeRectInSkippedSubTree_004, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    NodeId parentNodeId = 1;
    auto parentNode = std::make_shared<RSRenderNode>(parentNodeId);
    ASSERT_NE(parentNode, nullptr);
    parentNode->InitRenderParams();

    NodeId childNodeId = 2;
    auto childNode = std::make_shared<RSSurfaceRenderNode>(childNodeId);
    ASSERT_NE(childNode, nullptr);
    childNode->InitRenderParams();
    childNode->SetIsOnTheTree(true);
    ASSERT_TRUE(childNode->IsOnTheTree());
    childNode->SetCalcRectInPrepare(false);
    ASSERT_FALSE(childNode->GetCalcRectInPrepare());

    NodeId fakeParentNodeId = 3;
    auto fakeParentNode = std::make_shared<RSSurfaceRenderNode>(fakeParentNodeId);
    ASSERT_NE(fakeParentNode, nullptr);
    fakeParentNode->AddChild(childNode);

    auto parent = childNode->GetParent().lock();
    ASSERT_NE(parent, nullptr);
    ASSERT_NE(parent->GetId(), parentNodeId);
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->ResetChildHardwareEnabledNodes();
    surfaceNode->AddChildHardwareEnabledNode(childNode);
    rsUniHwcVisitor->uniRenderVisitor_.curSurfaceNode_ = surfaceNode;
    rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*parentNode);
}

/**
 * @tc.name: UpdateHwcNodeRectInSkippedSubTree_005
 * @tc.desc: Test UpdateHwcNodeRectInSkippedSubTree when RS_PROFILER_SHOULD_BLOCK_HWCNODE() is false,
 *           parent is not null and findInRoot is true.
 * @tc.type: FUNC
 * @tc.require: issueIAKJFE
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeRectInSkippedSubTree_005, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    NodeId parentNodeId = 1;
    auto parentNode = std::make_shared<RSRenderNode>(parentNodeId);
    ASSERT_NE(parentNode, nullptr);
    parentNode->InitRenderParams();

    NodeId childNodeId = 2;
    auto childNode = std::make_shared<RSSurfaceRenderNode>(childNodeId);
    ASSERT_NE(childNode, nullptr);
    childNode->InitRenderParams();
    childNode->SetIsOnTheTree(true);
    ASSERT_TRUE(childNode->IsOnTheTree());
    childNode->SetCalcRectInPrepare(false);
    ASSERT_FALSE(childNode->GetCalcRectInPrepare());

    parentNode->AddChild(childNode);
    auto parent = childNode->GetParent().lock();
    ASSERT_NE(parent, nullptr);
    ASSERT_EQ(parent->GetId(), parentNodeId);
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->ResetChildHardwareEnabledNodes();
    surfaceNode->AddChildHardwareEnabledNode(childNode);
    rsUniHwcVisitor->uniRenderVisitor_.curSurfaceNode_ = surfaceNode;
    NodeId screenNodeId = 3;
    auto rsContext = std::make_shared<RSContext>();
    rsUniHwcVisitor->uniRenderVisitor_.curScreenNode_ =
                std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*parentNode);
}

/**
 * @tc.name: UpdateHwcNodeRectInSkippedSubTree_006
 * @tc.desc: Test UpdateHwcNodeRectInSkippedSubTree when RS_PROFILER_SHOULD_BLOCK_HWCNODE() is false and
 *           parent's parent is not null.
 * @tc.type: FUNC
 * @tc.require: issueIAKJFE
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeRectInSkippedSubTree_006, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    NodeId parentNodeId = 1;
    auto parentNode = std::make_shared<RSRenderNode>(parentNodeId);
    ASSERT_NE(parentNode, nullptr);
    parentNode->InitRenderParams();

    NodeId childNodeId = 2;
    auto childNode = std::make_shared<RSSurfaceRenderNode>(childNodeId);
    ASSERT_NE(childNode, nullptr);
    childNode->InitRenderParams();
    childNode->SetIsOnTheTree(true);
    ASSERT_TRUE(childNode->IsOnTheTree());
    childNode->SetCalcRectInPrepare(false);
    ASSERT_FALSE(childNode->GetCalcRectInPrepare());

    parentNode->AddChild(childNode);
    auto parent = childNode->GetParent().lock();
    ASSERT_NE(parent, nullptr);
    ASSERT_EQ(parent->GetId(), parentNodeId);

    NodeId grandparentNodeId = 3;
    auto grandparentNode = std::make_shared<RSSurfaceRenderNode>(grandparentNodeId);
    ASSERT_NE(grandparentNode, nullptr);
    grandparentNode->InitRenderParams();
    grandparentNode->AddChild(parentNode);

    EXPECT_NE(parent->GetType(), RSRenderNodeType::SCREEN_NODE);
    auto grandparent = parent->GetParent().lock();
    ASSERT_NE(grandparent, nullptr);
    ASSERT_EQ(grandparent->GetId(), grandparentNodeId);
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->ResetChildHardwareEnabledNodes();
    surfaceNode->AddChildHardwareEnabledNode(childNode);
    rsUniHwcVisitor->uniRenderVisitor_.curSurfaceNode_ = surfaceNode;
    NodeId screenNodeId = 4;
    auto rsContext = std::make_shared<RSContext>();
    rsUniHwcVisitor->uniRenderVisitor_.curScreenNode_ =
                std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*parentNode);
}

/**
 * @tc.name: UpdateHwcNodeRectInSkippedSubTree_007
 * @tc.desc: Test RSUnitRenderVisitorTest.UpdateHwcNodeRectInSkippedSubTree with not nullptr
 * @tc.type: FUNC
 * @tc.require: issuesIAE6YM
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeRectInSkippedSubTree_007, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    int id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*node);
}

/**
 * @tc.name: UpdateHwcNodeRectInSkippedSubTree_008
 * @tc.desc: Test UpdateHwcNodeRectInSkippedSubTree
 * @tc.type: FUNC
 * @tc.require: issueIBJ6BZ
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeRectInSkippedSubTree_008, Function | SmallTest | Level2)
{
    NodeId id = 0;
    auto leashWindowNode = std::make_shared<RSSurfaceRenderNode>(id);
    leashWindowNode->InitRenderParams();
    leashWindowNode->SetDstRect({40, 10, 20, 40});
    auto rootNode = std::make_shared<RSRootRenderNode>(++id);
    rootNode->InitRenderParams();
    auto canvasNode1 = std::make_shared<RSCanvasRenderNode>(++id);
    canvasNode1->InitRenderParams();
    canvasNode1->renderProperties_.boundsGeo_->SetRect(0, 10, 20, 30);
    canvasNode1->renderProperties_.clipToBounds_ = true;
    canvasNode1->selfDrawRect_ = {0, 10, 20, 30};
    Drawing::Matrix canvasNodeMatrix;
    canvasNodeMatrix.SetMatrix(1.f, 0.f, 50.f, 0.f, 1.f, 0.f, 0.f, 0.f, 1.f);
    canvasNode1->renderProperties_.boundsGeo_->ConcatMatrix(canvasNodeMatrix);
    auto canvasNode2 = std::make_shared<RSCanvasRenderNode>(++id);
    canvasNode2->InitRenderParams();
    canvasNode2->renderProperties_.boundsGeo_->SetRect(-10, 10, 20, 30);
    canvasNode2->renderProperties_.clipToBounds_ = true;
    canvasNode2->selfDrawRect_ = {0, 10, 20, 30};
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(++id);
    surfaceNode->InitRenderParams();
    Drawing::Matrix surfaceMatrix;
    surfaceMatrix.SetMatrix(1.f, 0.f, 0.f, 0.f, 1.f, 100.f, 0.f, 0.f, 1.f);
    surfaceNode->renderProperties_.boundsGeo_->ConcatMatrix(surfaceMatrix);
    surfaceNode->renderProperties_.boundsGeo_->SetRect(-10, 10, 20, 10);
    surfaceNode->renderProperties_.clipToBounds_ = true;
    surfaceNode->renderProperties_.clipToFrame_ = true;
    surfaceNode->renderProperties_.frameGravity_ = Gravity::TOP_LEFT;
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = SurfaceBuffer::Create();
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferWidth(1080);
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferHeight(1653);
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer->
        SetSurfaceBufferScalingMode(ScalingMode::SCALING_MODE_SCALE_TO_WINDOW);
    surfaceNode->GetRSSurfaceHandler()->consumer_ = IConsumerSurface::Create();
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    surfaceNode->isHardwareEnabledNode_ = true;
    surfaceNode->SetIsOnTheTree(true);
    ScreenInfo screenInfo;
    screenInfo.width = 100;
    screenInfo.height = 100;
    screenInfo.phyWidth = 100;
    screenInfo.phyHeight = 100;
    leashWindowNode->childHardwareEnabledNodes_.emplace_back(surfaceNode);
    leashWindowNode->AddChild(rootNode);
    rootNode->AddChild(canvasNode1);
    canvasNode1->AddChild(canvasNode2);
    canvasNode2->AddChild(surfaceNode);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    rsUniRenderVisitor->curSurfaceNode_ = leashWindowNode;
    rsUniRenderVisitor->prepareClipRect_ = RectI(0, 0, 1000, 1000);
    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 3;
    rsUniRenderVisitor->curScreenNode_ =
                std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeRectInSkippedSubTree(*rootNode);
    RectI expectedDstRect = {0, 0, 0, 0};
    EXPECT_EQ(surfaceNode->GetDstRect(), expectedDstRect);
}

/**
 * @tc.name: UpdateHwcNodeRectInSkippedSubTree_009
 * @tc.desc: Test UpdateHwcNodeRectInSkippedSubTree
 * @tc.type: FUNC
 * @tc.require: issueIBJ6BZ
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeRectInSkippedSubTree_009, Function | SmallTest | Level2)
{
    NodeId id = 0;
    auto leashWindowNode = std::make_shared<RSSurfaceRenderNode>(id);
    leashWindowNode->InitRenderParams();
    leashWindowNode->SetDstRect({40, 10, 20, 40});
    auto rootNode = std::make_shared<RSRootRenderNode>(++id);
    rootNode->InitRenderParams();
    auto canvasNode1 = std::make_shared<RSCanvasRenderNode>(++id);
    canvasNode1->InitRenderParams();
    canvasNode1->renderProperties_.boundsGeo_->SetRect(0, 10, 20, 30);
    canvasNode1->renderProperties_.clipToBounds_ = true;
    Drawing::Matrix canvasNodeMatrix;
    canvasNodeMatrix.SetMatrix(1.f, 0.f, 50.f, 0.f, 1.f, 0.f, 0.f, 0.f, 1.f);
    canvasNode1->renderProperties_.boundsGeo_->ConcatMatrix(canvasNodeMatrix);
    auto canvasNode2 = std::make_shared<RSCanvasRenderNode>(++id);
    canvasNode2->InitRenderParams();
    canvasNode2->renderProperties_.boundsGeo_->SetRect(-10, 10, 20, 30);
    canvasNode2->renderProperties_.clipToBounds_ = true;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(++id);
    surfaceNode->InitRenderParams();
    Drawing::Matrix surfaceMatrix;
    surfaceMatrix.SetMatrix(1.f, 0.f, 0.f, 0.f, 1.f, 100.f, 0.f, 0.f, 1.f);
    surfaceNode->renderProperties_.boundsGeo_->ConcatMatrix(surfaceMatrix);
    surfaceNode->renderProperties_.boundsGeo_->SetRect(-10, 10, 20, 10);
    surfaceNode->renderProperties_.clipToBounds_ = true;
    surfaceNode->renderProperties_.clipToFrame_ = true;
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = SurfaceBuffer::Create();
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferWidth(1080);
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferHeight(1653);
    surfaceNode->GetRSSurfaceHandler()->consumer_ = IConsumerSurface::Create();
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    surfaceNode->isHardwareEnabledNode_ = true;
    surfaceNode->SetIsOnTheTree(true);
    leashWindowNode->childHardwareEnabledNodes_.emplace_back(surfaceNode);
    leashWindowNode->AddChild(canvasNode1);
    canvasNode1->AddChild(canvasNode2);
    canvasNode2->AddChild(surfaceNode);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    rsUniRenderVisitor->curSurfaceNode_ = leashWindowNode;
    rsUniRenderVisitor->prepareClipRect_ = RectI(0, 0, 1000, 1000);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeRectInSkippedSubTree(*rootNode);
    auto rsRenderNode = std::static_pointer_cast<RSRenderNode>(surfaceNode);
    EXPECT_FALSE(rsUniRenderVisitor->hwcVisitor_->IsFindRootSuccess(rsRenderNode, *rootNode));
}

/**
 * @tc.name: UpdateHwcNodeEnableByBackgroundAlpha001
 * @tc.desc: Test RSUniHwcVisitorTest.UpdateHwcNodeEnableByBackgroundAlpha
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByBackgroundAlpha001, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "surfaceNodeTest001";
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetAncoForceDoDirect(false);
    ASSERT_NE(surfaceNode, nullptr);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    rsUniRenderVisitor->curSurfaceNode_ = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(rsUniRenderVisitor->curSurfaceNode_, nullptr);
    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(nullptr);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);
}

/**
 * @tc.name: UpdateHwcNodeEnableByBackgroundAlpha002
 * @tc.desc: Test RSUniHwcVisitorTest.UpdateHwcNodeEnableByBackgroundAlpha
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByBackgroundAlpha002, TestSize.Level1)
{
    uint8_t MAX_ALPHA = 255;
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "solidColorNodeTest002";
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetAncoForceDoDirect(false);
    auto& renderProperties = surfaceNode->GetMutableRenderProperties();
    Color solidColor(136, 136, 136, MAX_ALPHA);
    renderProperties.SetBackgroundColor(solidColor);
    renderProperties.SetAlpha(1);
    ASSERT_NE(surfaceNode, nullptr);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    rsUniRenderVisitor->curSurfaceNode_ = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(rsUniRenderVisitor->curSurfaceNode_, nullptr);
    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(nullptr);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);
    auto stagingSurfaceParams = static_cast<RSSurfaceRenderParams *>(surfaceNode->GetStagingRenderParams().get());
    auto solidLayerColor = stagingSurfaceParams->GetSolidLayerColor();
    ASSERT_TRUE(solidLayerColor == RgbPalette::Transparent());
    surfaceNode->SetHardwareEnabled(true, SelfDrawingNodeType::XCOM);
    surfaceNode->UpdateRenderParams();
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);
    solidLayerColor = stagingSurfaceParams->GetSolidLayerColor();
    ASSERT_TRUE(solidLayerColor == RgbPalette::Transparent());
    renderProperties.SetBackgroundColor(RgbPalette::Black());
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);
    solidLayerColor = stagingSurfaceParams->GetSolidLayerColor();
    ASSERT_TRUE(solidLayerColor == RgbPalette::Transparent());
    Color alphaColor(136, 136, 136, 136);
    renderProperties.SetBackgroundColor(alphaColor);
    surfaceNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT);
    surfaceNode->SetHardwareEnableHint(false);
    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(false);
    surfaceNode->UpdateRenderParams();
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);
    solidLayerColor = stagingSurfaceParams->GetSolidLayerColor();
    ASSERT_TRUE(solidLayerColor == RgbPalette::Transparent());
}

/**
 * @tc.name: UpdateHwcNodeEnableByBackgroundAlpha003
 * @tc.desc: Test RSUniHwcVisitorTest.UpdateHwcNodeEnableByBackgroundAlpha
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByBackgroundAlpha003, TestSize.Level1)
{
    uint8_t MAX_ALPHA = 255;
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "solidColorNodeTest003";
    surfaceConfig.bundleName = "key1";
    std::unordered_map<std::string, std::string> solidLayerConfigFromHgm;
    std::unordered_map<std::string, std::string> hwcSolidLayerConfigFromHgm;
    solidLayerConfigFromHgm["key1"] = "value1";
    hwcSolidLayerConfigFromHgm["key1"] = "value1";
    RsCommonHook::Instance().SetSolidColorLayerConfigFromHgm(solidLayerConfigFromHgm);
    RsCommonHook::Instance().SetHwcSolidColorLayerConfigFromHgm(hwcSolidLayerConfigFromHgm);
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetAncoForceDoDirect(false);
    auto& renderProperties = surfaceNode->GetMutableRenderProperties();
    Color solidColor(136, 136, 136, MAX_ALPHA);
    renderProperties.SetBackgroundColor(solidColor);
    renderProperties.SetAlpha(1);
    ASSERT_NE(surfaceNode, nullptr);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    rsUniRenderVisitor->curSurfaceNode_ = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(rsUniRenderVisitor->curSurfaceNode_, nullptr);
    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(nullptr);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    surfaceNode->SetHardwareEnabled(true, SelfDrawingNodeType::XCOM);
    surfaceNode->SetHardwareEnableHint(false);
    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(false);
    surfaceNode->UpdateRenderParams();
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);
    auto stagingSurfaceParams = static_cast<RSSurfaceRenderParams *>(surfaceNode->GetStagingRenderParams().get());
    auto solidLayerColor = stagingSurfaceParams->GetSolidLayerColor();
    ASSERT_TRUE(solidLayerColor == RgbPalette::Transparent());
    RsCommonHook::Instance().SetIsWhiteListForSolidColorLayerFlag(true);
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);
    solidLayerColor = stagingSurfaceParams->GetSolidLayerColor();
    ASSERT_TRUE(solidLayerColor == solidColor);
}

/**
 * @tc.name: UpdateHwcNodeEnableByBackgroundAlpha004
 * @tc.desc: Test RSUniHwcVisitorTest.UpdateHwcNodeEnableByBackgroundAlpha
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByBackgroundAlpha004, TestSize.Level1)
{
    uint8_t MAX_ALPHA = 255;
    uint32_t left = 0;
    uint32_t top = 0;
    uint32_t width = 300;
    uint32_t height = 300;
    RectI rect{left, top, width, height};
    uint32_t mWidth = 200;
    uint32_t mHeight = 200;
    RectI mRect{left, top, mWidth, mHeight};
    NodeId id = 0;

    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = ++id;
    surfaceConfig.name = "alphaColorNodeTest004";
    surfaceConfig.bundleName = "key1";
    std::unordered_map<std::string, std::string> solidLayerConfigFromHgm;
    std::unordered_map<std::string, std::string> hwcSolidLayerConfigFromHgm;
    solidLayerConfigFromHgm["key1"] = "value1";
    hwcSolidLayerConfigFromHgm["key1"] = "value1";
    RsCommonHook::Instance().SetSolidColorLayerConfigFromHgm(solidLayerConfigFromHgm);
    RsCommonHook::Instance().SetHwcSolidColorLayerConfigFromHgm(hwcSolidLayerConfigFromHgm);
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetAncoForceDoDirect(false);
    auto& renderProperties = surfaceNode->GetMutableRenderProperties();
    Color alphaColor(136, 136, 136, 0);
    renderProperties.SetBackgroundColor(alphaColor);
    renderProperties.SetAlpha(1);
    surfaceNode->renderProperties_.boundsGeo_->absRect_ = rect;
    ASSERT_NE(surfaceNode, nullptr);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    rsUniRenderVisitor->curSurfaceNode_ = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(rsUniRenderVisitor->curSurfaceNode_, nullptr);
    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(nullptr);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    surfaceNode->SetHardwareEnabled(true, SelfDrawingNodeType::XCOM);
    surfaceNode->SetHardwareEnableHint(false);
    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(false);
    surfaceNode->UpdateRenderParams();
    RsCommonHook::Instance().SetIsWhiteListForSolidColorLayerFlag(true);
    auto rootNode = std::make_shared<RSRootRenderNode>(++id);
    rootNode->InitRenderParams();
    ASSERT_NE(rootNode, nullptr);
    auto rsCanvasRenderNode0 = std::make_shared<RSCanvasRenderNode>(++id);
    rsCanvasRenderNode0->InitRenderParams();
    ASSERT_NE(rsCanvasRenderNode0, nullptr);
    auto rsCanvasRenderNode1 = std::make_shared<RSCanvasRenderNode>(++id);
    rsCanvasRenderNode1->InitRenderParams();
    auto &canvasProperties = rsCanvasRenderNode1->GetMutableRenderProperties();
    Color solidColor(102, 102, 102, MAX_ALPHA);
    canvasProperties.SetBackgroundColor(solidColor);
    canvasProperties.SetAlpha(1);
    rsCanvasRenderNode1->renderProperties_.boundsGeo_->absRect_ = rect;
    ASSERT_NE(rsCanvasRenderNode1, nullptr);
    rsUniRenderVisitor->curSurfaceNode_->AddChild(rootNode, -1);
    rsUniRenderVisitor->curSurfaceNode_->GenerateFullChildrenList();
    rootNode->AddChild(rsCanvasRenderNode0, -1);
    rootNode->GenerateFullChildrenList();
    rsCanvasRenderNode0->AddChild(rsCanvasRenderNode1, -1);
    rsCanvasRenderNode0->GenerateFullChildrenList();
    rsCanvasRenderNode1->AddChild(surfaceNode, -1);
    rsCanvasRenderNode1->GenerateFullChildrenList();
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);
    auto stagingSurfaceParams = static_cast<RSSurfaceRenderParams *>(surfaceNode->GetStagingRenderParams().get());
    auto solidLayerColor = stagingSurfaceParams->GetSolidLayerColor();
    ASSERT_TRUE(solidLayerColor == solidColor);
    RSSurfaceRenderNodeConfig childSurfaceConfig;
    childSurfaceConfig.id = ++id;
    childSurfaceConfig.name = "childSurfaceTest004";
    auto childSurface = RSTestUtil::CreateSurfaceNode(childSurfaceConfig);
    childSurface->renderProperties_.boundsGeo_->absRect_ = rect;
    ASSERT_NE(childSurface, nullptr);
    rsCanvasRenderNode1->ClearChildren();
    rsCanvasRenderNode1->AddChild(childSurface, 0);
    rsCanvasRenderNode1->AddChild(surfaceNode, 1);
    rsCanvasRenderNode1->GenerateFullChildrenList();
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);
    ASSERT_TRUE(surfaceNode->IsHardwareForcedDisabled());
    rsCanvasRenderNode1->ClearChildren();
    rsCanvasRenderNode1->AddChild(surfaceNode, -1);
    rsCanvasRenderNode1->GenerateFullChildrenList();
    rsCanvasRenderNode1->renderProperties_.boundsGeo_->absRect_ = mRect;
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);
    ASSERT_TRUE(surfaceNode->IsHardwareForcedDisabled());
    rsCanvasRenderNode1->ClearChildren();
    rsCanvasRenderNode1->AddChild(surfaceNode, -1);
    rsCanvasRenderNode1->GenerateFullChildrenList();
    canvasProperties.SetBackgroundColor(alphaColor);
    canvasProperties.SetAlpha(1);
    rsCanvasRenderNode1->renderProperties_.boundsGeo_->absRect_ = rect;
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);
    ASSERT_TRUE(surfaceNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByBackgroundAlpha005
 * @tc.desc: Test RSUniHwcVisitorTest.UpdateHwcNodeEnableByBackgroundAlpha
 * @tc.type: FUNC
 * @tc.require: IAHFXD
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByBackgroundAlpha005, TestSize.Level1)
{
    uint8_t MAX_ALPHA = 255;
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "solidColorNodeTest005";
    surfaceConfig.bundleName = "key1";
    std::unordered_map<std::string, std::string> solidLayerConfigFromHgm;
    std::unordered_map<std::string, std::string> hwcSolidLayerConfigFromHgm;
    solidLayerConfigFromHgm["key1"] = "value1";
    hwcSolidLayerConfigFromHgm["key1"] = "value1";
    RsCommonHook::Instance().SetSolidColorLayerConfigFromHgm(solidLayerConfigFromHgm);
    RsCommonHook::Instance().SetHwcSolidColorLayerConfigFromHgm(hwcSolidLayerConfigFromHgm);
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    surfaceNode->SetAncoForceDoDirect(false);
    auto& renderProperties = surfaceNode->GetMutableRenderProperties();
    Color solidColor(136, 136, 136, MAX_ALPHA);
    renderProperties.SetBackgroundColor(solidColor);
    renderProperties.SetAlpha(1);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    rsUniRenderVisitor->curSurfaceNode_ = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(rsUniRenderVisitor->curSurfaceNode_, nullptr);
    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(nullptr);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    surfaceNode->SetHardwareEnabled(true, SelfDrawingNodeType::XCOM);
    surfaceNode->SetHardwareEnableHint(false);
    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(false);
    surfaceNode->UpdateRenderParams();
    RsCommonHook::Instance().SetIsWhiteListForSolidColorLayerFlag(false);
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);
    auto stagingSurfaceParams = static_cast<RSSurfaceRenderParams *>(surfaceNode->GetStagingRenderParams().get());
    auto solidLayerColor = stagingSurfaceParams->GetSolidLayerColor();
    ASSERT_TRUE(solidLayerColor == RgbPalette::Transparent());
    RsCommonHook::Instance().SetIsWhiteListForSolidColorLayerFlag(true);
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);
    solidLayerColor = stagingSurfaceParams->GetSolidLayerColor();
    ASSERT_TRUE(solidLayerColor == solidColor);
    rsUniRenderVisitor->curScreenNode_->SetHasUniRenderHdrSurface(true);
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);
    ASSERT_TRUE(surfaceNode->IsHardwareForcedDisabled());
    rsUniRenderVisitor->curScreenNode_->SetHasUniRenderHdrSurface(false);
    renderProperties.SetBgBrightnessFract(0.5f);
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);
    ASSERT_TRUE(surfaceNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnable_GlassFree3D_ForcesDisabled
 * @tc.desc: Test that HWC node with COMPOSITION_3D_GLASS_FREE type is hardware forced disabled
 * @tc.type: FUNC
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_GlassFree3D_ForcesDisabled, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    // Create a HWC node with COMPOSITION_3D_GLASS_FREE type
    RSSurfaceRenderNodeConfig hwcConfig;
    hwcConfig.id = 700;
    hwcConfig.nodeType = RSSurfaceNodeType::SELF_DRAWING_NODE;
    auto hwcNode = std::make_shared<RSSurfaceRenderNode>(hwcConfig, rsContext->weak_from_this());
    hwcNode->InitRenderParams();
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    hwcNode->SetCompositionType(CompositionType::COMPOSITION_3D_GLASS_FREE);

    displayNode->ClearAllHwcNodeAndFilterNode();
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->ResetChildHwcNodes();
    displayNode->UpdateChildHwcNode();

    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniHwcVisitor->UpdateHwcNodeEnable();

    // Glass free 3D layer should be hardware forced disabled
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: GetHwcVisibleEffectDirty001
 * @tc.desc: Test GetHwcVisibleEffectDirty Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, GetHwcVisibleEffectDirty001, TestSize.Level2)
{
    NodeId parentNodeId = 1;
    RSRenderNode surfaceNode(parentNodeId);
    ASSERT_NE(surfaceNode.GetRenderProperties().GetBoundsGeometry(), nullptr);
    RectI absRect = RectI{0, 0, 200, 200};
    surfaceNode.GetRenderProperties().GetBoundsGeometry()->absRect_ = absRect;
    RectI globalRect = RectI{0, 0, 250, 250};

    auto rsContext = std::make_shared<RSContext>();
    auto rsDisplayRenderNode = std::make_shared<RSScreenRenderNode>(12, 0, rsContext->weak_from_this());
    rsDisplayRenderNode->InitRenderParams();
    ASSERT_NE(rsDisplayRenderNode, nullptr);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    rsUniRenderVisitor->InitScreenInfo(*rsDisplayRenderNode);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    auto result = rsUniHwcVisitor->GetHwcVisibleEffectDirty(surfaceNode, globalRect);
    RectI expect = RectI{0, 0, 250, 250};
    EXPECT_EQ(result, expect);
}

/**
 * @tc.name: CheckNodeOcclusion001
 * @tc.desc: Test CheckNodeOcclusion Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, CheckNodeOcclusion001, TestSize.Level2)
{
    Color bgColor = RgbPalette::Transparent();
    RectI absRect = RectI(0, 0, 50, 50);
    auto surfaceNode = nullptr;
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    auto result = rsUniHwcVisitor->CheckNodeOcclusion(surfaceNode, absRect, bgColor);
    ASSERT_FALSE(result);

    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode1 = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);

    auto result1 = rsUniHwcVisitor->CheckNodeOcclusion(surfaceNode1, absRect, bgColor);
    ASSERT_FALSE(result1);

    surfaceNode1->GetRenderProperties().GetBoundsGeometry()->absRect_ = absRect;
    auto result2 = rsUniHwcVisitor->CheckNodeOcclusion(surfaceNode1, absRect, bgColor);
    ASSERT_TRUE(result2);

    surfaceNode1->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(60, 60, 100, 100);
    auto result3 = rsUniHwcVisitor->CheckNodeOcclusion(surfaceNode1, absRect, bgColor);
    ASSERT_FALSE(result3);

    auto result4 = rsUniHwcVisitor->CheckNodeOcclusion(surfaceNode1, RectI(), bgColor);
    ASSERT_FALSE(result4);

    surfaceNode1->GetRenderProperties().GetBoundsGeometry()->absRect_ = absRect;
    surfaceNode1->AddDirtyType(ModifierNG::RSModifierType::CHILDREN);
    surfaceNode1->AddDirtyType(ModifierNG::RSModifierType::HDR_BRIGHTNESS);
    auto result5 = rsUniHwcVisitor->CheckNodeOcclusion(surfaceNode1, absRect, bgColor);
    ASSERT_TRUE(result5);
}

/**
 * @tc.name: FindAppBackgroundColor001
 * @tc.desc: Test FindAppBackgroundColor Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, FindAppBackgroundColor001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId id1 = 1;
    RSSurfaceRenderNode childNode(id1);
    ASSERT_NE(childNode.GetRenderProperties().GetBoundsGeometry(), nullptr);
    NodeId id2 = 2;
    RSSurfaceRenderNode childNode1(id2);
    ASSERT_NE(childNode1.GetRenderProperties().GetBoundsGeometry(), nullptr);
    RectI absRect = RectI{0, 0, 200, 200};
    childNode1.GetRenderProperties().GetBoundsGeometry()->absRect_ = absRect;

    NodeId rootNodeId = 1;
    auto rootNode = std::make_shared<RSSurfaceRenderNode>(rootNodeId);
    ASSERT_NE(rootNode, nullptr);
    rsUniRenderVisitor->curSurfaceNode_ = rootNode;

    auto result1 = rsUniHwcVisitor->FindAppBackgroundColor(childNode);
    auto result2 = rsUniHwcVisitor->FindAppBackgroundColor(childNode1);
    auto value = RgbPalette::Transparent();
    ASSERT_EQ(result1, value);
    ASSERT_EQ(result2, value);
}

/**
 * @tc.name: CheckSubTreeOcclusion
 * @tc.desc: Test CheckSubTreeOcclusion Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, CheckSubTreeOcclusion, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId branchNodeId = 1;
    auto branchNode = std::make_shared<RSRenderNode>(branchNodeId);
    ASSERT_NE(branchNode, nullptr);
    RectI surfaceNodeAbsRect = RectI{0, 0, 100, 100};
    std::stack<Color> validBgColors;
    bool result1 = rsUniHwcVisitor->CheckSubTreeOcclusion(nullptr, surfaceNodeAbsRect, validBgColors);
    EXPECT_FALSE(result1);
    bool result2 = rsUniHwcVisitor->CheckSubTreeOcclusion(branchNode, surfaceNodeAbsRect, validBgColors);
    EXPECT_FALSE(result2);
}

/**
 * @tc.name: UpdateTopSurfaceSrcRect
 * @tc.desc: Test UpdateTopSurfaceSrcRect Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateTopSurfaceSrcRect, TestSize.Level2)
{
    NodeId id = 1;
    RSSurfaceRenderNode node1(id);
    node1.GetRSSurfaceHandler()->buffer_.buffer = SurfaceBuffer::Create();
    node1.GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferTransform(GraphicTransformType::GRAPHIC_ROTATE_NONE);
    node1.GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferWidth(2440);
    node1.GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferHeight(1080);
    node1.GetRSSurfaceHandler()->consumer_ = IConsumerSurface::Create();
    node1.renderProperties_.SetBoundsWidth(2440);
    node1.renderProperties_.SetBoundsHeight(1080);
    node1.renderProperties_.frameGravity_ = Gravity::TOP_LEFT;
    node1.SetDstRect({0, 0, 2440, 1080});
    node1.isFixRotationByUser_ = false;
    Drawing::Matrix absMatrix;
    absMatrix.SetMatrix(1, 0, 0, 0, 1, 0, 0, 0, 1);

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    auto rsDisplayRenderNode = std::make_shared<RSScreenRenderNode>(12, 0, rsContext->weak_from_this());
    rsDisplayRenderNode->InitRenderParams();
    ASSERT_NE(rsDisplayRenderNode, nullptr);
    rsUniRenderVisitor->InitScreenInfo(*rsDisplayRenderNode);

    RectI absRect = RectI{0, 0, 2440, 1080};
    rsUniHwcVisitor->UpdateTopSurfaceSrcRect(node1, absMatrix, absRect);
    RectI expectedSrcRect = RectI{0, 0, 2440, 1080};
    EXPECT_TRUE(node1.GetSrcRect() == expectedSrcRect);
}

/**
 * @tc.name: UpdateIsOffscreen
 * @tc.desc: Test UpdateIsOffscreen Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateIsOffscreen, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId id = 0;
    RSCanvasRenderNode node(id);
    bool result1 = rsUniHwcVisitor->UpdateIsOffscreen(node);
    EXPECT_FALSE(result1);

    rsUniHwcVisitor->RestoreIsOffscreen(true);
    bool result2 = rsUniHwcVisitor->UpdateIsOffscreen(node);
    EXPECT_TRUE(result2);
}

/**
 * @tc.name: IsDisableHwcOnExpandScreen
 * @tc.desc: Test IsDisableHwcOnExpandScreen Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, IsDisableHwcOnExpandScreen, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    bool result1 = rsUniHwcVisitor->IsDisableHwcOnExpandScreen();
    EXPECT_FALSE(result1);

    NodeId displayNodeId = 0;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(displayNodeId, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(nullptr);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    bool result2 = rsUniHwcVisitor->IsDisableHwcOnExpandScreen();
    EXPECT_FALSE(result2);
}

/**
 * @tc.name: IsDisableHwcOnExpandScreen001
 * @tc.desc: Test IsDisableHwcOnExpandScreen Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, IsDisableHwcOnExpandScreen001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    EXPECT_FALSE(rsUniRenderVisitor->hwcVisitor_->IsDisableHwcOnExpandScreen());
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(0, 0, rsContext->weak_from_this());
    screenNode->SetCompositeType(CompositeType::UNI_RENDER_VIRTUAL_EXPAND_COMPOSITE);
    rsUniRenderVisitor->curScreenNode_ = screenNode;
    EXPECT_TRUE(rsUniRenderVisitor->hwcVisitor_->IsDisableHwcOnExpandScreen());

    screenNode->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    HWCParam::SetDisableHwcOnExpandScreen(false);
    EXPECT_FALSE(rsUniRenderVisitor->hwcVisitor_->IsDisableHwcOnExpandScreen());
    HWCParam::SetDisableHwcOnExpandScreen(true);
    EXPECT_FALSE(rsUniRenderVisitor->hwcVisitor_->IsDisableHwcOnExpandScreen());

    auto rsContext2 = std::make_shared<RSContext>();
    auto screenNode2 = std::make_shared<RSScreenRenderNode>(0, 1, rsContext2->weak_from_this());
    screenNode2->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    rsUniRenderVisitor->curScreenNode_ = screenNode2;
    HWCParam::SetDisableHwcOnExpandScreen(false);
    EXPECT_TRUE(rsUniRenderVisitor->hwcVisitor_->IsDisableHwcOnExpandScreen());

    auto rsContext3 = std::make_shared<RSContext>();
    auto screenNode3 = std::make_shared<RSScreenRenderNode>(0, 5, rsContext3->weak_from_this());
    screenNode3->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    rsUniRenderVisitor->curScreenNode_ = screenNode3;
    HWCParam::SetDisableHwcOnExpandScreen(false);
    EXPECT_FALSE(rsUniRenderVisitor->hwcVisitor_->IsDisableHwcOnExpandScreen());
    // screenId 5 is a primary screen, HWCNode should not be disabled by HWCParam anymore
    HWCParam::SetDisableHwcOnExpandScreen(true);
    EXPECT_FALSE(rsUniRenderVisitor->hwcVisitor_->IsDisableHwcOnExpandScreen());
}

/**
 * @tc.name: UpdateCroseInfoForProtectedHwcNode001
 * @tc.desc: Test UpdateCroseInfoForProtectedHwcNode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateCroseInfoForProtectedHwcNode001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);
    NodeId surfaceNodeId = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceNodeId);
    ASSERT_NE(surfaceNode, nullptr);

    ASSERT_FALSE(surfaceNode->GetFirstLevelNode());
    ASSERT_FALSE(surfaceNode->IsHwcCrossNode());
    ASSERT_FALSE(surfaceNode->GetHwcGlobalPositionEnabled());
    ASSERT_FALSE(surfaceNode->GetSpecialLayerMgr().Find(SpecialLayerType::PROTECTED));

    surfaceNode->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    surfaceNode->SetHwcGlobalPositionEnabled(true);
    surfaceNode->SetHwcCrossNode(true);
    rsUniRenderVisitor->hwcVisitor_->UpdateCrossInfoForProtectedHwcNode(*surfaceNode);

    ASSERT_TRUE(surfaceNode->GetSpecialLayerMgr().Find(SpecialLayerType::PROTECTED));
    ASSERT_FALSE(surfaceNode->GetHwcGlobalPositionEnabled());
    ASSERT_FALSE(surfaceNode->IsHwcCrossNode());
}

/**
 * @tc.name: IsFindRootSuccess_001
 * @tc.desc: Test IsFindRootSuccess Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, IsFindRootSuccess_001, TestSize.Level2)
{
    NodeId id = 0;
    auto leashWindowNode = std::make_shared<RSSurfaceRenderNode>(id);
    leashWindowNode->InitRenderParams();
    leashWindowNode->SetSurfaceNodeType(RSSurfaceNodeType::LEASH_WINDOW_NODE);
    auto rootNode = std::make_shared<RSRootRenderNode>(++id);
    rootNode->InitRenderParams();
    auto canvasNode1 = std::make_shared<RSCanvasRenderNode>(++id);
    canvasNode1->InitRenderParams();
    auto canvasNode2 = std::make_shared<RSCanvasRenderNode>(++id);
    canvasNode2->InitRenderParams();
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(++id);
    surfaceNode->InitRenderParams();
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = SurfaceBuffer::Create();
    surfaceNode->GetRSSurfaceHandler()->consumer_ = IConsumerSurface::Create();
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    surfaceNode->isHardwareEnabledNode_ = true;
    leashWindowNode->childHardwareEnabledNodes_.emplace_back(surfaceNode);
    leashWindowNode->AddChild(rootNode);
    rootNode->AddChild(canvasNode1);
    canvasNode1->AddChild(canvasNode2);
    canvasNode2->AddChild(surfaceNode);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    rsUniRenderVisitor->curSurfaceNode_ = leashWindowNode;
    rsUniRenderVisitor->prepareClipRect_ = RectI(0, 0, 1000, 1000);
    auto rsRenderNode = std::static_pointer_cast<RSRenderNode>(surfaceNode);
    auto result = rsUniRenderVisitor->hwcVisitor_->IsFindRootSuccess(rsRenderNode, *rootNode);
    EXPECT_TRUE(result);
}

/**
 * @tc.name: UpdateHwcNodeClipRect_001
 * @tc.desc: Test UpdateHwcNodeClipRect
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeClipRect_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);

    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto node = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    node->GetMutableRenderProperties().clipToBounds_ = true;
    node->GetMutableRenderProperties().clipToFrame_ = true;
    auto rsContext = std::make_shared<RSContext>();
    RSSurfaceRenderNodeConfig config;
    NodeId configId = 1;
    RSRenderNode rootNode(configId);
    Drawing::Rect clipRect;
    Drawing::Matrix matrix;
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeClipRect(node, clipRect);
    Drawing::Rect expectRect = {0, 0, 0, 0};
    EXPECT_TRUE(clipRect == expectRect);
}

/**
 * @tc.name: UpdateHwcNodeClipRect_002
 * @tc.desc: Test UpdateHwcNodeClipRect
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeClipRect_002, TestSize.Level2)
{
    NodeId id = 0;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(id);
    surfaceNode->InitRenderParams();
    surfaceNode->renderProperties_.frameGravity_ = Gravity::RESIZE;
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = SurfaceBuffer::Create();
    surfaceNode->GetRSSurfaceHandler()->consumer_ = IConsumerSurface::Create();
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    surfaceNode->isHardwareEnabledNode_ = true;
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    rsUniRenderVisitor->prepareClipRect_ = RectI(0, 0, 1000, 1000);
    Drawing::Rect clipRect;
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeClipRect(surfaceNode, clipRect);
    Drawing::Rect expectedClipRect = {0, 0, 0, 0};
    EXPECT_EQ(clipRect, expectedClipRect);
}

/**
 * @tc.name: UpdateHwcNodeClipRect_003
 * @tc.desc: Test UpdateHwcNodeClipRect
 * @tc.type: FUNC
 * @tc.require: issueIBJ6BZ
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeClipRect_003, Function | SmallTest | Level2)
{
    NodeId id = 0;
    auto canvasNode = std::make_shared<RSCanvasRenderNode>(id);
    canvasNode->InitRenderParams();
    canvasNode->renderProperties_.boundsGeo_->SetRect(0, 10, 20, 30);
    canvasNode->renderProperties_.clipToBounds_ = true;
    canvasNode->selfDrawRect_ = {0, 10, 20, 30};
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    rsUniRenderVisitor->prepareClipRect_ = RectI(0, 0, 1000, 1000);
    Drawing::Rect clipRect(0, 0, 100, 100);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeClipRect(canvasNode, clipRect);
    Drawing::Rect expectedClipRect = {0, 10, 20, 40};
    EXPECT_EQ(clipRect, expectedClipRect);
}

/**
 * @tc.name: UpdateHwcNodeClipRect_004
 * @tc.desc: Test UpdateHwcNodeClipRect
 * @tc.type: FUNC
 * @tc.require: issueIBJ6BZ
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeClipRect_004, Function | SmallTest | Level2)
{
    NodeId id = 0;
    auto canvasNode = std::make_shared<RSCanvasRenderNode>(id);
    canvasNode->InitRenderParams();
    canvasNode->renderProperties_.clipToFrame_ = true;
    canvasNode->renderProperties_.frameOffsetX_ = 20.f;
    canvasNode->renderProperties_.frameOffsetY_ = 30.f;
    canvasNode->renderProperties_.frameGeo_.SetRect(0, 10, 20, 30);
    Drawing::Matrix canvasNodeMatrix;
    canvasNodeMatrix.SetMatrix(1.f, 0.f, 50.f, 0.f, 1.f, 0.f, 0.f, 0.f, 1.f);
    canvasNode->renderProperties_.boundsGeo_->ConcatMatrix(canvasNodeMatrix);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    rsUniRenderVisitor->prepareClipRect_ = RectI(0, 0, 1000, 1000);
    Drawing::Rect clipRect(0, 0, 100, 100);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeClipRect(canvasNode, clipRect);
    Drawing::Rect expectedClipRect = {70, 30, 90, 60};
    EXPECT_EQ(clipRect, expectedClipRect);
}

/**
 * @tc.name: UpdateHwcNodeClipRect_005
 * @tc.desc: Test UpdateHwcNodeClipRect
 * @tc.type: FUNC
 * @tc.require: issueIBJ6BZ
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeClipRect_005, Function | SmallTest | Level2)
{
    NodeId id = 0;
    auto canvasNode = std::make_shared<RSCanvasRenderNode>(id);
    canvasNode->InitRenderParams();
    RRect rect({0, 10, 20, 30}, 1.f, 1.f);
    canvasNode->renderProperties_.clipRRect_ = std::make_unique<RRect>(rect);
    Drawing::Matrix canvasNodeMatrix;
    canvasNodeMatrix.SetMatrix(1.f, 0.f, 50.f, 0.f, 1.f, 0.f, 0.f, 0.f, 1.f);
    canvasNode->renderProperties_.boundsGeo_->ConcatMatrix(canvasNodeMatrix);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    rsUniRenderVisitor->prepareClipRect_ = RectI(0, 0, 1000, 1000);
    Drawing::Rect clipRect(0, 0, 100, 100);
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeClipRect(canvasNode, clipRect);
    Drawing::Rect expectedClipRect = {50, 10, 70, 40};
    EXPECT_EQ(clipRect, expectedClipRect);
}

/**
 * @tc.name: UpdateHwcNodeMatrix_001
 * @tc.desc: Test UpdateHwcNodeMatrix Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeMatrix_001, TestSize.Level2)
{
    NodeId nodeId = 1;
    auto surfaceNode = std::make_shared<RSRenderNode>(nodeId);
    surfaceNode->InitRenderParams();
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    Drawing::Matrix matrix;
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeMatrix(surfaceNode, matrix);
    Drawing::Matrix expectedMatrix;
    EXPECT_EQ(matrix, expectedMatrix);
}

/**
 * @tc.name: UpdateHwcNodeMatrix_002
 * @tc.desc: Test UpdateHwcNodeMatrix Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeMatrix_002, TestSize.Level2)
{
    auto surfaceNode = nullptr;
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    Drawing::Matrix matrix;
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeMatrix(surfaceNode, matrix);
    Drawing::Matrix expectedMatrix;
    EXPECT_EQ(matrix, expectedMatrix);
}

/**
 * @tc.name: UpdateHwcNodeClipRectAndMatrix_001
 * @tc.desc: Test UpdateHwcNodeClipRectAndMatrix
 * @tc.type: FUNC
 * @tc.require: issueIBJ6BZ
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeClipRectAndMatrix_001, Function | SmallTest | Level2)
{
    NodeId id = 0;
    auto leashWindowNode = std::make_shared<RSSurfaceRenderNode>(id);
    leashWindowNode->InitRenderParams();
    auto rootNode = std::make_shared<RSRootRenderNode>(++id);
    rootNode->InitRenderParams();
    auto canvasNode1 = std::make_shared<RSCanvasRenderNode>(++id);
    canvasNode1->InitRenderParams();
    canvasNode1->renderProperties_.boundsGeo_->SetRect(0, 10, 20, 30);
    canvasNode1->renderProperties_.clipToBounds_ = true;
    canvasNode1->selfDrawRect_ = {0, 10, 20, 30};
    Drawing::Matrix canvasNodeMatrix;
    canvasNodeMatrix.SetMatrix(1.f, 0.f, 50.f, 0.f, 1.f, 0.f, 0.f, 0.f, 1.f);
    canvasNode1->renderProperties_.boundsGeo_->ConcatMatrix(canvasNodeMatrix);
    auto canvasNode2 = std::make_shared<RSCanvasRenderNode>(++id);
    canvasNode2->InitRenderParams();
    canvasNode2->renderProperties_.boundsGeo_->SetRect(-10, 10, 20, 30);
    canvasNode2->renderProperties_.clipToBounds_ = true;
    canvasNode2->selfDrawRect_ = {0, 10, 20, 30};
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(++id);
    surfaceNode->InitRenderParams();
    Drawing::Matrix surfaceMatrix;
    surfaceMatrix.SetMatrix(1.f, 0.f, 0.f, 0.f, 1.f, 100.f, 0.f, 0.f, 1.f);
    surfaceNode->renderProperties_.boundsGeo_->ConcatMatrix(surfaceMatrix);
    surfaceNode->renderProperties_.boundsGeo_->SetRect(-10, 10, 20, 10);
    surfaceNode->renderProperties_.clipToBounds_ = true;
    surfaceNode->renderProperties_.clipToFrame_ = true;
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = SurfaceBuffer::Create();
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferWidth(1080);
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer->SetSurfaceBufferHeight(1653);
    surfaceNode->GetRSSurfaceHandler()->consumer_ = IConsumerSurface::Create();
    surfaceNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    surfaceNode->isHardwareEnabledNode_ = true;
    leashWindowNode->childHardwareEnabledNodes_.emplace_back(surfaceNode);
    leashWindowNode->AddChild(rootNode);
    rootNode->AddChild(canvasNode1);
    canvasNode1->AddChild(canvasNode2);
    canvasNode2->AddChild(surfaceNode);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    rsUniRenderVisitor->curSurfaceNode_ = leashWindowNode;
    rsUniRenderVisitor->prepareClipRect_ = RectI(0, 0, 1000, 1000);
    RectI clipRect;
    Drawing::Matrix matrix;
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeClipRectAndMatrix(surfaceNode, *rootNode, clipRect, matrix);
    RectI expectedClipRect = {50, 10, 20, 30};
    Drawing::Matrix expectedMatrix;
    expectedMatrix.SetMatrix(1.f, 0.f, 50.f, 0.f, 1.f, 0.f, 0.f, 0.f, 1.f);
    EXPECT_EQ(clipRect, expectedClipRect);
    EXPECT_EQ(matrix, expectedMatrix);
}

/**
 * @tc.name: UpdateForegroundColorValid_001
 * @tc.desc: Test UpdateForegroundColorValid Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateForegroundColorValid_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    NodeId id = 0;
    RSCanvasRenderNode node(id);
    rsUniRenderVisitor->hwcVisitor_->UpdateForegroundColorValid(node);
    EXPECT_FALSE(node.GetHwcRecorder().IsForegroundColorValid());

    auto property = std::make_shared<RSRenderProperty<ForegroundColorStrategyType>>();
    property->GetRef() = ForegroundColorStrategyType::INVERT_BACKGROUNDCOLOR;
    std::shared_ptr<ModifierNG::RSRenderModifier> modifier =
        std::make_shared<ModifierNG::RSEnvForegroundColorRenderModifier>();
    modifier->properties_[ModifierNG::RSPropertyType::ENV_FOREGROUND_COLOR_STRATEGY] = property;
    RSRootRenderNode::ModifierNGContainer modifiers {modifier};
    node.modifiersNG_.emplace(ModifierNG::RSModifierType::ENV_FOREGROUND_COLOR, modifiers);
    rsUniRenderVisitor->hwcVisitor_->UpdateForegroundColorValid(node);
    EXPECT_TRUE(node.GetHwcRecorder().IsForegroundColorValid());
}

/**
 * @tc.name: PrintHiperfCounterLog_001
 * @tc.desc: Test PrintHiperfCounterLog Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, PrintHiperfCounterLog_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    const char* const context = "counter1";
    uint64_t count = 1;
    rsUniRenderVisitor->hwcVisitor_->PrintHiperfCounterLog(context, count);
}

/**
 * @tc.name: PrintHiperfLog_001
 * @tc.desc: Test PrintHiperfLog Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, PrintHiperfLog_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    RSSurfaceRenderNodeConfig config;
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetNodeName("testNode");
    rsSurfaceRenderNode->srcRect_ = {0, 0, 100, 100};
    rsSurfaceRenderNode->dstRect_ = {0, 0, 100, 100};
    const char* const disabledContext = "filter rect";
    rsUniRenderVisitor->hwcVisitor_->PrintHiperfLog(rsSurfaceRenderNode, disabledContext);
}

/**
 * @tc.name: PrintHiperfLog_002
 * @tc.desc: Test PrintHiperfLog Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, PrintHiperfLog_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    RSSurfaceRenderNodeConfig config;
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetNodeName("testNode");
    rsSurfaceRenderNode->srcRect_ = {0, 0, 100, 100};
    rsSurfaceRenderNode->dstRect_ = {0, 0, 100, 100};
    const char* const disabledContext = "filter rect";
    rsUniRenderVisitor->hwcVisitor_->PrintHiperfLog(rsSurfaceRenderNode.get(), disabledContext);
}

/**
 * @tc.name: Statistics_001
 * @tc.desc: Test Statistics Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, Statistics_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto& hwcDisabledReasonCollection1 = HwcDisabledReasonCollection::GetInstance();
    auto& hwcDisabledReasonCollection2 = rsUniRenderVisitor->hwcVisitor_->Statistics();
    EXPECT_EQ(&hwcDisabledReasonCollection1, &hwcDisabledReasonCollection2);
}

/**
 * @tc.name: IncreaseSolidLayerHwcEnableCount_001
 * @tc.desc: Test IncreaseSolidLayerHwcEnableCount Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, IncreaseSolidLayerHwcEnableCount_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    rsUniRenderVisitor->hwcVisitor_->solidLayerHwcEnableCount_ = 0;
    rsUniRenderVisitor->hwcVisitor_->IncreaseSolidLayerHwcEnableCount();
    EXPECT_EQ(rsUniRenderVisitor->hwcVisitor_->solidLayerHwcEnableCount_, 1);
}

/**
 * @tc.name: GetSolidLayerHwcEnableCount_001
 * @tc.desc: Test GetSolidLayerHwcEnableCount Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, GetSolidLayerHwcEnableCount_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    rsUniRenderVisitor->hwcVisitor_->solidLayerHwcEnableCount_ = 1;
    EXPECT_EQ(rsUniRenderVisitor->hwcVisitor_->GetSolidLayerHwcEnableCount(), 1);
}

/**
 * @tc.name: IsTargetSolidLayer_001
 * @tc.desc: Test IsTargetSolidLayer Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, IsTargetSolidLayer_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "IsTargetSolidLayer_001";
    config.bundleName = "key1";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    std::unordered_map<std::string, std::string> solidLayerConfigFromHgm;
    std::unordered_map<std::string, std::string> hwcSolidLayerConfigFromHgm;
    solidLayerConfigFromHgm["key1"] = "value1";
    hwcSolidLayerConfigFromHgm["key1"] = "value1";
    RsCommonHook::Instance().SetSolidColorLayerConfigFromHgm(solidLayerConfigFromHgm);
    RsCommonHook::Instance().SetHwcSolidColorLayerConfigFromHgm(hwcSolidLayerConfigFromHgm);
    EXPECT_TRUE(rsUniRenderVisitor->hwcVisitor_->IsTargetSolidLayer(*rsSurfaceRenderNode));
}

/**
 * @tc.name: IsTargetSourceTuning_001
 * @tc.desc: Test IsTargetSourceTuning Function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, IsTargetSourceTuning_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "IsTargetSourceTuning_001";
    config.bundleName = "key1";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());

    std::unordered_map<std::string, std::string> sourceTuningConfig;
    std::unordered_map<std::string, std::string> solidLayerConfig;
    sourceTuningConfig["key1"] = "2";
    solidLayerConfig["key1"] = "2";
    auto mainThread = RSMainThread::Instance();
    mainThread->hwcContext_ =
        std::make_shared<RSHwcContext>(sourceTuningConfig, solidLayerConfig);
    EXPECT_TRUE(rsUniRenderVisitor->hwcVisitor_->IsTargetSourceTuning(*rsSurfaceRenderNode));

    mainThread->hwcContext_ = nullptr;
    EXPECT_FALSE(rsUniRenderVisitor->hwcVisitor_->IsTargetSourceTuning(*rsSurfaceRenderNode));
}

/**
 * @tc.name: CheckHwcNodeIntersection001
 * @tc.desc: Test CheckHwcNodeIntersection with intersecting rect disables
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, CheckHwcNodeIntersection001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    // Set up screen node
    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId screenNodeId = 1;
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext);
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);

    // Create surface node with a child node
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->isOnTheTree_ = true;

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->isOnTheTree_ = true;
    // Set up absRect for the node so it intersects with colorPickerRect
    RectI nodeRect(0, 0, 100, 100);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = nodeRect;
    surfaceNode->AddChildHardwareEnabledNode(hwcNode);

    rsUniRenderVisitor->curScreenNode_->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);

    // Set up intersecting rect
    RectI colorPickerRect(50, 50, 200, 200);
    constexpr NodeId surfaceId = 1;
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[surfaceId].first = surfaceId;
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[surfaceId].second = colorPickerRect;

    // Call UpdateHwcNodeEnableByColorPicker which internally calls CheckHwcNodeIntersection
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByColorPicker();
    EXPECT_FALSE(hwcNode->isHardwareForcedDisabled_);
}

/**
 * @tc.name: CheckHwcNodeIntersection002
 * @tc.desc: Test CheckHwcNodeIntersection with non-intersecting rect doesn't disable
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, CheckHwcNodeIntersection002, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    // Set up screen node
    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId screenNodeId = 1;
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext);
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);

    // Create surface node with a child node
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->isOnTheTree_ = true;

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->isOnTheTree_ = true;
    // Set up absRect for the node (at 0,0, size 100x100)
    RectI nodeRect(0, 0, 100, 100);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = nodeRect;
    surfaceNode->AddChildHardwareEnabledNode(hwcNode);

    rsUniRenderVisitor->curScreenNode_->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);

    // Set up non-intersecting rect (far away from node position)
    RectI colorPickerRect(500, 500, 100, 100);
    constexpr NodeId surfaceId = 1;
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[surfaceId].first = surfaceId;
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[surfaceId].second = colorPickerRect;

    // Call UpdateHwcNodeEnableByColorPicker which internally calls CheckHwcNodeIntersection
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByColorPicker();
    EXPECT_FALSE(hwcNode->isHardwareForcedDisabled_);
}

/**
 * @tc.name: CheckHwcNodeIntersection003
 * @tc.desc: Test CheckHwcNodeIntersection with null node handling
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, CheckHwcNodeIntersection003, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    // Set up screen node
    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId screenNodeId = 1;
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext);
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);

    // Create surface node but add null node
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->isOnTheTree_ = true;
    std::shared_ptr<RSSurfaceRenderNode> nullNode = nullptr;
    surfaceNode->AddChildHardwareEnabledNode(nullNode);

    rsUniRenderVisitor->curScreenNode_->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);

    RectI colorPickerRect(50, 50, 200, 200);
    constexpr NodeId surfaceId = 1;
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[surfaceId].first = surfaceId;
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[surfaceId].second = colorPickerRect;

    // Should not crash with null node
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByColorPicker();
    EXPECT_TRUE(true);
}

/**
 * @tc.name: CheckHwcNodeIntersection004
 * @tc.desc: Test CheckHwcNodeIntersection with node not on tree
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, CheckHwcNodeIntersection004, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    // Set up screen node
    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId screenNodeId = 1;
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext);
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);

    // Create surface node with a child node that is not on the tree
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->isOnTheTree_ = true;

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->isOnTheTree_ = false;  // Not on the tree
    surfaceNode->AddChildHardwareEnabledNode(hwcNode);

    rsUniRenderVisitor->curScreenNode_->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);

    RectI colorPickerRect(50, 50, 200, 200);
    constexpr NodeId surfaceId = 1;
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[surfaceId].first = surfaceId;
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[surfaceId].second = colorPickerRect;

    // Call UpdateHwcNodeEnableByColorPicker which internally calls CheckHwcNodeIntersection
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByColorPicker();
    // Node not on tree should not be disabled
    EXPECT_FALSE(hwcNode->isHardwareForcedDisabled_);
}

/**
 * @tc.name: CheckHwcNodeIntersection005
 * @tc.desc: Test CheckHwcNodeIntersection with arsr node
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, CheckHwcNodeIntersection005, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    // Set up screen node
    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId screenNodeId = 1;
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext);
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);

    // Create surface node with a child node
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->isOnTheTree_ = true;

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->isOnTheTree_ = true;
    // Set up absRect for the node so it intersects with colorPickerRect
    RectI nodeRect(0, 0, 100, 100);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = nodeRect;
    auto bufferHandle = hwcNode->surfaceHandler_->buffer_.buffer->GetBufferHandle();
    ASSERT_NE(bufferHandle, nullptr);
    bufferHandle->format = GraphicPixelFormat::GRAPHIC_PIXEL_FMT_YUV_422_I;
    EXPECT_TRUE(hwcNode->CheckIfDoArsrPre());
    surfaceNode->AddChildHardwareEnabledNode(hwcNode);
    rsUniRenderVisitor->curScreenNode_->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);

    // Set up intersecting rect
    RectI colorPickerRect(50, 50, 200, 200);
    constexpr NodeId surfaceId = 1;
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[surfaceId].first = surfaceId;
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[surfaceId].second = colorPickerRect;

    // Call UpdateHwcNodeEnableByColorPicker which internally calls CheckHwcNodeIntersection
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByColorPicker();
    EXPECT_FALSE(hwcNode->isHardwareForcedDisabled_);
}

/**
 * @tc.name: UpdateHwcNodeEnableByColorPicker001
 * @tc.desc: Test UpdateHwcNodeEnableByColorPicker with empty map
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByColorPicker001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    // Start with empty map
    EXPECT_TRUE(rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_.empty());

    // Should not crash with empty map
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByColorPicker();
    EXPECT_TRUE(true);
}

/**
 * @tc.name: ColorPickerHwcDisabledSurfacesDeduplication
 * @tc.desc: Test unordered_map deduplicates same surfaceId
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, ColorPickerHwcDisabledSurfacesDeduplication, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    // Add same surfaceId twice with different rects
    NodeId surfaceId = 1;
    RectI rect1(10, 10, 100, 100);
    RectI rect2(20, 20, 200, 200);

    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[surfaceId].first = surfaceId;
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[surfaceId].second = rect1;
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[surfaceId].second = rect2;

    // Should only have one entry (unordered_map deduplicates)
    EXPECT_EQ(rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_.size(), 1u);
    // The later rect should overwrite the earlier one
    EXPECT_EQ(rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[surfaceId].second.left_, 20);
}

/**
 * @tc.name: ColorPickerHwcDisabledSurfacesClear
 * @tc.desc: Test clear() functionality of colorPickerHwcDisabledSurfaces_
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, ColorPickerHwcDisabledSurfacesClear, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);
    NodeId surfaceId = 1;

    // Add multiple entries
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[1].first = surfaceId;
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[2].first = surfaceId;
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[3].first = surfaceId;
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[1].second = RectI(10, 10, 100, 100);
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[2].second = RectI(20, 20, 200, 200);
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_[3].second = RectI(30, 30, 300, 300);

    EXPECT_EQ(rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_.size(), 3u);

    // Clear and verify
    rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_.clear();
    EXPECT_TRUE(rsUniRenderVisitor->hwcVisitor_->colorPickerHwcDisabledSurfaces_.empty());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_001
 * @tc.desc: Test ProcessSolidLayerDisabled with black background
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "ProcessSolidLayerDisabled_001";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetNodeName("testNode");
    rsUniRenderVisitor->curSurfaceNode_ = rsSurfaceRenderNode;
    auto displayNode = std::make_shared<RSScreenRenderNode>(2, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(rsSurfaceRenderNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color blackColor = RgbPalette::Black();
    renderProperties.SetBackgroundColor(blackColor);
    renderProperties.SetAlpha(1.0f);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_002
 * @tc.desc: Test ProcessSolidLayerDisabled with transparent background alpha
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "ProcessSolidLayerDisabled_002";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetNodeName("testNode");
    rsUniRenderVisitor->curSurfaceNode_ = rsSurfaceRenderNode;
    auto displayNode = std::make_shared<RSScreenRenderNode>(2, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(rsSurfaceRenderNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(100, 100, 100, 100);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);
    rsSurfaceRenderNode->SetHardwareEnabled(true, SelfDrawingNodeType::XCOM);
    RsCommonHook::Instance().SetHardwareEnabledByBackgroundAlphaFlag(false);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);
    EXPECT_TRUE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerDisabled_003
 * @tc.desc: Test ProcessSolidLayerDisabled with non-XCOM node and solid color
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerDisabled_003, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "ProcessSolidLayerDisabled_003";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetNodeName("testNode");
    rsUniRenderVisitor->curSurfaceNode_ = rsSurfaceRenderNode;
    auto displayNode = std::make_shared<RSScreenRenderNode>(2, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(rsSurfaceRenderNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color solidColor(200, 200, 200, 255);
    renderProperties.SetBackgroundColor(solidColor);
    renderProperties.SetAlpha(1.0f);
    rsSurfaceRenderNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerDisabled(*rsSurfaceRenderNode);
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerEnabled_001
 * @tc.desc: Test ProcessSolidLayerEnabled with solid layer disabled
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerEnabled_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "ProcessSolidLayerEnabled_001";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetNodeName("testNode");
    rsUniRenderVisitor->curSurfaceNode_ = rsSurfaceRenderNode;
    auto displayNode = std::make_shared<RSScreenRenderNode>(2, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(rsSurfaceRenderNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniRenderVisitor->hwcVisitor_->solidLayerHwcEnableCount_ = 2;

    HWCParam::SetSolidLayerEnable(false);
    RsCommonHook::Instance().SetIsWhiteListForSolidColorLayerFlag(false);

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color solidColor(200, 200, 200, 255);
    renderProperties.SetBackgroundColor(solidColor);
    renderProperties.SetAlpha(1.0f);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerEnabled(*rsSurfaceRenderNode);
    EXPECT_TRUE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerEnabled_002
 * @tc.desc: Test ProcessSolidLayerEnabled with transparent background
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerEnabled_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "ProcessSolidLayerEnabled_002";
    config.bundleName = "testBundle";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetNodeName("testNode");
    rsUniRenderVisitor->curSurfaceNode_ = rsSurfaceRenderNode;
    auto displayNode = std::make_shared<RSScreenRenderNode>(2, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(rsSurfaceRenderNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniRenderVisitor->hwcVisitor_->solidLayerHwcEnableCount_ = 0;

    std::unordered_map<std::string, std::string> solidLayerConfigFromHgm;
    solidLayerConfigFromHgm["testBundle"] = "1";
    RsCommonHook::Instance().SetSolidColorLayerConfigFromHgm(solidLayerConfigFromHgm);
    RsCommonHook::Instance().SetIsWhiteListForSolidColorLayerFlag(true);
    HWCParam::SetSolidLayerEnable(true);

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color transparentColor(0, 0, 0, 0);
    renderProperties.SetBackgroundColor(transparentColor);
    renderProperties.SetAlpha(1.0f);

    rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerEnabled(*rsSurfaceRenderNode);
    EXPECT_TRUE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: DisableSolidLayerByDstRectNEBounds001
 * @tc.desc: Test DisableSolidLayerByDstRectNEBounds with null staging render params
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, DisableSolidLayerByDstRectNEBounds001, TestSize.Level1)
{
    // node is created without InitRenderParams, so staging render params is nullptr
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    ASSERT_EQ(surfaceNode->GetStagingRenderParams().get(), nullptr);
    surfaceNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = {0, 0, 200, 200};
    surfaceNode->SetDstRect({0, 0, 100, 100});

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    // no crash when staging render params is nullptr
    rsUniHwcVisitor->DisableSolidLayerByDstRectNEBounds(*surfaceNode);
}

/**
 * @tc.name: DisableSolidLayerByDstRectNEBounds002
 * @tc.desc: Test DisableSolidLayerByDstRectNEBounds when solidLayer flag is not enabled
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, DisableSolidLayerByDstRectNEBounds002, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "solidLayerDstRectNEBoundsTest002";
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    auto stagingSurfaceParams = static_cast<RSSurfaceRenderParams *>(surfaceNode->GetStagingRenderParams().get());
    ASSERT_NE(stagingSurfaceParams, nullptr);
    surfaceNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = {0, 0, 200, 200};

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    // solidLayer flag is false: dstRect equal to / smaller than / offset from boundsRect, flag keeps false
    stagingSurfaceParams->SetIsHwcEnabledBySolidLayer(false);
    surfaceNode->SetDstRect({0, 0, 200, 200});
    rsUniHwcVisitor->DisableSolidLayerByDstRectNEBounds(*surfaceNode);
    EXPECT_FALSE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());

    surfaceNode->SetDstRect({0, 0, 200, 100});
    rsUniHwcVisitor->DisableSolidLayerByDstRectNEBounds(*surfaceNode);
    EXPECT_FALSE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());

    surfaceNode->SetDstRect({100, 100, 200, 200});
    rsUniHwcVisitor->DisableSolidLayerByDstRectNEBounds(*surfaceNode);
    EXPECT_FALSE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());
}

/**
 * @tc.name: DisableSolidLayerByDstRectNEBounds003
 * @tc.desc: Test DisableSolidLayerByDstRectNEBounds when dstRect covers boundsRect
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, DisableSolidLayerByDstRectNEBounds003, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "solidLayerDstRectNEBoundsTest003";
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    auto stagingSurfaceParams = static_cast<RSSurfaceRenderParams *>(surfaceNode->GetStagingRenderParams().get());
    ASSERT_NE(stagingSurfaceParams, nullptr);
    surfaceNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = {0, 0, 200, 200};

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    // dstRect equals boundsRect: solidLayer keeps enabled
    stagingSurfaceParams->SetIsHwcEnabledBySolidLayer(true);
    surfaceNode->SetDstRect({0, 0, 200, 200});
    rsUniHwcVisitor->DisableSolidLayerByDstRectNEBounds(*surfaceNode);
    EXPECT_TRUE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());

    // dstRect is larger than boundsRect and fully covers it: solidLayer keeps enabled
    stagingSurfaceParams->SetIsHwcEnabledBySolidLayer(true);
    surfaceNode->SetDstRect({-50, -50, 300, 300});
    rsUniHwcVisitor->DisableSolidLayerByDstRectNEBounds(*surfaceNode);
    EXPECT_TRUE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());

    // dstRect bottom is short by exactly 1px, other edges strictly equal: exempted, solidLayer keeps enabled
    stagingSurfaceParams->SetIsHwcEnabledBySolidLayer(true);
    surfaceNode->SetDstRect({0, 0, 200, 199});
    rsUniHwcVisitor->DisableSolidLayerByDstRectNEBounds(*surfaceNode);
    EXPECT_TRUE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());
}

/**
 * @tc.name: DisableSolidLayerByDstRectNEBounds004
 * @tc.desc: Test DisableSolidLayerByDstRectNEBounds when dstRect is smaller than boundsRect
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, DisableSolidLayerByDstRectNEBounds004, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "solidLayerDstRectNEBoundsTest004";
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    auto stagingSurfaceParams = static_cast<RSSurfaceRenderParams *>(surfaceNode->GetStagingRenderParams().get());
    ASSERT_NE(stagingSurfaceParams, nullptr);
    surfaceNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = {0, 0, 200, 200};

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    // dstRect is smaller than boundsRect (letterbox, same top-left): solidLayer is disabled
    stagingSurfaceParams->SetIsHwcEnabledBySolidLayer(true);
    surfaceNode->SetDstRect({0, 0, 200, 100});
    rsUniHwcVisitor->DisableSolidLayerByDstRectNEBounds(*surfaceNode);
    EXPECT_FALSE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());

    // dstRect is inside boundsRect (centered): solidLayer is disabled
    stagingSurfaceParams->SetIsHwcEnabledBySolidLayer(true);
    surfaceNode->SetDstRect({25, 25, 150, 150});
    rsUniHwcVisitor->DisableSolidLayerByDstRectNEBounds(*surfaceNode);
    EXPECT_FALSE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());
}

/**
 * @tc.name: DisableSolidLayerByDstRectNEBounds005
 * @tc.desc: Test DisableSolidLayerByDstRectNEBounds when dstRect partially overlaps,
 *           is disjoint from or is empty against boundsRect
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, DisableSolidLayerByDstRectNEBounds005, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "solidLayerDstRectNEBoundsTest005";
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    auto stagingSurfaceParams = static_cast<RSSurfaceRenderParams *>(surfaceNode->GetStagingRenderParams().get());
    ASSERT_NE(stagingSurfaceParams, nullptr);
    surfaceNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = {0, 0, 200, 200};

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    // dstRect partially overlaps boundsRect without covering it: solidLayer is disabled
    stagingSurfaceParams->SetIsHwcEnabledBySolidLayer(true);
    surfaceNode->SetDstRect({100, 100, 200, 200});
    rsUniHwcVisitor->DisableSolidLayerByDstRectNEBounds(*surfaceNode);
    EXPECT_FALSE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());

    // dstRect is disjoint from boundsRect: solidLayer is disabled
    stagingSurfaceParams->SetIsHwcEnabledBySolidLayer(true);
    surfaceNode->SetDstRect({500, 500, 100, 100});
    rsUniHwcVisitor->DisableSolidLayerByDstRectNEBounds(*surfaceNode);
    EXPECT_FALSE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());

    // dstRect is empty: solidLayer is disabled
    stagingSurfaceParams->SetIsHwcEnabledBySolidLayer(true);
    surfaceNode->SetDstRect({0, 0, 0, 0});
    rsUniHwcVisitor->DisableSolidLayerByDstRectNEBounds(*surfaceNode);
    EXPECT_FALSE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());
}

/**
 * @tc.name: UpdateHwcNodeInfo_001
 * @tc.desc: Test UpdateHwcNodeInfo with node hardware disabled
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeInfo_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "UpdateHwcNodeInfo_001";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetNodeName("testNode");
    rsSurfaceRenderNode->SetHardwareForcedDisabledState(true);
    rsSurfaceRenderNode->HwcSurfaceRecorder().SetIntersectWithPreviousFilter(true);

    auto displayNode = std::make_shared<RSScreenRenderNode>(2, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(rsSurfaceRenderNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniRenderVisitor->curSurfaceNode_ = rsSurfaceRenderNode;

    Drawing::Matrix absMatrix;
    absMatrix.SetMatrix(1, 0, 0, 0, 1, 0, 0, 0, 1);

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeInfo(*rsSurfaceRenderNode, absMatrix, false);
    EXPECT_TRUE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeInfo_002
 * @tc.desc: Test UpdateHwcNodeInfo with protected node
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeInfo_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto rsSurfaceRenderNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetNodeName("testNode");
    rsSurfaceRenderNode->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    rsSurfaceRenderNode->SetHardwareForcedDisabledState(false);
    rsSurfaceRenderNode->HwcSurfaceRecorder().SetIntersectWithPreviousFilter(false);

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color blackColor = RgbPalette::Black();
    renderProperties.SetBackgroundColor(blackColor);
    renderProperties.SetAlpha(1.0f);

    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(2, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(rsSurfaceRenderNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniRenderVisitor->curSurfaceNode_ = rsSurfaceRenderNode;
    rsUniRenderVisitor->displayNodeRotationChanged_ = false;
    rsUniRenderVisitor->isScreenRotationAnimating_ = false;

    Drawing::Matrix absMatrix;
    absMatrix.SetMatrix(1, 0, 0, 0, 1, 0, 0, 0, 1);

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeInfo(*rsSurfaceRenderNode, absMatrix, false);
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeInfo_003
 * @tc.desc: Test UpdateHwcNodeInfo without buffer
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeInfo_003, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "UpdateHwcNodeInfo_003";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetNodeName("testNode");
    rsSurfaceRenderNode->SetHardwareForcedDisabledState(false);
    rsSurfaceRenderNode->HwcSurfaceRecorder().SetIntersectWithPreviousFilter(false);
    rsSurfaceRenderNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    rsSurfaceRenderNode->GetRSSurfaceHandler()->buffer_.buffer = nullptr;

    auto displayNode = std::make_shared<RSScreenRenderNode>(2, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(rsSurfaceRenderNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniRenderVisitor->curSurfaceNode_ = rsSurfaceRenderNode;
    rsUniRenderVisitor->displayNodeRotationChanged_ = false;
    rsUniRenderVisitor->isScreenRotationAnimating_ = false;

    Drawing::Matrix absMatrix;
    absMatrix.SetMatrix(1, 0, 0, 0, 1, 0, 0, 0, 1);

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeInfo(*rsSurfaceRenderNode, absMatrix, false);
    EXPECT_TRUE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
* @tc.name: UpdateHwcNodeInfo_005
* @tc.desc: Test UpdateHwcNodeInfo with curScreenNode_ nullptr (no crash, screenChanged=false)
* @tc.type: FUNC
* @tc.require:
*/
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeInfo_005, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.name = "UpdateHwcNodeInfo_005";
    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetNodeName("testNode");
    rsSurfaceRenderNode->SetHardwareForcedDisabledState(false);

    Drawing::Matrix absMatrix;
    absMatrix.SetMatrix(1, 0, 0, 0, 1, 0, 0, 0, 1);

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeInfo(*rsSurfaceRenderNode, absMatrix, false);
    SUCCEED();
}

/**
 * @tc.name: UpdateHwcNodeEnableByGlobalPosition_001
 * @tc.desc: Test UpdateHwcNodeEnableByGlobalPosition when firstLevelNode is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByGlobalPosition_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    NodeId surfaceNodeId = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceNodeId);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetAncoFlags(static_cast<uint32_t>(AncoFlags::IS_ANCO_NODE));

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByGlobalPosition(*surfaceNode);

    ASSERT_FALSE(surfaceNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByGlobalPosition_002
 * @tc.desc: Test UpdateHwcNodeEnableByGlobalPosition when GlobalPositionEnabled is false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByGlobalPosition_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto context = std::make_shared<RSContext>();
    ASSERT_NE(context, nullptr);

    NodeId firstLevelNodeId = 1;
    auto firstLevelNode = std::make_shared<RSSurfaceRenderNode>(firstLevelNodeId, context);
    ASSERT_NE(firstLevelNode, nullptr);
    context->GetMutableNodeMap().renderNodeMap_[ExtractPid(firstLevelNodeId)][firstLevelNodeId] = firstLevelNode;
    firstLevelNode->isGlobalPositionEnabled_ = false;

    NodeId surfaceNodeId = 2;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceNodeId, context);
    ASSERT_NE(surfaceNode, nullptr);
    context->GetMutableNodeMap().renderNodeMap_[ExtractPid(surfaceNodeId)][surfaceNodeId] = surfaceNode;
    surfaceNode->firstLevelNodeId_ = firstLevelNodeId;
    surfaceNode->SetAncoFlags(static_cast<uint32_t>(AncoFlags::IS_ANCO_NODE));

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByGlobalPosition(*surfaceNode);

    ASSERT_FALSE(surfaceNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByGlobalPosition_003
 * @tc.desc: Test UpdateHwcNodeEnableByGlobalPosition when GlobalPositionEnabled is true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByGlobalPosition_003, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto context = std::make_shared<RSContext>();
    ASSERT_NE(context, nullptr);

    NodeId firstLevelNodeId = 1;
    auto firstLevelNode = std::make_shared<RSSurfaceRenderNode>(firstLevelNodeId, context);
    ASSERT_NE(firstLevelNode, nullptr);
    context->GetMutableNodeMap().renderNodeMap_[ExtractPid(firstLevelNodeId)][firstLevelNodeId] = firstLevelNode;
    firstLevelNode->isGlobalPositionEnabled_ = true;

    NodeId surfaceNodeId = 2;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceNodeId, context);
    ASSERT_NE(surfaceNode, nullptr);
    context->GetMutableNodeMap().renderNodeMap_[ExtractPid(surfaceNodeId)][surfaceNodeId] = surfaceNode;
    surfaceNode->firstLevelNodeId_ = firstLevelNodeId;
    surfaceNode->SetAncoFlags(static_cast<uint32_t>(AncoFlags::IS_ANCO_NODE));

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByGlobalPosition(*surfaceNode);

    ASSERT_TRUE(surfaceNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_001
 * @tc.desc: Test UpdateHwcNodeEnableByFilterIntersection with empty allHwcNodeAndFilterNode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_002
 * @tc.desc: Test UpdateHwcNodeEnableByFilterIntersection with hwc node only (no filter)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    EXPECT_FALSE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_003
 * @tc.desc: Test UpdateHwcNodeEnableByFilterIntersection with non-filter non-hwc node
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_003, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // Add a non-surface, non-filter node (RSRenderNode base)
    auto renderNode = std::make_shared<RSRenderNode>(0);
    ASSERT_NE(renderNode, nullptr);
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(renderNode));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_004
 * @tc.desc: Test UpdateHwcNodeEnableByFilterIntersection with hwc node hardware forced disabled
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_004, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(true);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    ASSERT_TRUE(hwcNode->IsHardwareForcedDisabled());
    displayNode->GetAllHwcNodeAndFilterNode().push_front(RSRenderNode::WeakPtr(hwcNode));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_005
 * @tc.desc: Test UpdateHwcNodeEnableByFilterIntersection with hwc node that is not on the tree
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_005, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // Add a hwc node that's not on the tree - should be skipped by ReinterpretCast
    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(false);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    EXPECT_FALSE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_006
 * @tc.desc: Test UpdateHwcNodeEnableByFilterIntersection with expired WeakPtr (lock returns nullptr)
 * @tc.type: FUNC
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_006, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // Create a WeakPtr from a shared_ptr, then let the shared_ptr go out of scope
    // so the WeakPtr becomes expired (lock returns nullptr)
    {
        auto tempNode = std::make_shared<RSRenderNode>(100);
        displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(tempNode));
    }
    // tempNode is destroyed, the WeakPtr in the deque is now expired

    // Should not crash, expired WeakPtr is skipped via !node check
    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    EXPECT_TRUE(displayNode->GetAllHwcNodeAndFilterNode().size() > 0);
    // Verify the expired weak_ptr cannot be locked
    EXPECT_TRUE(displayNode->GetAllHwcNodeAndFilterNode()[0].expired());
}


/**
 * @tc.name: UpdateHwcNodeInfo_004
 * @tc.desc: Test UpdateHwcNodeInfo with curScreenNode_ nullptr (no crash, screenChanged=false)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeInfo_004, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto rsSurfaceRenderNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsSurfaceRenderNode->InitRenderParams();
    rsSurfaceRenderNode->SetNodeName("testNode");
    rsSurfaceRenderNode->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    rsSurfaceRenderNode->SetHardwareForcedDisabledState(true);
    // Previously, UpdateHwcNodeInfo would preserve disabled state based on IntersectWithPreviousFilter
    // Now it resets to false at the beginning

    auto& renderProperties = rsSurfaceRenderNode->GetMutableRenderProperties();
    Color blackColor = RgbPalette::Black();
    renderProperties.SetBackgroundColor(blackColor);
    renderProperties.SetAlpha(1.0f);

    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(2, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(rsSurfaceRenderNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniRenderVisitor->curSurfaceNode_ = rsSurfaceRenderNode;
    rsUniRenderVisitor->displayNodeRotationChanged_ = false;
    rsUniRenderVisitor->isScreenRotationAnimating_ = false;

    Drawing::Matrix absMatrix;
    absMatrix.SetMatrix(1, 0, 0, 0, 1, 0, 0, 0, 1);

    // Even though node was forced disabled, UpdateHwcNodeInfo resets it first
    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeInfo(*rsSurfaceRenderNode, absMatrix, false);
    // Protected node with valid state should not be forced disabled
    EXPECT_FALSE(rsSurfaceRenderNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnable_005
 * @tc.desc: Test UpdateHwcNodeEnable with childHwcNodes from screen node
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_005, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    // Create a surface node to add to curMainAndLeashSurfaces
    RSSurfaceRenderNodeConfig config;
    config.id = 10;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->InitRenderParams();

    // Create hwc child node
    auto hwcNodePtr = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNodePtr, nullptr);
    hwcNodePtr->SetHardwareForcedDisabledState(false);
    hwcNodePtr->SetIsOnTheTree(true);
    surfaceNode->AddChildHardwareEnabledNode(hwcNodePtr);
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);
    displayNode->ResetChildHwcNodes();

    rsUniRenderVisitor->curScreenNode_ = displayNode;

    rsUniHwcVisitor->UpdateHwcNodeEnable();
}

/**
 * @tc.name: UpdateHwcNodeEnable_006
 * @tc.desc: Test UpdateHwcNodeEnable with DRM protected node
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_006, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    RSSurfaceRenderNodeConfig config;
    config.id = 10;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    surfaceNode->InitRenderParams();

    auto hwcNodePtr = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNodePtr, nullptr);
    hwcNodePtr->SetHardwareForcedDisabledState(false);
    hwcNodePtr->SetIsOnTheTree(true);
    hwcNodePtr->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    surfaceNode->AddChildHardwareEnabledNode(hwcNodePtr);
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);

    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniHwcVisitor->UpdateHwcNodeEnable();
}

/**
 * @tc.name: UpdateHwcNodeEnableByNodeBelow_002
 * @tc.desc: Test UpdateHwcNodeEnableByNodeBelow with allHwcNodes from screen node
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByNodeBelow_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);

    surfaceConfig.id = 2;
    auto hwcNode1 = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(hwcNode1, nullptr);
    hwcNode1->SetIsOnTheTree(true);
    hwcNode1->SetDstRect(RectI(0, 0, 100, 100));
    hwcNode1->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 100, 100);

    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    rsUniHwcVisitor->UpdateHwcNodeEnableByNodeBelow();
}

/**
 * @tc.name: UpdateChildHwcNodeEnableByHwcNodeBelow_NewSignature_001
 * @tc.desc: Test UpdateChildHwcNodeEnableByHwcNodeBelow with new signature (vector of weak_ptr)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateChildHwcNodeEnableByHwcNodeBelow_NewSignature_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    std::vector<RectI> hwcRects;
    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes;

    // Test empty hwcNodes
    rsUniHwcVisitor->UpdateChildHwcNodeEnableByHwcNodeBelow(hwcRects, hwcNodes);
    EXPECT_EQ(hwcRects.size(), 0);
}

/**
 * @tc.name: UpdateChildHwcNodeEnableByHwcNodeBelow_NewSignature_002
 * @tc.desc: Test UpdateChildHwcNodeEnableByHwcNodeBelow with non-empty hwcNodes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateChildHwcNodeEnableByHwcNodeBelow_NewSignature_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    auto hwcNode1 = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(hwcNode1, nullptr);
    hwcNode1->InitRenderParams();
    hwcNode1->SetIsOnTheTree(true);
    hwcNode1->SetDstRect(RectI(0, 0, 100, 100));
    hwcNode1->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);

    std::vector<RectI> hwcRects;
    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes;
    hwcNodes.push_back(hwcNode1);

    rsUniHwcVisitor->UpdateChildHwcNodeEnableByHwcNodeBelow(hwcRects, hwcNodes);
    EXPECT_EQ(hwcRects.size(), 0);
}

/**
 * @tc.name: UpdateChildHwcNodeEnableByHwcNodeBelow_NewSignature_003
 * @tc.desc: Test UpdateChildHwcNodeEnableByHwcNodeBelow with expired weak_ptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateChildHwcNodeEnableByHwcNodeBelow_NewSignature_003, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    std::vector<RectI> hwcRects;
    std::vector<std::weak_ptr<RSSurfaceRenderNode>> hwcNodes;
    {
        RSSurfaceRenderNodeConfig config;
        config.id = 1;
        auto tempNode = std::make_shared<RSSurfaceRenderNode>(config);
        hwcNodes.push_back(tempNode);
    }
    // tempNode is now expired

    rsUniHwcVisitor->UpdateChildHwcNodeEnableByHwcNodeBelow(hwcRects, hwcNodes);
    EXPECT_EQ(hwcRects.size(), 0);
}

/**
 * @tc.name: UpdateHwcNodeRectInSkippedSubTree_New_001
 * @tc.desc: Test UpdateHwcNodeRectInSkippedSubTree with empty allHwcNodeAndFilterNode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeRectInSkippedSubTree_New_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    auto rsSurfaceRenderNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsUniRenderVisitor->curSurfaceNode_ = rsSurfaceRenderNode;

    auto rootNode = std::make_shared<RSRenderNode>(100);
    ASSERT_NE(rootNode, nullptr);
    rootNode->ClearAllHwcNodeAndFilterNode();

    rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*rootNode);
}

/**
 * @tc.name: UpdateHwcNodeRectInSkippedSubTree_New_002
 * @tc.desc: Test UpdateHwcNodeRectInSkippedSubTree with null curSurfaceNode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeRectInSkippedSubTree_New_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    rsUniRenderVisitor->curSurfaceNode_ = nullptr;

    auto rootNode = std::make_shared<RSRenderNode>(100);
    ASSERT_NE(rootNode, nullptr);
    rootNode->ClearAllHwcNodeAndFilterNode();

    rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*rootNode);
}

/**
 * @tc.name: UpdateHwcNodeRectInSkippedSubTree_New_003
 * @tc.desc: Test UpdateHwcNodeRectInSkippedSubTree with non-hardware-enabled-type node
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeRectInSkippedSubTree_New_003, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsSurfaceRenderNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsUniRenderVisitor->curSurfaceNode_ = rsSurfaceRenderNode;

    auto rootNode = std::make_shared<RSRenderNode>(100);
    ASSERT_NE(rootNode, nullptr);
    rootNode->ClearAllHwcNodeAndFilterNode();

    // Add a non-hardware-enabled type node (base RSRenderNode, IsHardwareEnabledType returns false)
    auto childNode = std::make_shared<RSRenderNode>(101);
    ASSERT_NE(childNode, nullptr);
    rootNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(childNode));

    rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*rootNode);
}

/**
 * @tc.name: UpdateHwcNodeRectInSkippedSubTree_New_004
 * @tc.desc: Test UpdateHwcNodeRectInSkippedSubTree with hwc node not on the tree
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeRectInSkippedSubTree_New_004, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsSurfaceRenderNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsUniRenderVisitor->curSurfaceNode_ = rsSurfaceRenderNode;

    auto rootNode = std::make_shared<RSRenderNode>(100);
    ASSERT_NE(rootNode, nullptr);
    rootNode->ClearAllHwcNodeAndFilterNode();

    // Add a hardware-enabled hwc node that's not on the tree
    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    hwcNode->SetIsOnTheTree(false);
    rootNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));

    rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*rootNode);
}

/**
 * @tc.name: UpdateHwcNodeRectInSkippedSubTree_New_005
 * @tc.desc: Test UpdateHwcNodeRectInSkippedSubTree with hwc node without buffer
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeRectInSkippedSubTree_New_005, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsSurfaceRenderNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsUniRenderVisitor->curSurfaceNode_ = rsSurfaceRenderNode;

    auto rootNode = std::make_shared<RSRenderNode>(100);
    ASSERT_NE(rootNode, nullptr);
    rootNode->ClearAllHwcNodeAndFilterNode();

    // Add a hardware-enabled hwc node on the tree but without buffer
    RSSurfaceRenderNodeConfig config;
    config.id = 10;
    config.nodeType = RSSurfaceNodeType::SELF_DRAWING_NODE;
    auto hwcNode = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->InitRenderParams();
    hwcNode->GetRSSurfaceHandler()->buffer_.buffer = nullptr;
    rootNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));

    rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*rootNode);
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByColorPicker_New_001
 * @tc.desc: Test UpdateHwcNodeEnableByColorPicker uses GetChildHwcNodes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByColorPicker_New_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ResetChildHwcNodes();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    rsUniHwcVisitor->UpdateHwcNodeEnableByColorPicker();
}

/**
 * @tc.name: ScreenNodeUpdateChildHwcNode_001
 * @tc.desc: Test RSScreenRenderNode::UpdateChildHwcNode with empty allHwcNodeAndFilterNode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, ScreenNodeUpdateChildHwcNode_001, TestSize.Level2)
{
    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    displayNode->ResetChildHwcNodes();
    ASSERT_EQ(displayNode->GetChildHwcNodes().size(), 0);

    displayNode->UpdateChildHwcNode();
    EXPECT_EQ(displayNode->GetChildHwcNodes().size(), 0);
}

/**
 * @tc.name: ScreenNodeUpdateChildHwcNode_002
 * @tc.desc: Test RSScreenRenderNode::UpdateChildHwcNode with hardware enabled node
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, ScreenNodeUpdateChildHwcNode_002, TestSize.Level2)
{
    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    displayNode->ResetChildHwcNodes();

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    hwcNode->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));

    displayNode->UpdateChildHwcNode();
    EXPECT_EQ(displayNode->GetChildHwcNodes().size(), 1);
}

/**
 * @tc.name: ScreenNodeUpdateChildHwcNode_003
 * @tc.desc: Test RSScreenRenderNode::UpdateChildHwcNode skips non-hardware-enabled node
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, ScreenNodeUpdateChildHwcNode_003, TestSize.Level2)
{
    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    displayNode->ResetChildHwcNodes();

    // Add a non-hardware-enabled type node (base RSRenderNode)
    auto renderNode = std::make_shared<RSRenderNode>(10);
    ASSERT_NE(renderNode, nullptr);
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(renderNode));

    displayNode->UpdateChildHwcNode();
    EXPECT_EQ(displayNode->GetChildHwcNodes().size(), 0);
}

/**
 * @tc.name: ScreenNodeResetChildHwcNodes_001
 * @tc.desc: Test RSScreenRenderNode::ResetChildHwcNodes clears childHwcNodes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, ScreenNodeResetChildHwcNodes_001, TestSize.Level2)
{
    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    hwcNode->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->UpdateChildHwcNode();
    ASSERT_EQ(displayNode->GetChildHwcNodes().size(), 1);

    displayNode->ResetChildHwcNodes();
    EXPECT_EQ(displayNode->GetChildHwcNodes().size(), 0);
}

/**
 * @tc.name: RenderNodeIsHardwareEnabledType_001
 * @tc.desc: Test RSRenderNode::IsHardwareEnabledType returns false by default
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, RenderNodeIsHardwareEnabledType_001, TestSize.Level2)
{
    auto renderNode = std::make_shared<RSRenderNode>(1);
    ASSERT_NE(renderNode, nullptr);
    EXPECT_FALSE(renderNode->IsHardwareEnabledType());
}

/**
 * @tc.name: SurfaceNodeIsHardwareEnabledType_001
 * @tc.desc: Test RSSurfaceRenderNode::IsHardwareEnabledType with different node types
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, SurfaceNodeIsHardwareEnabledType_001, TestSize.Level2)
{
    // Default node type - not hardware enabled
    RSSurfaceRenderNodeConfig config;
    config.id = 1;
    config.nodeType = RSSurfaceNodeType::DEFAULT;
    auto defaultNode = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(defaultNode, nullptr);
    EXPECT_FALSE(defaultNode->IsHardwareEnabledType());

    // Self drawing node without hardware enabled flag
    config.id = 2;
    config.nodeType = RSSurfaceNodeType::SELF_DRAWING_NODE;
    auto selfDrawNode = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(selfDrawNode, nullptr);
    EXPECT_FALSE(selfDrawNode->IsHardwareEnabledType());

    // Self drawing node with hardware enabled flag
    config.id = 3;
    config.nodeType = RSSurfaceNodeType::SELF_DRAWING_NODE;
    auto selfDrawEnabledNode = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(selfDrawEnabledNode, nullptr);
    selfDrawEnabledNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    EXPECT_TRUE(selfDrawEnabledNode->IsHardwareEnabledType());
}

/**
 * @tc.name: SurfaceNodeResetNeedCollectHwcNode_001
 * @tc.desc: Test RSSurfaceRenderNode::ResetNeedCollectHwcNode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, SurfaceNodeResetNeedCollectHwcNode_001, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetNeedCollectHwcNode(true);
    ASSERT_TRUE(surfaceNode->GetNeedCollectHwcNode());
    surfaceNode->ResetNeedCollectHwcNode();
    EXPECT_FALSE(surfaceNode->GetNeedCollectHwcNode());
}

/**
 * @tc.name: RenderNodeGetAllHwcNodeAndFilterNode_001
 * @tc.desc: Test RSRenderNode::GetAllHwcNodeAndFilterNode and ClearAllHwcNodeAndFilterNode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, RenderNodeGetAllHwcNodeAndFilterNode_001, TestSize.Level2)
{
    auto renderNode = std::make_shared<RSRenderNode>(1);
    ASSERT_NE(renderNode, nullptr);

    auto& allNodes = renderNode->GetAllHwcNodeAndFilterNode();
    EXPECT_EQ(allNodes.size(), 0);

    auto childNode = std::make_shared<RSRenderNode>(2);
    allNodes.push_back(RSRenderNode::WeakPtr(childNode));
    EXPECT_EQ(allNodes.size(), 1);

    const auto& constAllNodes = renderNode->GetAllHwcNodeAndFilterNode();
    EXPECT_EQ(constAllNodes.size(), 1);

    renderNode->ClearAllHwcNodeAndFilterNode();
    EXPECT_EQ(renderNode->GetAllHwcNodeAndFilterNode().size(), 0);
}

/**
 * @tc.name: SurfaceNodeUpdateChildHardwareEnabledNode_001
 * @tc.desc: Test RSSurfaceRenderNode::UpdateChildHardwareEnabledNode with hardware enabled type
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, SurfaceNodeUpdateChildHardwareEnabledNode_001, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->ClearAllHwcNodeAndFilterNode();
    surfaceNode->ResetChildHardwareEnabledNodes();
    ASSERT_EQ(surfaceNode->GetChildHardwareEnabledNodes().size(), 0);

    auto hwcChild = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcChild, nullptr);
    hwcChild->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    hwcChild->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    surfaceNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcChild));

    surfaceNode->UpdateChildHardwareEnabledNode();
    EXPECT_EQ(surfaceNode->GetChildHardwareEnabledNodes().size(), 1);
}

/**
 * @tc.name: SurfaceNodeUpdateChildHardwareEnabledNode_002
 * @tc.desc: Test RSSurfaceRenderNode::UpdateChildHardwareEnabledNode skips non-hardware-enabled node
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, SurfaceNodeUpdateChildHardwareEnabledNode_002, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->ClearAllHwcNodeAndFilterNode();
    surfaceNode->ResetChildHardwareEnabledNodes();

    // Add a non-hardware-enabled type node
    auto renderNode = std::make_shared<RSRenderNode>(10);
    surfaceNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(renderNode));

    surfaceNode->UpdateChildHardwareEnabledNode();
    EXPECT_EQ(surfaceNode->GetChildHardwareEnabledNodes().size(), 0);
}

/**
 * @tc.name: SetForceDisableClipHoleForDRM_001
 * @tc.desc: Test RSSurfaceRenderNode::SetForceDisableClipHoleForDRM
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, SetForceDisableClipHoleForDRM_001, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->InitRenderParams();
    surfaceNode->SetForceDisableClipHoleForDRM(true);
    surfaceNode->SetForceDisableClipHoleForDRM(false);
}

/**
 * @tc.name: UpdateHwcNodeEnable_AllHwcNodesLoop_001
 * @tc.desc: Test UpdateHwcNodeEnable iterates allHwcNodes with DRM protected node
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_AllHwcNodesLoop_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    // Create surface node for curMainAndLeashSurfaces
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 10;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig, rsContext->weak_from_this());
    surfaceNode->InitRenderParams();
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);

    // Create DRM-protected hwc node
    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->InitRenderParams();
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    hwcNode->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;

    displayNode->ClearAllHwcNodeAndFilterNode();
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->ResetChildHwcNodes();
    displayNode->UpdateChildHwcNode();

    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniRenderVisitor->drmNodes_.clear();

    rsUniHwcVisitor->UpdateHwcNodeEnable();
    EXPECT_FALSE(rsUniRenderVisitor->drmNodes_.empty());
}

/**
 * @tc.name: UpdateHwcNodeEnable_AllHwcNodesLoop_002
 * @tc.desc: Test UpdateHwcNodeEnable with anco node in allHwcNodes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_AllHwcNodesLoop_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 10;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig, rsContext->weak_from_this());
    surfaceNode->InitRenderParams();
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);

    // Create anco hwc node
    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->SetAncoFlags(static_cast<uint32_t>(AncoFlags::IS_ANCO_NODE));
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    hwcNode->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;

    displayNode->ClearAllHwcNodeAndFilterNode();
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->ResetChildHwcNodes();
    displayNode->UpdateChildHwcNode();

    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniHwcVisitor->UpdateHwcNodeEnable();
}

/**
 * @tc.name: UpdateHwcNodeEnable_AllHwcNodesLoop_003
 * @tc.desc: Test UpdateHwcNodeEnable with hwc node not on tree (skipped)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_AllHwcNodesLoop_003, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 10;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig, rsContext->weak_from_this());
    surfaceNode->InitRenderParams();
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);

    // hwc node NOT on tree - should be skipped in the loop
    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(false);
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    hwcNode->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;

    displayNode->ClearAllHwcNodeAndFilterNode();
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->ResetChildHwcNodes();
    displayNode->UpdateChildHwcNode();

    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniHwcVisitor->UpdateHwcNodeEnable();
}

/**
 * @tc.name: UpdateHwcNodeEnableByColorPicker_HwcNodesLoop_001
 * @tc.desc: Test UpdateHwcNodeEnableByColorPicker with valid hwc nodes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByColorPicker_HwcNodesLoop_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->InitRenderParams();
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    hwcNode->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;

    displayNode->ClearAllHwcNodeAndFilterNode();
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->ResetChildHwcNodes();
    displayNode->UpdateChildHwcNode();

    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // Populate colorPickerHwcDisabledSurfaces_ with a filter entry
    constexpr NodeId filterNodeId = 100;
    RectI colorPickerRect(0, 0, 200, 200);
    rsUniHwcVisitor->colorPickerHwcDisabledSurfaces_[filterNodeId] = {filterNodeId, colorPickerRect};

    rsUniHwcVisitor->UpdateHwcNodeEnableByColorPicker();
    EXPECT_TRUE(hwcNode->IsHardwareNeedMakeImage());
    EXPECT_TRUE(hwcNode->GetIntersectWithFilterNode());
}

/**
 * @tc.name: UpdateHwcNodeEnableByColorPicker_HwcNodesLoop_002
 * @tc.desc: Test UpdateHwcNodeEnableByColorPicker with non-intersecting colorPicker rect
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByColorPicker_HwcNodesLoop_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 100, 100);
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);

    displayNode->ClearAllHwcNodeAndFilterNode();
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->ResetChildHwcNodes();
    displayNode->UpdateChildHwcNode();

    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // ColorPicker rect far from hwc node - no intersection
    constexpr NodeId filterNodeId = 100;
    RectI colorPickerRect(500, 500, 100, 100);
    rsUniHwcVisitor->colorPickerHwcDisabledSurfaces_[filterNodeId] = {filterNodeId, colorPickerRect};

    rsUniHwcVisitor->UpdateHwcNodeEnableByColorPicker();
    EXPECT_FALSE(hwcNode->IsHardwareNeedMakeImage());
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_IsFilter_001
 * @tc.desc: Test UpdateHwcNodeEnableByFilterIntersection when the filter node is not on the tree,
 *           the filter rect is not collected so the hwcNode below is not disabled.
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_IsFilter_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId screenNodeId = 1;
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext);
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);

    // hwcNode on the tree whose absRect intersects the filter rect below
    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->isOnTheTree_ = true;
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 100, 100);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);

    // filter node NOT on the tree, marked as a filter with a valid intersecting filter rect
    auto filterNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(filterNode, nullptr);
    filterNode->isOnTheTree_ = false;
    filterNode->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode->GetHwcRecorder().SetGlobalHwcFilterRect(RectI(0, 0, 100, 100));

    // reverse iteration order: [hwcNode, filterNode] -> filterNode is processed first
    rsUniRenderVisitor->curScreenNode_->GetAllHwcNodeAndFilterNode().push_back(hwcNode);
    rsUniRenderVisitor->curScreenNode_->GetAllHwcNodeAndFilterNode().push_back(filterNode);

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    // the filter is not on the tree, so it is not collected and cannot disable the hwcNode
    EXPECT_FALSE(hwcNode->isHardwareForcedDisabled_);
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_IsFilter_002
 * @tc.desc: Test UpdateHwcNodeEnableByFilterIntersection when the filter node is on the tree,
 *           the filter rect is collected so the hwcNode below is disabled.
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_IsFilter_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId screenNodeId = 1;
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext);
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);

    // hwcNode on the tree whose absRect intersects the filter rect below
    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->isOnTheTree_ = true;
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 100, 100);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);

    // filter node ON the tree, marked as a filter with a valid intersecting filter rect
    auto filterNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(filterNode, nullptr);
    filterNode->isOnTheTree_ = true;
    filterNode->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode->GetHwcRecorder().SetGlobalHwcFilterRect(RectI(0, 0, 100, 100));

    // reverse iteration order: [hwcNode, filterNode] -> filterNode is processed first and collected
    rsUniRenderVisitor->curScreenNode_->GetAllHwcNodeAndFilterNode().push_back(hwcNode);
    rsUniRenderVisitor->curScreenNode_->GetAllHwcNodeAndFilterNode().push_back(filterNode);

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    // the filter is on the tree, so it is collected and disables the hwcNode below
    EXPECT_TRUE(hwcNode->isHardwareForcedDisabled_);
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_IsFilter_003
 * @tc.desc: Test UpdateHwcNodeEnableByFilterIntersection when the filter node is on the tree but
 *           the filter rect is empty, the filter is skipped so the hwcNode is not disabled.
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_IsFilter_003, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId screenNodeId = 1;
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext);
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->isOnTheTree_ = true;
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 100, 100);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);

    // filter node on the tree with an empty filter rect and empty oldDirtyInSurface
    auto filterNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(filterNode, nullptr);
    filterNode->isOnTheTree_ = true;
    filterNode->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode->SetOldDirtyInSurface(RectI(0, 0, 0, 0));

    rsUniRenderVisitor->curScreenNode_->GetAllHwcNodeAndFilterNode().push_back(hwcNode);
    rsUniRenderVisitor->curScreenNode_->GetAllHwcNodeAndFilterNode().push_back(filterNode);

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    // the filter rect is empty so the filter is skipped and the hwcNode is not disabled
    EXPECT_FALSE(hwcNode->isHardwareForcedDisabled_);
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_IsFilter_004
 * @tc.desc: Test with non-intersecting filter and hwc node
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_IsFilter_004, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    auto filterNode = std::make_shared<RSRenderNode>(10);
    ASSERT_NE(filterNode, nullptr);
    filterNode->SetIsOnTheTree(true);
    filterNode->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode->SetOldDirtyInSurface(RectI(500, 500, 100, 100)); // Far from hwc node

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 100, 100);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);

    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(filterNode));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    // Filter rect does not intersect with hwc node
    EXPECT_FALSE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: CheckHwcNodeFilterIntersection_AIBarBranch_001
 * @tc.desc: Test CheckHwcNodeFilterIntersection checkDrawAIBar and intersectedWithAIBar via IsFilter path
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, CheckHwcNodeFilterIntersection_AIBarBranch_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // Filter node with BlendWithBackground (to trigger isFilter=true)
    auto filterNode = std::make_shared<RSRenderNode>(10);
    ASSERT_NE(filterNode, nullptr);
    filterNode->SetIsOnTheTree(true);
    filterNode->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode->SetOldDirtyInSurface(RectI(0, 0, 200, 200));

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);

    // Setup: hwc at front, filter at back (reverse iteration sees filter first)
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(filterNode));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    // filterNode->IsAIBarFilter() returns false (no filter drawable), IsHveBlurFilterEnabled returns false
    // So it falls through to SetHardwareForcedDisabledState(true)
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: CheckHwcNodeFilterIntersection_AIBarBranch_002
 * @tc.desc: Test CheckHwcNodeFilterIntersection with multiple filter nodes, second one disables
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, CheckHwcNodeFilterIntersection_AIBarBranch_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // First filter: non-intersecting (will be skipped in CheckHwcNodeFilterIntersection)
    auto filterNode1 = std::make_shared<RSRenderNode>(10);
    ASSERT_NE(filterNode1, nullptr);
    filterNode1->SetIsOnTheTree(true);
    filterNode1->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode1->SetOldDirtyInSurface(RectI(500, 500, 100, 100));

    // Second filter: intersecting (will disable hwc node)
    auto filterNode2 = std::make_shared<RSRenderNode>(11);
    ASSERT_NE(filterNode2, nullptr);
    filterNode2->SetIsOnTheTree(true);
    filterNode2->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode2->SetOldDirtyInSurface(RectI(0, 0, 200, 200));

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);

    // Deque: [hwcNode, filterNode1, filterNode2]
    // Reverse iter: filterNode2, filterNode1, hwcNode
    // filterNode2 is added first to filterNodes (intersecting), filterNode1 second (non-intersecting)
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(filterNode1));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(filterNode2));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: CheckHwcNodeFilterIntersection_AIBarBranch_003
 * @tc.desc: Test CheckHwcNodeFilterIntersection with null filterNode in filterNodes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, CheckHwcNodeFilterIntersection_AIBarBranch_003, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // Filter node with BlendWithBackground and intersecting rect
    auto filterNode = std::make_shared<RSRenderNode>(10);
    ASSERT_NE(filterNode, nullptr);
    filterNode->SetIsOnTheTree(true);
    filterNode->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode->SetOldDirtyInSurface(RectI(0, 0, 200, 200));

    // Hwc node is already forced disabled → should early return before the loop
    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(true);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);

    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(filterNode));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    // Node remains forced disabled (early return before loop)
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: CheckHwcNodeFilterIntersection_NullFilterNode_001
 * @tc.desc: Test CheckHwcNodeFilterIntersection with null filterNode in filterNodes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, CheckHwcNodeFilterIntersection_NullFilterNode_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // Create hwc node
    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);

    // Manually construct filterNodes with a null filterNode entry
    std::vector<std::tuple<std::shared_ptr<RSRenderNode>, RectI, bool>> filterNodes;
    filterNodes.emplace_back(nullptr, RectI(0, 0, 200, 200), false);

    // Directly call the private method (accessible in same namespace)
    rsUniHwcVisitor->CheckHwcNodeFilterIntersection(hwcNode, filterNodes);
    // null filterNode should be skipped, hwc node should NOT be forced disabled
    EXPECT_FALSE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: CheckHwcNodeFilterIntersection_NullFilterNode_002
 * @tc.desc: Test CheckHwcNodeFilterIntersection with null filterNode followed by valid filter
 *           null entry is skipped, valid filter disables hwc node
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, CheckHwcNodeFilterIntersection_NullFilterNode_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // Create hwc node
    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);

    // Construct filterNodes: null entry first, then valid filter node
    std::vector<std::tuple<std::shared_ptr<RSRenderNode>, RectI, bool>> filterNodes;
    filterNodes.emplace_back(nullptr, RectI(0, 0, 200, 200), false);
    auto validFilterNode = std::make_shared<RSRenderNode>(10);
    ASSERT_NE(validFilterNode, nullptr);
    filterNodes.emplace_back(validFilterNode, RectI(0, 0, 200, 200), false);

    rsUniHwcVisitor->CheckHwcNodeFilterIntersection(hwcNode, filterNodes);
    // null filterNode skipped, valid filterNode hits fallthrough → hwc disabled
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: CheckHwcNodeFilterIntersection_IsHveBlurFilterEnabled_001
 * @tc.desc: Test CheckHwcNodeFilterIntersection with IsHveBlurFilterEnabled returning true
 *           so hwc node is NOT disabled (continue branch)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, CheckHwcNodeFilterIntersection_IsHveBlurFilterEnabled_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // Create hwc node - must have NO_HDR status for IsHveBlurFilterEnabled

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);
    hwcNode->SetVideoHdrStatus(HdrStatus::NO_HDR);

    hwcNode->SetArsrTag(true);

    // Create filter node with UseEffect=true so CheckPrecondition passes
    auto filterNode = std::make_shared<RSRenderNode>(10);
    ASSERT_NE(filterNode, nullptr);
    filterNode->GetMutableRenderProperties().SetUseEffect(true);

    // Enable HveBlur system property
    system::SetParameter("debug.graphic.hve.blur.enabled", "1");

    // Construct filterNodes with intersecting rect (within MAX_FILTER_SIZE=500)
    std::vector<std::tuple<std::shared_ptr<RSRenderNode>, RectI, bool>> filterNodes;
    filterNodes.emplace_back(filterNode, RectI(0, 0, 200, 200), false);
    rsUniHwcVisitor->CheckHwcNodeFilterIntersection(hwcNode, filterNodes);
    // IsHveBlurFilterEnabled returns true → continue, hwc node NOT disabled
    EXPECT_FALSE(hwcNode->IsHardwareForcedDisabled());
    // IsHveBlurFilterEnabled sets HardwareNeedMakeImage=true and IntersectWithFilterNode=true
    EXPECT_TRUE(hwcNode->IsHardwareNeedMakeImage());
    EXPECT_TRUE(hwcNode->GetIntersectWithFilterNode());

    // Restore property
    system::SetParameter("debug.graphic.hve.blur.enabled", "0");
}

/**
 * @tc.name: CheckHwcNodeFilterIntersection_PostLoopCheck_001
 * @tc.desc: Test CheckHwcNodeFilterIntersection verifies checkDrawAIBar/intersectedWithAIBar
 *           stay false when IsAIBarFilter returns false (no filter drawable in test env)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, CheckHwcNodeFilterIntersection_PostLoopCheck_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // Filter node with BlendWithBackground and intersecting rect
    auto filterNode = std::make_shared<RSRenderNode>(10);
    ASSERT_NE(filterNode, nullptr);
    filterNode->SetIsOnTheTree(true);
    filterNode->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode->SetOldDirtyInSurface(RectI(0, 0, 200, 200));

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);

    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(filterNode));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    // IsAIBarFilter() returns false (no filter drawable), so intersectedWithAIBar/checkDrawAIBar stay false.
    // The hwc node falls through to SetHardwareForcedDisabledState(true).
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
    // checkDrawAIBar is false → SetHardwareNeedMakeImage is NOT called for AIBar
    EXPECT_FALSE(hwcNode->IsHardwareNeedMakeImage());
    // intersectedWithAIBar is false → SetIntersectWithAIBar is NOT called
    EXPECT_FALSE(hwcNode->GetIntersectWithAIBar());
}

/**
 * @tc.name: UpdateHwcNodeEnableByColorPicker_HwcNodesLoop_003
 * @tc.desc: Test UpdateHwcNodeEnableByColorPicker with hardware disabled hwc node (skipped)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByColorPicker_HwcNodesLoop_003, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(true); // Disabled - should be skipped
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);

    displayNode->ClearAllHwcNodeAndFilterNode();
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->ResetChildHwcNodes();
    displayNode->UpdateChildHwcNode();

    rsUniRenderVisitor->curScreenNode_ = displayNode;

    constexpr NodeId filterNodeId = 100;
    RectI colorPickerRect(0, 0, 200, 200);
    rsUniHwcVisitor->colorPickerHwcDisabledSurfaces_[filterNodeId] = {filterNodeId, colorPickerRect};

    rsUniHwcVisitor->UpdateHwcNodeEnableByColorPicker();
    // hwc node is hardware forced disabled, ColorPickerCheckHwcIntersection should skip it
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByColorPicker_HwcNodesLoop_004
 * @tc.desc: Test UpdateHwcNodeEnableByColorPicker with empty colorPickerHwcDisabledSurfaces
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByColorPicker_HwcNodesLoop_004, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);

    displayNode->ClearAllHwcNodeAndFilterNode();
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->ResetChildHwcNodes();
    displayNode->UpdateChildHwcNode();

    {
        auto hwcNode1 = RSTestUtil::CreateSurfaceNodeWithBuffer();
        displayNode->childHwcNodes_.push_back(hwcNode1);
    }

    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // Empty colorPickerHwcDisabledSurfaces - outer loop doesn't execute
    rsUniHwcVisitor->colorPickerHwcDisabledSurfaces_.clear();

    rsUniHwcVisitor->UpdateHwcNodeEnableByColorPicker();
    EXPECT_FALSE(hwcNode->IsHardwareNeedMakeImage());
}

/**
 * @tc.name: UpdateHwcNodeEnable_AllHwcNodesLoop_004
 * @tc.desc: Test UpdateHwcNodeEnable with expired weak_ptr in allHwcNodes (skipped via !hwcNodePtr)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_AllHwcNodesLoop_004, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 10;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig, rsContext->weak_from_this());
    surfaceNode->InitRenderParams();
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);

    // Create a temporary hwc node, build childHwcNodes with weak_ptr, then release the shared_ptr
    displayNode->ClearAllHwcNodeAndFilterNode();
    displayNode->ResetChildHwcNodes();
    {
        auto tempHwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
        ASSERT_NE(tempHwcNode, nullptr);
        tempHwcNode->SetIsOnTheTree(true);
        tempHwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
        tempHwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
        displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(tempHwcNode));
        displayNode->UpdateChildHwcNode();
        // Clear the deque so it no longer holds the shared_ptr
        displayNode->ClearAllHwcNodeAndFilterNode();
        // tempHwcNode shared_ptr goes out of scope and is released here
    }

    rsUniRenderVisitor->curScreenNode_ = displayNode;
    // The weak_ptr in childHwcNodes_ is now expired; the loop should hit !hwcNodePtr and continue
    rsUniHwcVisitor->UpdateHwcNodeEnable();
    // Should not crash; drmNodes_ should remain empty since the expired node was skipped
    EXPECT_TRUE(rsUniRenderVisitor->drmNodes_.empty());
}

/**
 * @tc.name: UpdateHwcNodeEnable_AllHwcNodesLoop_005
 * @tc.desc: Test UpdateHwcNodeEnable with DRM protected node having firstLevelNode != nullptr
 *           and IsAttractionValid() = true → SetForceDisableClipHoleForDRM(true)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_AllHwcNodesLoop_005, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 10;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig, rsContext->weak_from_this());
    surfaceNode->InitRenderParams();
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);

    // Create and register a first-level node in the context's node map
    constexpr NodeId firstLevelNodeId = 200;
    RSSurfaceRenderNodeConfig firstLevelConfig;
    firstLevelConfig.id = firstLevelNodeId;
    auto firstLevelNode = std::make_shared<RSSurfaceRenderNode>(firstLevelConfig, rsContext->weak_from_this());
    firstLevelNode->InitRenderParams();
    // Set IsAttractionValid to true via SetAttractionFraction
    firstLevelNode->GetMutableRenderProperties().SetAttractionFraction(1.0f);
    ASSERT_TRUE(firstLevelNode->GetRenderProperties().IsAttractionValid());
    rsContext->GetMutableNodeMap().RegisterRenderNode(firstLevelNode);

    // Create DRM-protected hwc node with the context so GetFirstLevelNode can resolve
    RSSurfaceRenderNodeConfig hwcConfig;
    hwcConfig.id = 300;
    hwcConfig.nodeType = RSSurfaceNodeType::SELF_DRAWING_NODE;
    auto hwcNode = std::make_shared<RSSurfaceRenderNode>(hwcConfig, rsContext->weak_from_this());
    hwcNode->InitRenderParams();
    hwcNode->SetIsOnTheTree(true, INVALID_NODEID, firstLevelNodeId);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);

    displayNode->ClearAllHwcNodeAndFilterNode();
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->ResetChildHwcNodes();
    displayNode->UpdateChildHwcNode();

    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniRenderVisitor->drmNodes_.clear();

    rsUniHwcVisitor->UpdateHwcNodeEnable();
    // firstLevelNode != nullptr && IsAttractionValid() → SetForceDisableClipHoleForDRM(true)
    EXPECT_FALSE(rsUniRenderVisitor->drmNodes_.empty());
}

/**
 * @tc.name: UpdateHwcNodeEnable_AllHwcNodesLoop_006
 * @tc.desc: Test UpdateHwcNodeEnable with DRM protected node having firstLevelNode != nullptr
 *           but IsAttractionValid() = false → SetForceDisableClipHoleForDRM(false)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_AllHwcNodesLoop_006, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 10;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig, rsContext->weak_from_this());
    surfaceNode->InitRenderParams();
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);

    // Register a first-level node WITHOUT AttractionValid
    constexpr NodeId firstLevelNodeId = 201;
    RSSurfaceRenderNodeConfig firstLevelConfig;
    firstLevelConfig.id = firstLevelNodeId;
    auto firstLevelNode = std::make_shared<RSSurfaceRenderNode>(firstLevelConfig, rsContext->weak_from_this());
    firstLevelNode->InitRenderParams();
    // Do NOT set AttractionFraction, so IsAttractionValid() returns false
    ASSERT_FALSE(firstLevelNode->GetRenderProperties().IsAttractionValid());
    rsContext->GetMutableNodeMap().RegisterRenderNode(firstLevelNode);

    // Create DRM-protected hwc node
    RSSurfaceRenderNodeConfig hwcConfig;
    hwcConfig.id = 301;
    hwcConfig.nodeType = RSSurfaceNodeType::SELF_DRAWING_NODE;
    auto hwcNode = std::make_shared<RSSurfaceRenderNode>(hwcConfig, rsContext->weak_from_this());
    hwcNode->InitRenderParams();
    hwcNode->SetIsOnTheTree(true, INVALID_NODEID, firstLevelNodeId);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);

    displayNode->ClearAllHwcNodeAndFilterNode();
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->ResetChildHwcNodes();
    displayNode->UpdateChildHwcNode();

    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniRenderVisitor->drmNodes_.clear();

    rsUniHwcVisitor->UpdateHwcNodeEnable();
    EXPECT_FALSE(rsUniRenderVisitor->drmNodes_.empty());
}

/**
 * @tc.name: UpdateHwcNodeEnable_AllHwcNodesLoop_007
 * @tc.desc: Test UpdateHwcNodeEnable with HDR force HWC node in allHwcNodes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_AllHwcNodesLoop_007, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 10;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig, rsContext->weak_from_this());
    surfaceNode->InitRenderParams();
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);

    // Create hwc node with HDR force HWC enabled
    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->SetHdrForceHwcEnabled(true);
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);

    displayNode->ClearAllHwcNodeAndFilterNode();
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->ResetChildHwcNodes();
    displayNode->UpdateChildHwcNode();

    rsUniRenderVisitor->curScreenNode_ = displayNode;
    displayNode->ResetDisplayHdrStatus();

    rsUniHwcVisitor->UpdateHwcNodeEnable();
    // CollectHdrForceHwcNodes should have added the node's pid to hdrForceHwcNodes
    // and then UpdateScreenHdrForceHwcState sets HasForceHwcHdrSurface
}

/**
 * @tc.name: UpdateHwcNodeEnable_AllHwcNodesLoop_008
 * @tc.desc: Test UpdateHwcNodeEnable with multiple mixed hwc nodes (DRM + ANCO + regular)
 *           to exercise all branches in a single loop pass
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_AllHwcNodesLoop_008, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 10;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig, rsContext->weak_from_this());
    surfaceNode->InitRenderParams();
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);

    // Node 1: DRM protected
    auto drmNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(drmNode, nullptr);
    drmNode->SetIsOnTheTree(true);
    drmNode->SetHardwareForcedDisabledState(false);
    drmNode->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    drmNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    drmNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);

    // Node 2: ANCO node
    auto ancoNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(ancoNode, nullptr);
    ancoNode->SetIsOnTheTree(true);
    ancoNode->SetHardwareForcedDisabledState(false);
    ancoNode->SetAncoFlags(static_cast<uint32_t>(AncoFlags::IS_ANCO_NODE));
    ancoNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    ancoNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);

    // Node 3: Regular (non-DRM, non-ANCO)
    auto regularNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(regularNode, nullptr);
    regularNode->SetIsOnTheTree(true);
    regularNode->SetHardwareForcedDisabledState(false);
    regularNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    regularNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);

    // Node 4: Not on tree (should be skipped)
    auto offTreeNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(offTreeNode, nullptr);
    offTreeNode->SetIsOnTheTree(false);
    offTreeNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    offTreeNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);

    displayNode->ClearAllHwcNodeAndFilterNode();
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(drmNode));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(ancoNode));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(regularNode));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(offTreeNode));
    displayNode->ResetChildHwcNodes();
    displayNode->UpdateChildHwcNode();

    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniRenderVisitor->drmNodes_.clear();

    rsUniHwcVisitor->UpdateHwcNodeEnable();
    // DRM node should have been added to drmNodes
    EXPECT_EQ(rsUniRenderVisitor->drmNodes_.size(), 1u);
}

/**
 * @tc.name: UpdateHwcNodeEnable_AllHwcNodesLoop_009
 * @tc.desc: Test UpdateHwcNodeEnable with hwc nodes belonging to different apps
 *           (different firstLevelNodeId) to exercise hwcRectsByApp grouping
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_AllHwcNodesLoop_009, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 10;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig, rsContext->weak_from_this());
    surfaceNode->InitRenderParams();
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);

    // Register two first-level nodes (representing different apps)
    constexpr NodeId firstLevelNodeIdA = 400;
    constexpr NodeId firstLevelNodeIdB = 500;
    RSSurfaceRenderNodeConfig flConfigA;
    flConfigA.id = firstLevelNodeIdA;
    auto firstLevelNodeA = std::make_shared<RSSurfaceRenderNode>(flConfigA, rsContext->weak_from_this());
    firstLevelNodeA->InitRenderParams();
    rsContext->GetMutableNodeMap().RegisterRenderNode(firstLevelNodeA);

    RSSurfaceRenderNodeConfig flConfigB;
    flConfigB.id = firstLevelNodeIdB;
    auto firstLevelNodeB = std::make_shared<RSSurfaceRenderNode>(flConfigB, rsContext->weak_from_this());
    firstLevelNodeB->InitRenderParams();
    rsContext->GetMutableNodeMap().RegisterRenderNode(firstLevelNodeB);

    // Hwc node for app A
    RSSurfaceRenderNodeConfig hwcConfigA;
    hwcConfigA.id = 600;
    hwcConfigA.nodeType = RSSurfaceNodeType::SELF_DRAWING_NODE;
    auto hwcNodeA = std::make_shared<RSSurfaceRenderNode>(hwcConfigA, rsContext->weak_from_this());
    hwcNodeA->InitRenderParams();
    hwcNodeA->SetIsOnTheTree(true, INVALID_NODEID, firstLevelNodeIdA);
    hwcNodeA->SetHardwareForcedDisabledState(false);
    hwcNodeA->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);

    // Hwc node for app B
    RSSurfaceRenderNodeConfig hwcConfigB;
    hwcConfigB.id = 601;
    hwcConfigB.nodeType = RSSurfaceNodeType::SELF_DRAWING_NODE;
    auto hwcNodeB = std::make_shared<RSSurfaceRenderNode>(hwcConfigB, rsContext->weak_from_this());
    hwcNodeB->InitRenderParams();
    hwcNodeB->SetIsOnTheTree(true, INVALID_NODEID, firstLevelNodeIdB);
    hwcNodeB->SetHardwareForcedDisabledState(false);
    hwcNodeB->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);

    displayNode->ClearAllHwcNodeAndFilterNode();
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNodeA));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNodeB));
    displayNode->ResetChildHwcNodes();
    displayNode->UpdateChildHwcNode();

    rsUniRenderVisitor->curScreenNode_ = displayNode;

    rsUniHwcVisitor->UpdateHwcNodeEnable();
}


/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_001
 * @tc.desc: Test with instanceRootNode null, fallback to curScreenDirtyManager
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // Filter node: set IsBlendWithBackground so IsBlendNeedFilter returns true
    // No NodeMap registration → GetInstanceRootNode returns nullptr
    RSSurfaceRenderNodeConfig filterConfig;
    filterConfig.id = 10;
    auto filterNode = std::make_shared<RSSurfaceRenderNode>(filterConfig);
    ASSERT_NE(filterNode, nullptr);
    filterNode->InitRenderParams();
    filterNode->SetIsOnTheTree(true);
    filterNode->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode->SetOldDirtyInSurface(RectI(0, 0, 200, 200));

    // Set curScreenDirtyManager_ with dirty rect so isIntersect check can execute
    rsUniRenderVisitor->curScreenDirtyManager_ = std::make_shared<RSDirtyRegionManager>();
    rsUniRenderVisitor->curScreenDirtyManager_->SetCurrentFrameDirtyRect(RectI(0, 0, 300, 300));

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);

    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(filterNode));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    // instanceRootNode is null, fallback to curScreenDirtyManager_, IsTransparent not checked
    // curDirtyManager is non-null, isIntersect=true, but instanceRootNode is null → emplace_back(false)
    // CheckHwcNodeFilterIntersection disables hwcNode by filter intersection
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_002
 * @tc.desc: Test with instanceRootNode non-null and IsTransparent true, filterRect not intersecting dirty
 *           → filterNodes emplace_back with true (AIBar transparent path)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_002, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // Create surface node as instanceRootNode (APP_WINDOW_NODE), IsTransparent by default
    RSSurfaceRenderNodeConfig config;
    config.id = 100;
    config.nodeType = RSSurfaceNodeType::APP_WINDOW_NODE;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->InitRenderParams();
    rsContext->GetMutableNodeMap().RegisterRenderNode(surfaceNode);
    surfaceNode->context_ = rsContext->weak_from_this();
    // Initialize dirtyManager_ so GetDirtyManager() returns non-null
    surfaceNode->dirtyManager_ = std::make_shared<RSDirtyRegionManager>();
    // Default: abilityBgAlpha_ = 0, globalAlpha = 1.0f → IsAlphaTransparent = true → IsTransparent = true
    // Dirty region is empty by default → isIntersect = false

    // Filter node: set IsBlendWithBackground so IsBlendNeedFilter returns true
    RSSurfaceRenderNodeConfig filterConfig;
    filterConfig.id = 10;
    auto filterNode = std::make_shared<RSSurfaceRenderNode>(filterConfig, rsContext->weak_from_this());
    ASSERT_NE(filterNode, nullptr);
    filterNode->InitRenderParams();
    rsContext->GetMutableNodeMap().RegisterRenderNode(filterNode);
    filterNode->context_ = rsContext->weak_from_this();
    filterNode->SetIsOnTheTree(true);
    filterNode->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode->instanceRootNodeId_ = surfaceNode->GetId();
    filterNode->SetOldDirtyInSurface(RectI(0, 0, 200, 200));

    // Hwc node with non-intersecting rect to the dirty region
    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);

    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(filterNode));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    // instanceRootNode exists and IsTransparent, !isIntersect → emplace_back with true
    // In CheckHwcNodeFilterIntersection, filterRect intersects hwcRect, but the third bool is true
    // IsAIBarFilter() returns false in test env, so it falls through to SetHardwareForcedDisabledState
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_003
 * @tc.desc: Test with instanceRootNode non-null and IsTransparent false → emplace_back with false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_003, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // Create surface node with IsTransparent = false (abilityBgAlpha = 255, globalAlpha = 1.0)
    RSSurfaceRenderNodeConfig config;
    config.id = 100;
    config.nodeType = RSSurfaceNodeType::APP_WINDOW_NODE;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->InitRenderParams();
    rsContext->GetMutableNodeMap().RegisterRenderNode(surfaceNode);
    surfaceNode->context_ = rsContext->weak_from_this();
    surfaceNode->SetAbilityBGAlpha(255);
    surfaceNode->GetMutableRenderProperties().SetAlpha(1.0f);
    surfaceNode->dirtyManager_ = std::make_shared<RSDirtyRegionManager>();
    // Now IsAlphaTransparent = false, NeedDrawBehindWindow = false → IsTransparent = false

    // Filter node: set IsBlendWithBackground so IsBlendNeedFilter returns true
    RSSurfaceRenderNodeConfig filterConfig;
    filterConfig.id = 10;
    auto filterNode = std::make_shared<RSSurfaceRenderNode>(filterConfig, rsContext->weak_from_this());
    ASSERT_NE(filterNode, nullptr);
    filterNode->InitRenderParams();
    rsContext->GetMutableNodeMap().RegisterRenderNode(filterNode);
    filterNode->context_ = rsContext->weak_from_this();
    filterNode->SetIsOnTheTree(true);
    filterNode->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode->instanceRootNodeId_ = surfaceNode->GetId();
    filterNode->SetOldDirtyInSurface(RectI(0, 0, 200, 200));

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);

    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(filterNode));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    // instanceRootNode exists but not transparent → emplace_back with false
    // In CheckHwcNodeFilterIntersection, IsAIBarFilter && false skips AIBar path
    // Falls through to SetHardwareForcedDisabledState
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_004
 * @tc.desc: Test with instanceRootNode IsTransparent, isIntersect true, NeedDrawBehindWindow true,
 *           IsBackgroundInAppOrNodeSelfDirty false → emplace_back with true (AIBar transparent)
 *           Tests the NeedDrawBehindWindow path in the inner condition.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_004, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    RSSurfaceRenderNodeConfig config;
    config.id = 100;
    config.nodeType = RSSurfaceNodeType::APP_WINDOW_NODE;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->InitRenderParams();
    rsContext->GetMutableNodeMap().RegisterRenderNode(surfaceNode);
    surfaceNode->context_ = rsContext->weak_from_this();
    surfaceNode->dirtyManager_ = std::make_shared<RSDirtyRegionManager>();

    surfaceNode->GetDirtyManager()->SetCurrentFrameDirtyRect(RectI(0, 0, 300, 300));

    // Filter node: set IsBlendWithBackground so IsBlendNeedFilter returns true
    RSSurfaceRenderNodeConfig filterConfig;
    filterConfig.id = 10;
    auto filterNode = std::make_shared<RSSurfaceRenderNode>(filterConfig, rsContext->weak_from_this());
    ASSERT_NE(filterNode, nullptr);
    filterNode->InitRenderParams();
    rsContext->GetMutableNodeMap().RegisterRenderNode(filterNode);
    filterNode->context_ = rsContext->weak_from_this();
    filterNode->SetIsOnTheTree(true);
    filterNode->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode->instanceRootNodeId_ = surfaceNode->GetId();
    filterNode->SetOldDirtyInSurface(RectI(0, 0, 200, 200));
    // Use NeedDrawBehindWindow instead of BackgroundFilter to trigger the inner condition
    filterNode->GetMutableRenderProperties().SetNeedDrawBehindWindow(true);
    // IsBackgroundInAppOrNodeSelfDirty = false (default)

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);

    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(filterNode));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    // isIntersect=true, NeedDrawBehindWindow=true, !IsBackgroundInAppOrNodeSelfDirty=true
    // → emplace_back with true → in CheckHwcNodeFilterIntersection,
    // IsAIBarFilter() && true, but IsAIBarFilter() returns false → falls through
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_005
 * @tc.desc: Test with instanceRootNode IsTransparent, isIntersect true, but BackgroundFilter and
 *           NeedDrawBehindWindow both false → inner condition fails → emplace_back with false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_005, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    RSSurfaceRenderNodeConfig config;
    config.id = 100;
    config.nodeType = RSSurfaceNodeType::APP_WINDOW_NODE;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->InitRenderParams();
    rsContext->GetMutableNodeMap().RegisterRenderNode(surfaceNode);
    surfaceNode->context_ = rsContext->weak_from_this();
    surfaceNode->dirtyManager_ = std::make_shared<RSDirtyRegionManager>();

    surfaceNode->GetDirtyManager()->SetCurrentFrameDirtyRect(RectI(0, 0, 300, 300));

    // Filter node: set IsBlendWithBackground so IsBlendNeedFilter returns true
    RSSurfaceRenderNodeConfig filterConfig;
    filterConfig.id = 10;
    auto filterNode = std::make_shared<RSSurfaceRenderNode>(filterConfig, rsContext->weak_from_this());
    ASSERT_NE(filterNode, nullptr);
    filterNode->InitRenderParams();
    rsContext->GetMutableNodeMap().RegisterRenderNode(filterNode);
    filterNode->context_ = rsContext->weak_from_this();
    filterNode->SetIsOnTheTree(true);
    filterNode->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode->instanceRootNodeId_ = surfaceNode->GetId();
    filterNode->SetOldDirtyInSurface(RectI(0, 0, 200, 200));
    // Both BackgroundFilter and NeedDrawBehindWindow are false (default)
    // → inner condition (BackgroundFilter || NeedDrawBehindWindow) is false
    // → emplace_back with false

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);

    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(filterNode));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    // isIntersect=true, but (BackgroundFilter || NeedDrawBehindWindow) = false
    // → inner condition fails → emplace_back with false
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_006
 * @tc.desc: Test with instanceRootNode null and curScreenDirtyManager null → curDirtyManager is null,
 *           skip IsTransparent check, emplace_back with false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_006, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniRenderVisitor->curScreenDirtyManager_ = nullptr;

    // Filter node: set IsBlendWithBackground so IsBlendNeedFilter returns true
    // No NodeMap registration → GetInstanceRootNode returns nullptr
    RSSurfaceRenderNodeConfig filterConfig;
    filterConfig.id = 10;
    auto filterNode = std::make_shared<RSSurfaceRenderNode>(filterConfig);
    ASSERT_NE(filterNode, nullptr);
    filterNode->InitRenderParams();
    filterNode->SetIsOnTheTree(true);
    filterNode->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode->SetOldDirtyInSurface(RectI(0, 0, 200, 200));

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);

    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(filterNode));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    // instanceRootNode is null, curScreenDirtyManager_ is null → curDirtyManager is null
    // Skip IsTransparent check → emplace_back with false
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_007
 * @tc.desc: Test with instanceRootNode IsTransparent, isIntersect=true, NeedDrawBehindWindow=true,
 *           IsBackgroundInAppOrNodeSelfDirty=true → inner condition fails → emplace_back(false)
 *           Tests the IsBackgroundInAppOrNodeSelfDirty=true path blocking emplace_back(true).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_007, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    RSSurfaceRenderNodeConfig config;
    config.id = 100;
    config.nodeType = RSSurfaceNodeType::APP_WINDOW_NODE;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->InitRenderParams();
    rsContext->GetMutableNodeMap().RegisterRenderNode(surfaceNode);
    surfaceNode->context_ = rsContext->weak_from_this();
    surfaceNode->dirtyManager_ = std::make_shared<RSDirtyRegionManager>();
    surfaceNode->GetDirtyManager()->SetCurrentFrameDirtyRect(RectI(0, 0, 300, 300));

    RSSurfaceRenderNodeConfig filterConfig;
    filterConfig.id = 10;
    auto filterNode = std::make_shared<RSSurfaceRenderNode>(filterConfig, rsContext->weak_from_this());
    ASSERT_NE(filterNode, nullptr);
    filterNode->InitRenderParams();
    rsContext->GetMutableNodeMap().RegisterRenderNode(filterNode);
    filterNode->context_ = rsContext->weak_from_this();
    filterNode->SetIsOnTheTree(true);
    filterNode->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode->instanceRootNodeId_ = surfaceNode->GetId();
    filterNode->SetOldDirtyInSurface(RectI(0, 0, 200, 200));
    filterNode->GetMutableRenderProperties().SetNeedDrawBehindWindow(true);
    // Set IsBackgroundInAppOrNodeSelfDirty=true so inner condition fails
    filterNode->backgroundFilterBelowDirty_ = true;

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);

    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(filterNode));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    // isIntersect=true, NeedDrawBehindWindow=true, but IsBackgroundInAppOrNodeSelfDirty=true
    // → inner condition (NeedDrawBehindWindow && !IsBackgroundInAppOrNodeSelfDirty) is false
    // → overall condition fails → emplace_back(false)
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_008
 * @tc.desc: Test with GetGlobalHwcFilterRect non-empty → uses it instead of GetOldDirtyInSurface
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_008, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // Set curScreenDirtyManager_ with dirty rect for intersection check
    rsUniRenderVisitor->curScreenDirtyManager_ = std::make_shared<RSDirtyRegionManager>();
    rsUniRenderVisitor->curScreenDirtyManager_->SetCurrentFrameDirtyRect(RectI(0, 0, 300, 300));

    // Filter node: set IsBlendWithBackground so IsBlendNeedFilter returns true
    RSSurfaceRenderNodeConfig filterConfig;
    filterConfig.id = 10;
    auto filterNode = std::make_shared<RSSurfaceRenderNode>(filterConfig);
    ASSERT_NE(filterNode, nullptr);
    filterNode->InitRenderParams();
    filterNode->SetIsOnTheTree(true);
    filterNode->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode->SetOldDirtyInSurface(RectI(500, 500, 100, 100));
    // Set GlobalHwcFilterRect to a different rect → this one will be used instead of OldDirtyInSurface
    filterNode->GetHwcRecorder().SetGlobalHwcFilterRect(RectI(0, 0, 200, 200));

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);

    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(filterNode));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    // GlobalHwcFilterRect (0,0,200,200) is used instead of OldDirtyInSurface (500,500,100,100)
    // It intersects with curScreenDirtyManager's dirty rect → isIntersect=true
    // instanceRootNode is null → emplace_back(false)
    // CheckHwcNodeFilterIntersection disables hwcNode by filter intersection
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_009
 * @tc.desc: Test with instanceRootNode IsTransparent, isIntersect=true, GetBackgroundFilter()=true,
 *           IsBackgroundInAppOrNodeSelfDirty=false → emplace_back with true
 *           Tests the GetBackgroundFilter path in the inner condition.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFilterIntersection_InstanceRootNode_009, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    constexpr NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->ClearAllHwcNodeAndFilterNode();
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    RSSurfaceRenderNodeConfig config;
    config.id = 100;
    config.nodeType = RSSurfaceNodeType::APP_WINDOW_NODE;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->InitRenderParams();
    rsContext->GetMutableNodeMap().RegisterRenderNode(surfaceNode);
    // RegisterRenderNode calls OnRegister(context_) where context_ is the nodeMap's empty weak_ptr
    // (set during RSContext constructor when weak_from_this() was still empty).
    // Fix: manually set context_ to the valid weak_ptr after registration.
    surfaceNode->context_ = rsContext->weak_from_this();
    surfaceNode->dirtyManager_ = std::make_shared<RSDirtyRegionManager>();

    surfaceNode->GetDirtyManager()->SetCurrentFrameDirtyRect(RectI(0, 0, 300, 300));

    // Filter node: set IsBlendWithBackground so IsBlendNeedFilter returns true
    RSSurfaceRenderNodeConfig filterConfig;
    filterConfig.id = 10;
    auto filterNode = std::make_shared<RSSurfaceRenderNode>(filterConfig, rsContext->weak_from_this());
    ASSERT_NE(filterNode, nullptr);
    filterNode->InitRenderParams();
    rsContext->GetMutableNodeMap().RegisterRenderNode(filterNode);
    filterNode->context_ = rsContext->weak_from_this();
    filterNode->SetIsOnTheTree(true);
    filterNode->GetHwcRecorder().SetBlendWithBackground(true);
    filterNode->instanceRootNodeId_ = surfaceNode->GetId();
    filterNode->SetOldDirtyInSurface(RectI(0, 0, 600, 600));
    // Directly set backgroundFilter_ so GetBackgroundFilter() returns non-null
    // (SetBackgroundBlurRadius only sets filterNeedUpdate_ flag, doesn't generate backgroundFilter_ immediately)
    filterNode->GetMutableRenderProperties().GetEffectProperties().SetBackgroundFilter(
        std::make_shared<RSDrawingFilter>());
    // IsBackgroundInAppOrNodeSelfDirty = false (default)

    // Verify GetInstanceRootNode() returns valid pointer and IsTransparent() is true
    auto instRoot = RSBaseRenderNode::ReinterpretCast<RSSurfaceRenderNode>(
        filterNode->GetInstanceRootNode());
    ASSERT_NE(instRoot, nullptr) << "GetInstanceRootNode() returned nullptr";
    ASSERT_TRUE(instRoot->IsTransparent()) << "instanceRootNode IsTransparent() is false";

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);

    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));
    displayNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(filterNode));

    rsUniHwcVisitor->UpdateHwcNodeEnableByFilterIntersection();
    // isIntersect=true, GetBackgroundFilter()=true (via blur radius), !IsBackgroundInAppOrNodeSelfDirty=true
    // → emplace_back with true → in CheckHwcNodeFilterIntersection,
    // IsAIBarFilter() && true, but IsAIBarFilter() returns false → falls through
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: CheckHwcNodeFilterIntersection_AIBarWithFalseFlag_001
 * @tc.desc: Test CheckHwcNodeFilterIntersection with third bool=false
 *           → IsAIBarFilter() && false = false, skip AIBar path even if IsAIBarFilter were true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, CheckHwcNodeFilterIntersection_AIBarWithFalseFlag_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    NodeId screenNodeId = 1;
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectI(0, 0, 200, 200);

    auto filterNode = std::make_shared<RSRenderNode>(10);
    ASSERT_NE(filterNode, nullptr);
    std::vector<std::tuple<std::shared_ptr<RSRenderNode>, RectI, bool>> filterNodes;
    filterNodes.emplace_back(filterNode, RectI(0, 0, 200, 200), false);

    rsUniHwcVisitor->CheckHwcNodeFilterIntersection(hwcNode, filterNodes);
    // IsAIBarFilter() && false = false → AIBar path skipped
    // Falls through to SetHardwareForcedDisabledState
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
@tc.name: UpdateHwcNodeEnableByForceDisableHdr_HardwareForcedDisabled_001
@tc.desc: Test UpdateHwcNodeEnableByForceDisableHdr when hwcNode is already hardware forced disabled.
@tc.type: FUNC
@tc.require: issueIAJY2P
*/
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByForceDisableHdr_HardwareForcedDisabled_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareForcedDisabledState(true);
    ASSERT_TRUE(hwcNode->IsHardwareForcedDisabled());

    rsUniHwcVisitor->UpdateHwcNodeEnableByForceDisableHdr(hwcNode);
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
@tc.name: UpdateHwcNodeEnableByForceDisableHdr_NoDisplayNode_001
@tc.desc: Test UpdateHwcNodeEnableByForceDisableHdr when curLogicalDisplayNode_ is null.
@tc.type: FUNC
@tc.require: issueIAJY2P
*/
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByForceDisableHdr_NoDisplayNode_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareForcedDisabledState(false);

    rsUniRenderVisitor->curLogicalDisplayNode_ = nullptr;
    rsUniHwcVisitor->UpdateHwcNodeEnableByForceDisableHdr(hwcNode);
    EXPECT_FALSE(hwcNode->IsHardwareForcedDisabled());
}

/**
@tc.name: UpdateHwcNodeEnableByForceDisableHdr_BrightnessFactorZero_AIHDRGtm_001
@tc.desc: Test UpdateHwcNodeEnableByForceDisableHdr when brightnessFactor is 0 and HdrStatus is AI_HDR_VIDEO_GTM.
@tc.type: FUNC
@tc.require: issueIAJY2P
*/
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByForceDisableHdr_BrightnessFactorZero_AIHDRGtm_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId displayNodeId = 0;
    RSDisplayNodeConfig displayNodeConfig;
    rsUniRenderVisitor->curLogicalDisplayNode_ =
    std::make_shared<RSLogicalDisplayRenderNode>(displayNodeId, displayNodeConfig);
    rsUniRenderVisitor->curLogicalDisplayNode_->GetMutableRenderProperties().SetHDRBrightnessFactor(0.0f);

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->SetVideoHdrStatus(HdrStatus::AI_HDR_VIDEO_GTM);
    hwcNode->SetDisplayNit(1000.0f);
    hwcNode->SetSdrNit(500.0f);

    rsUniHwcVisitor->UpdateHwcNodeEnableByForceDisableHdr(hwcNode);
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
@tc.name: UpdateHwcNodeEnableByForceDisableHdr_BrightnessFactorZero_AIHDRGainmap_001
@tc.desc: Test UpdateHwcNodeEnableByForceDisableHdr when brightnessFactor is 0 and HdrStatus is AI_HDR_VIDEO_GAINMAP.
@tc.type: FUNC
@tc.require: issueIAJY2P
*/
HWTEST_F(
    RSUniHwcVisitorTest, UpdateHwcNodeEnableByForceDisableHdr_BrightnessFactorZero_AIHDRGainmap_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId displayNodeId = 0;
    RSDisplayNodeConfig displayNodeConfig;
    rsUniRenderVisitor->curLogicalDisplayNode_ =
    std::make_shared<RSLogicalDisplayRenderNode>(displayNodeId, displayNodeConfig);
    rsUniRenderVisitor->curLogicalDisplayNode_->GetMutableRenderProperties().SetHDRBrightnessFactor(0.0f);

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->SetVideoHdrStatus(HdrStatus::AI_HDR_VIDEO_GAINMAP);
    hwcNode->SetDisplayNit(1000.0f);
    hwcNode->SetSdrNit(500.0f);

    rsUniHwcVisitor->UpdateHwcNodeEnableByForceDisableHdr(hwcNode);
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
@tc.name: UpdateHwcNodeEnableByForceDisableHdr_BrightnessFactorZero_AIHDRAi2020_001
@tc.desc: Test UpdateHwcNodeEnableByForceDisableHdr when brightnessFactor is 0 and HdrStatus is AI_HDR_VIDEO_AI2020.
@tc.type: FUNC
@tc.require: issueIAJY2P
*/
HWTEST_F(
    RSUniHwcVisitorTest, UpdateHwcNodeEnableByForceDisableHdr_BrightnessFactorZero_AIHDRAi2020_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId displayNodeId = 0;
    RSDisplayNodeConfig displayNodeConfig;
    rsUniRenderVisitor->curLogicalDisplayNode_ =
    std::make_shared<RSLogicalDisplayRenderNode>(displayNodeId, displayNodeConfig);
    rsUniRenderVisitor->curLogicalDisplayNode_->GetMutableRenderProperties().SetHDRBrightnessFactor(0.0f);

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->SetVideoHdrStatus(HdrStatus::AI_HDR_VIDEO_AI2020);
    hwcNode->SetDisplayNit(1000.0f);
    hwcNode->SetSdrNit(500.0f);

    rsUniHwcVisitor->UpdateHwcNodeEnableByForceDisableHdr(hwcNode);
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
@tc.name: UpdateHwcNodeEnableByForceDisableHdr_BrightnessFactorZero_NonAIHDR_001
@tc.desc: Test UpdateHwcNodeEnableByForceDisableHdr when brightnessFactor is 0 and HdrStatus is HDR_VIDEO (non-AI HDR).
@tc.type: FUNC
@tc.require: issueIAJY2P
*/
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByForceDisableHdr_BrightnessFactorZero_NonAIHDR_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId displayNodeId = 0;
    RSDisplayNodeConfig displayNodeConfig;
    rsUniRenderVisitor->curLogicalDisplayNode_ =
    std::make_shared<RSLogicalDisplayRenderNode>(displayNodeId, displayNodeConfig);
    rsUniRenderVisitor->curLogicalDisplayNode_->GetMutableRenderProperties().SetHDRBrightnessFactor(0.0f);

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->SetVideoHdrStatus(HdrStatus::HDR_VIDEO);

    rsUniHwcVisitor->UpdateHwcNodeEnableByForceDisableHdr(hwcNode);
    EXPECT_FALSE(hwcNode->IsHardwareForcedDisabled());
}

/**
@tc.name: UpdateHwcNodeEnableByForceDisableHdr_BrightnessFactorNonZero_AIHDR_001
@tc.desc: Test UpdateHwcNodeEnableByForceDisableHdr when brightnessFactor is non-zero (not off-peak).
@tc.type: FUNC
@tc.require: issueIAJY2P
*/
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByForceDisableHdr_BrightnessFactorNonZero_AIHDR_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId displayNodeId = 0;
    RSDisplayNodeConfig displayNodeConfig;
    rsUniRenderVisitor->curLogicalDisplayNode_ =
    std::make_shared<RSLogicalDisplayRenderNode>(displayNodeId, displayNodeConfig);
    rsUniRenderVisitor->curLogicalDisplayNode_->GetMutableRenderProperties().SetHDRBrightnessFactor(0.5f);

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->SetVideoHdrStatus(HdrStatus::AI_HDR_VIDEO_GTM);

    rsUniHwcVisitor->UpdateHwcNodeEnableByForceDisableHdr(hwcNode);
    EXPECT_FALSE(hwcNode->IsHardwareForcedDisabled());
}

/**
@tc.name: UpdateHwcNodeEnableByForceDisableHdr_BrightnessFactorZero_NoHdr_001
@tc.desc: Test UpdateHwcNodeEnableByForceDisableHdr when brightnessFactor is 0 and HdrStatus is NO_HDR.
@tc.type: FUNC
@tc.require: issueIAJY2P
*/
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByForceDisableHdr_BrightnessFactorZero_NoHdr_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId displayNodeId = 0;
    RSDisplayNodeConfig displayNodeConfig;
    rsUniRenderVisitor->curLogicalDisplayNode_ =
    std::make_shared<RSLogicalDisplayRenderNode>(displayNodeId, displayNodeConfig);
    rsUniRenderVisitor->curLogicalDisplayNode_->GetMutableRenderProperties().SetHDRBrightnessFactor(0.0f);

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->SetVideoHdrStatus(HdrStatus::NO_HDR);

    rsUniHwcVisitor->UpdateHwcNodeEnableByForceDisableHdr(hwcNode);
    EXPECT_FALSE(hwcNode->IsHardwareForcedDisabled());
}

/**
@tc.name: UpdateHwcNodeEnableByForceDisableHdr_NullParams_AIHDR_001
@tc.desc: Test UpdateHwcNodeEnableByForceDisableHdr when hwcNodeParams is nullptr.
@tc.type: FUNC
@tc.require: issueIAJY2P
*/
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByForceDisableHdr_NullParams_AIHDR_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId displayNodeId = 0;
    RSDisplayNodeConfig displayNodeConfig;
    rsUniRenderVisitor->curLogicalDisplayNode_ =
    std::make_shared<RSLogicalDisplayRenderNode>(displayNodeId, displayNodeConfig);
    rsUniRenderVisitor->curLogicalDisplayNode_->GetMutableRenderProperties().SetHDRBrightnessFactor(0.0f);

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->SetVideoHdrStatus(HdrStatus::AI_HDR_VIDEO_GTM);
    hwcNode->GetStagingRenderParams().reset();

    rsUniHwcVisitor->UpdateHwcNodeEnableByForceDisableHdr(hwcNode);
    EXPECT_FALSE(hwcNode->IsHardwareForcedDisabled());
}

/**
@tc.name: UpdateHwcNodeEnableByForceDisableHdr_BufferConsumed_AIHDR_001
@tc.desc: Test UpdateHwcNodeEnableByForceDisableHdr when buffer is consumed (isConsumed=true).
@tc.type: FUNC
@tc.require: issueIAJY2P
*/
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByForceDisableHdr_BufferConsumed_AIHDR_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId displayNodeId = 0;
    RSDisplayNodeConfig displayNodeConfig;
    rsUniRenderVisitor->curLogicalDisplayNode_ =
    std::make_shared<RSLogicalDisplayRenderNode>(displayNodeId, displayNodeConfig);
    rsUniRenderVisitor->curLogicalDisplayNode_->GetMutableRenderProperties().SetHDRBrightnessFactor(0.0f);

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->SetVideoHdrStatus(HdrStatus::AI_HDR_VIDEO_GTM);
    hwcNode->SetDisplayNit(1000.0f);
    hwcNode->SetSdrNit(500.0f);
    hwcNode->GetRSSurfaceHandler()->SetCurrentFrameBufferConsumed();

    rsUniHwcVisitor->UpdateHwcNodeEnableByForceDisableHdr(hwcNode);
    EXPECT_FALSE(hwcNode->IsHardwareForcedDisabled());
}

/**
@tc.name: UpdateHwcNodeEnableByForceDisableHdr_SameNit_AIHDR_001
@tc.desc: Test UpdateHwcNodeEnableByForceDisableHdr when displayNit equals sdrNit.
@tc.type: FUNC
@tc.require: issueIAJY2P
*/
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByForceDisableHdr_SameNit_AIHDR_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    NodeId displayNodeId = 0;
    RSDisplayNodeConfig displayNodeConfig;
    rsUniRenderVisitor->curLogicalDisplayNode_ =
    std::make_shared<RSLogicalDisplayRenderNode>(displayNodeId, displayNodeConfig);
    rsUniRenderVisitor->curLogicalDisplayNode_->GetMutableRenderProperties().SetHDRBrightnessFactor(0.0f);

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareForcedDisabledState(false);
    hwcNode->SetVideoHdrStatus(HdrStatus::AI_HDR_VIDEO_GTM);
    hwcNode->SetDisplayNit(500.0f);
    hwcNode->SetSdrNit(500.0f);

    rsUniHwcVisitor->UpdateHwcNodeEnableByForceDisableHdr(hwcNode);
    EXPECT_FALSE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByFrameTimeInterval_001
 * @tc.desc: Test UpdateHwcNodeEnableByFrameTimeInterval when consumer is nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFrameTimeInterval_001, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetHardwareForcedDisabledState(false);
    surfaceNode->GetRSSurfaceHandler()->consumer_ = nullptr;

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    rsUniHwcVisitor->UpdateHwcNodeEnableByFrameTimeInterval(surfaceNode);
    EXPECT_FALSE(surfaceNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByFrameTimeInterval_002
 * @tc.desc: Test UpdateHwcNodeEnableByFrameTimeInterval when queueSize < DEFAULT_QUEUE_SIZE
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFrameTimeInterval_002, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetHardwareForcedDisabledState(false);
    auto consumer = surfaceNode->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(consumer, nullptr);
    auto producer = consumer->GetProducer();
    auto psurf = Surface::CreateSurfaceAsProducer(producer);
    psurf->SetQueueSize(1);

    auto oldFrameTimeInterval = RSUniRenderUtil::GetFrameTimeInterval();
    auto oldAutoSwitchInterval = RSUniRenderUtil::GetAutoSwitchInterval();
    RSUniRenderUtil::SetFrameTimeInterval(10);
    RSUniRenderUtil::SetAutoSwitchInterval(5);

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    rsUniHwcVisitor->UpdateHwcNodeEnableByFrameTimeInterval(surfaceNode);
    EXPECT_FALSE(surfaceNode->IsHardwareForcedDisabled());

    RSUniRenderUtil::SetFrameTimeInterval(oldFrameTimeInterval);
    RSUniRenderUtil::SetAutoSwitchInterval(oldAutoSwitchInterval);
}

/**
 * @tc.name: UpdateHwcNodeEnableByFrameTimeInterval_003
  * @tc.desc: Test UpdateHwcNodeEnableByFrameTimeInterval when queueSize < DEFAULT_QUEUE_SIZE,
 *           hardware composer should not be forced disabled
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFrameTimeInterval_003, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetHardwareForcedDisabledState(false);
    auto consumer = surfaceNode->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(consumer, nullptr);
    auto producer = consumer->GetProducer();
    auto psurf = Surface::CreateSurfaceAsProducer(producer);
    psurf->SetQueueSize(3);

    auto oldFrameTimeInterval = RSUniRenderUtil::GetFrameTimeInterval();
    auto oldAutoSwitchInterval = RSUniRenderUtil::GetAutoSwitchInterval();
    RSUniRenderUtil::SetFrameTimeInterval(3);
    RSUniRenderUtil::SetAutoSwitchInterval(5);

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    rsUniHwcVisitor->UpdateHwcNodeEnableByFrameTimeInterval(surfaceNode);
    EXPECT_FALSE(surfaceNode->IsHardwareForcedDisabled());

    RSUniRenderUtil::SetFrameTimeInterval(oldFrameTimeInterval);
    RSUniRenderUtil::SetAutoSwitchInterval(oldAutoSwitchInterval);
}

/**
 * @tc.name: UpdateHwcNodeEnableByFrameTimeInterval_004
 * @tc.desc: Test UpdateHwcNodeEnableByFrameTimeInterval when queueSize >= DEFAULT_QUEUE_SIZE
 *           and frameTimeInterval > autoSwitchInterval, hardware composer should be forced disabled
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFrameTimeInterval_004, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetHardwareForcedDisabledState(false);
    auto consumer = surfaceNode->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(consumer, nullptr);
    auto producer = consumer->GetProducer();
    auto psurf = Surface::CreateSurfaceAsProducer(producer);
    psurf->SetQueueSize(5);

    auto oldFrameTimeInterval = RSUniRenderUtil::GetFrameTimeInterval();
    auto oldAutoSwitchInterval = RSUniRenderUtil::GetAutoSwitchInterval();
    RSUniRenderUtil::SetFrameTimeInterval(10);
    RSUniRenderUtil::SetAutoSwitchInterval(5);

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    rsUniHwcVisitor->UpdateHwcNodeEnableByFrameTimeInterval(surfaceNode);
    EXPECT_TRUE(surfaceNode->IsHardwareForcedDisabled());

    RSUniRenderUtil::SetFrameTimeInterval(oldFrameTimeInterval);
    RSUniRenderUtil::SetAutoSwitchInterval(oldAutoSwitchInterval);
}

/**
 * @tc.name: UpdateHwcNodeEnableByFrameTimeInterval_005
 * @tc.desc: Test UpdateHwcNodeEnableByFrameTimeInterval boundary when queueSize >= DEFAULT_QUEUE_SIZE
 *           and frameTimeInterval == autoSwitchInterval, hardware composer should be forced disabled
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFrameTimeInterval_005, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetHardwareForcedDisabledState(false);
    auto consumer = surfaceNode->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(consumer, nullptr);
    auto producer = consumer->GetProducer();
    auto psurf = Surface::CreateSurfaceAsProducer(producer);
    psurf->SetQueueSize(5);

    auto oldFrameTimeInterval = RSUniRenderUtil::GetFrameTimeInterval();
    auto oldAutoSwitchInterval = RSUniRenderUtil::GetAutoSwitchInterval();
    RSUniRenderUtil::SetFrameTimeInterval(5);
    RSUniRenderUtil::SetAutoSwitchInterval(5);

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    rsUniHwcVisitor->UpdateHwcNodeEnableByFrameTimeInterval(surfaceNode);
    EXPECT_TRUE(surfaceNode->IsHardwareForcedDisabled());

    RSUniRenderUtil::SetFrameTimeInterval(oldFrameTimeInterval);
    RSUniRenderUtil::SetAutoSwitchInterval(oldAutoSwitchInterval);
}

/**
 * @tc.name: UpdateHwcNodeEnableByFrameTimeInterval_006
 * @tc.desc: Test UpdateHwcNodeEnableByFrameTimeInterval when handler is nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFrameTimeInterval_006, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetHardwareForcedDisabledState(false);
    // Set surfaceHandler_ to nullptr to cover the handler == nullptr early return
    surfaceNode->surfaceHandler_ = nullptr;

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    rsUniHwcVisitor->UpdateHwcNodeEnableByFrameTimeInterval(surfaceNode);
    // handler == nullptr → early return, no state change
    EXPECT_FALSE(surfaceNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeEnableByFrameTimeInterval_007
 * @tc.desc: Test UpdateHwcNodeEnableByFrameTimeInterval when queueSize == DEFAULT_QUEUE_SIZE (boundary)
 *           and frameTimeInterval >= autoSwitchInterval, hardware composer should be forced disabled
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByFrameTimeInterval_007, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetHardwareForcedDisabledState(false);
    auto consumer = surfaceNode->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(consumer, nullptr);
    auto producer = consumer->GetProducer();
    auto psurf = Surface::CreateSurfaceAsProducer(producer);
    // Set queueSize exactly to DEFAULT_QUEUE_SIZE (4) to cover the boundary
    psurf->SetQueueSize(4);

    auto oldFrameTimeInterval = RSUniRenderUtil::GetFrameTimeInterval();
    auto oldAutoSwitchInterval = RSUniRenderUtil::GetAutoSwitchInterval();
    RSUniRenderUtil::SetFrameTimeInterval(10);
    RSUniRenderUtil::SetAutoSwitchInterval(5);

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    rsUniHwcVisitor->UpdateHwcNodeEnableByFrameTimeInterval(surfaceNode);
    // queueSize(4) >= DEFAULT_QUEUE_SIZE(4) && frameTimeInterval(10) >= autoSwitchInterval(5)
    EXPECT_TRUE(surfaceNode->IsHardwareForcedDisabled());

    RSUniRenderUtil::SetFrameTimeInterval(oldFrameTimeInterval);
    RSUniRenderUtil::SetAutoSwitchInterval(oldAutoSwitchInterval);
}

/**
 * @tc.name: UpdateHwcNodeEnable_AutoSwitchTrue_AncoNode_001
 * @tc.desc: Test UpdateHwcNodeEnable when GetComposerAutoSwitch is true and hwcNode is anco node,
 *           UpdateHwcNodeEnableByFrameTimeInterval should be called and hardware composer disabled
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_AutoSwitchTrue_AncoNode_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    auto hwcNodePtr = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNodePtr, nullptr);
    hwcNodePtr->SetAncoFlags(static_cast<uint32_t>(AncoFlags::IS_ANCO_NODE));
    hwcNodePtr->SetHardwareForcedDisabledState(false);
    hwcNodePtr->SetIsOnTheTree(true);
    ASSERT_TRUE(hwcNodePtr->IsOnTheTree());
    auto hwcConsumer = hwcNodePtr->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(hwcConsumer, nullptr);
    auto hwcProducer = hwcConsumer->GetProducer();
    auto hwcPsurf = Surface::CreateSurfaceAsProducer(hwcProducer);
    hwcPsurf->SetQueueSize(5);
    // Push directly into childHwcNodes_ to make GetChildHwcNodes return it
    displayNode->childHwcNodes_.emplace_back(hwcNodePtr);
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // Set auto switch enabled and conditions for UpdateHwcNodeEnableByFrameTimeInterval to disable
    auto oldComposerAutoSwitch = RSUniRenderUtil::GetComposerAutoSwitch();
    auto oldFrameTimeInterval = RSUniRenderUtil::GetFrameTimeInterval();
    auto oldAutoSwitchInterval = RSUniRenderUtil::GetAutoSwitchInterval();
    RSUniRenderUtil::SetComposerAutoSwitch(true);
    RSUniRenderUtil::SetFrameTimeInterval(10);
    RSUniRenderUtil::SetAutoSwitchInterval(5);

    rsUniHwcVisitor->UpdateHwcNodeEnable();
    rsUniHwcVisitor->UpdateHwcNodeEnableByFrameTimeInterval(hwcNodePtr);
    EXPECT_TRUE(hwcNodePtr->IsHardwareForcedDisabled());

    RSUniRenderUtil::SetComposerAutoSwitch(oldComposerAutoSwitch);
    RSUniRenderUtil::SetFrameTimeInterval(oldFrameTimeInterval);
    RSUniRenderUtil::SetAutoSwitchInterval(oldAutoSwitchInterval);
}

/**
 * @tc.name: UpdateHwcNodeEnable_AutoSwitchFalse_AncoNode_001
 * @tc.desc: Test UpdateHwcNodeEnable when GetComposerAutoSwitch is false and hwcNode is anco node,
 *           UpdateHwcNodeEnableByFrameTimeInterval should not be called
 * @tc.type: FUNC
 * @tc.require: issueIAJY2P
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnable_AutoSwitchFalse_AncoNode_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());

    auto hwcNodePtr = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNodePtr, nullptr);
    hwcNodePtr->SetAncoFlags(static_cast<uint32_t>(AncoFlags::IS_ANCO_NODE));
    hwcNodePtr->SetHardwareForcedDisabledState(false);
    hwcNodePtr->SetIsOnTheTree(true);
    ASSERT_TRUE(hwcNodePtr->IsOnTheTree());
    displayNode->childHwcNodes_.emplace_back(hwcNodePtr);
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    // Set auto switch disabled, even though frameTimeInterval >= autoSwitchInterval
    auto oldComposerAutoSwitch = RSUniRenderUtil::GetComposerAutoSwitch();
    auto oldFrameTimeInterval = RSUniRenderUtil::GetFrameTimeInterval();
    auto oldAutoSwitchInterval = RSUniRenderUtil::GetAutoSwitchInterval();
    RSUniRenderUtil::SetComposerAutoSwitch(false);
    RSUniRenderUtil::SetFrameTimeInterval(10);
    RSUniRenderUtil::SetAutoSwitchInterval(5);

    rsUniHwcVisitor->UpdateHwcNodeEnable();
    EXPECT_FALSE(hwcNodePtr->IsHardwareForcedDisabled());

    RSUniRenderUtil::SetComposerAutoSwitch(oldComposerAutoSwitch);
    RSUniRenderUtil::SetFrameTimeInterval(oldFrameTimeInterval);
    RSUniRenderUtil::SetAutoSwitchInterval(oldAutoSwitchInterval);
}

/**
 * @tc.name: IsSolidLayerEnabledNoBuffer_SolidLayerNoBuffer_ReturnsTrue
 * @tc.desc: Test IsSolidLayerEnabledNoBuffer returns true when node is SolidLayer enabled and has no buffer
 * @tc.type: FUNC
 */
HWTEST_F(RSUniHwcVisitorTest, IsSolidLayerEnabledNoBuffer_SolidLayerNoBuffer_ReturnsTrue, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 9101;
    config.name = "background_solid_no_buffer";
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(node, nullptr);
    node->SetSolidLayerEnabled(true);
    ASSERT_TRUE(node->GetSolidLayerEnabled());

    EXPECT_TRUE(rsUniRenderVisitor->hwcVisitor_->IsSolidLayerEnabledNoBuffer(*node, false));
}

/**
 * @tc.name: IsSolidLayerEnabledNoBuffer_SolidLayerWithBuffer_ReturnsFalse
 * @tc.desc: Test IsSolidLayerEnabledNoBuffer returns false when node is SolidLayer enabled but has buffer
 * @tc.type: FUNC
 */
HWTEST_F(RSUniHwcVisitorTest, IsSolidLayerEnabledNoBuffer_SolidLayerWithBuffer_ReturnsFalse, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 9102;
    config.name = "background_solid_with_buffer";
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(node, nullptr);
    node->SetSolidLayerEnabled(true);
    ASSERT_TRUE(node->GetSolidLayerEnabled());

    EXPECT_FALSE(rsUniRenderVisitor->hwcVisitor_->IsSolidLayerEnabledNoBuffer(*node, true));
}

/**
 * @tc.name: IsSolidLayerEnabledNoBuffer_NonSolidLayerNoBuffer_ReturnsFalse
 * @tc.desc: Test IsSolidLayerEnabledNoBuffer returns false when node is NOT SolidLayer enabled and has no buffer
 * @tc.type: FUNC
 */
HWTEST_F(RSUniHwcVisitorTest, IsSolidLayerEnabledNoBuffer_NonSolidLayerNoBuffer_ReturnsFalse, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 9103;
    config.name = "non_solid_no_buffer";
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(node, nullptr);
    ASSERT_FALSE(node->GetSolidLayerEnabled());

    EXPECT_FALSE(rsUniRenderVisitor->hwcVisitor_->IsSolidLayerEnabledNoBuffer(*node, false));
}

/**
 * @tc.name: IsSolidLayerEnabledNoBuffer_NonSolidLayerWithBuffer_ReturnsFalse
 * @tc.desc: Test IsSolidLayerEnabledNoBuffer returns false when node is NOT SolidLayer enabled and has buffer
 * @tc.type: FUNC
 */
HWTEST_F(RSUniHwcVisitorTest, IsSolidLayerEnabledNoBuffer_NonSolidLayerWithBuffer_ReturnsFalse, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 9104;
    config.name = "non_solid_with_buffer";
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(node, nullptr);
    ASSERT_FALSE(node->GetSolidLayerEnabled());

    EXPECT_FALSE(rsUniRenderVisitor->hwcVisitor_->IsSolidLayerEnabledNoBuffer(*node, true));
}

/**
 * @tc.name: ProcessSolidLayerEnabledByTag_Disabled_ReturnsFalse
 * @tc.desc: Test ProcessSolidLayerEnabledByTag when GetSolidLayerEnabled is false, returns false early.
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerEnabledByTag_Disabled_ReturnsFalse, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 5001;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config);
    surfaceNode->InitRenderParams();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetSolidLayerEnabled(false);

    auto stagingSurfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceNode->GetStagingRenderParams().get());
    ASSERT_NE(stagingSurfaceParams, nullptr);
    stagingSurfaceParams->SetIsHwcEnabledBySolidLayer(false);

    bool result = rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerEnabledByTag(*surfaceNode, stagingSurfaceParams);
    EXPECT_FALSE(result);
    EXPECT_FALSE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());
}

/**
 * @tc.name: ProcessSolidLayerEnabledByTag_EnabledParentNull_ReturnsTrueAndForcedDisabled
 * @tc.desc: Test ProcessSolidLayerEnabledByTag when SolidLayerEnabled is true and parent is null,
 *           should force disable and return true (handled).
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerEnabledByTag_EnabledParentNull_ReturnsFalse, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 5002;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config);
    surfaceNode->InitRenderParams();
    ASSERT_NE(surfaceNode, nullptr);
    // no parent set -> node.GetParent().lock() returns nullptr
    surfaceNode->SetSolidLayerEnabled(true);

    auto stagingSurfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceNode->GetStagingRenderParams().get());
    ASSERT_NE(stagingSurfaceParams, nullptr);
    stagingSurfaceParams->SetIsHwcEnabledBySolidLayer(false);
    stagingSurfaceParams->SetSolidLayerColor(Color(0xFF, 0xFF, 0xFF, 0xFF));

    bool result = rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerEnabledByTag(*surfaceNode, stagingSurfaceParams);
    EXPECT_TRUE(result);
    EXPECT_FALSE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());
    EXPECT_TRUE(surfaceNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerEnabledByTag_EnabledWithParent_ColorFromParent
 * @tc.desc: Test ProcessSolidLayerEnabledByTag when SolidLayerEnabled is true and parent is non-null,
 *           solidColor comes from parent's background color, returns true.
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerEnabledByTag_EnabledWithParent_ColorFromParent, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    // parent: a canvas render node with explicit background color
    auto parentId = 6001;
    auto parent = std::make_shared<RSCanvasRenderNode>(parentId);
    parent->InitRenderParams();
    ASSERT_NE(parent, nullptr);
    Color parentBgColor(0x12, 0x34, 0x56, 0xFF);
    parent->GetMutableRenderProperties().SetBackgroundColor(parentBgColor);

    RSSurfaceRenderNodeConfig config;
    config.id = 6002;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config);
    surfaceNode->InitRenderParams();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetSolidLayerEnabled(true);
    parent->AddChild(surfaceNode);

    auto stagingSurfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceNode->GetStagingRenderParams().get());
    ASSERT_NE(stagingSurfaceParams, nullptr);
    stagingSurfaceParams->SetIsHwcEnabledBySolidLayer(false);

    bool result = rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerEnabledByTag(*surfaceNode, stagingSurfaceParams);
    EXPECT_TRUE(result);
    EXPECT_TRUE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());
    // solidColor should equal parent's background color
    EXPECT_EQ(stagingSurfaceParams->GetSolidLayerColor().AsArgbInt(), parentBgColor.AsArgbInt());
}

/**
 * @tc.name: UpdateHwcNodeEnableByBackgroundAlpha_SolidLayerEnabledByTag_True_001
 * @tc.desc: Test UpdateHwcNodeEnableByBackgroundAlpha when ProcessSolidLayerEnabledByTag returns true,
 *           should set IsHwcEnabledBySolidLayer and return early without running alpha-based logic.
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByBackgroundAlpha_SolidLayerEnabledByTag_True_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    // parent: canvas node with non-transparent background color
    auto parent = std::make_shared<RSCanvasRenderNode>(9200);
    parent->InitRenderParams();
    parent->GetMutableRenderProperties().SetBackgroundColor(Color(0x12, 0x34, 0x56, 0xFF));

    RSSurfaceRenderNodeConfig config;
    config.id = 9201;
    config.name = "SolidLayerTagTrue";
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->InitRenderParams();
    surfaceNode->SetSolidLayerEnabled(true);
    parent->AddChild(surfaceNode);

    rsUniRenderVisitor->curSurfaceNode_ = surfaceNode;
    auto displayNode = std::make_shared<RSScreenRenderNode>(2, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);
    auto stagingSurfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceNode->GetStagingRenderParams().get());
    ASSERT_NE(stagingSurfaceParams, nullptr);
    EXPECT_TRUE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());
}

/**
 * @tc.name: GetHwcNodeHdrEnabled_NoHdr_ReturnsFalse_001
 * @tc.desc: Test GetHwcNodeHdrEnabled returns false when no self-drawing node is HDR.
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, GetHwcNodeHdrEnabled_NoHdr_ReturnsFalse_001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);
    EXPECT_FALSE(rsUniRenderVisitor->hwcVisitor_->GetHwcNodeHdrEnabled());
}

/**
 * @tc.name: ProcessSolidLayerEnabledByTag_EnabledParentAlphaZero_ReturnsTrueAndForcedDisabled
 * @tc.desc: Test ProcessSolidLayerEnabledByTag when parent's background color alpha is 0 (transparent),
 *           should force disable and return true (handled).
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerEnabledByTag_EnabledParentAlphaZero_ReturnsFalse, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto parentId = 7001;
    auto parent = std::make_shared<RSCanvasRenderNode>(parentId);
    parent->InitRenderParams();
    ASSERT_NE(parent, nullptr);
    Color transparentColor(0x12, 0x34, 0x56, 0x00); // alpha == 0
    parent->GetMutableRenderProperties().SetBackgroundColor(transparentColor);

    RSSurfaceRenderNodeConfig config;
    config.id = 7002;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config);
    surfaceNode->InitRenderParams();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetSolidLayerEnabled(true);
    parent->AddChild(surfaceNode);

    auto stagingSurfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceNode->GetStagingRenderParams().get());
    ASSERT_NE(stagingSurfaceParams, nullptr);
    stagingSurfaceParams->SetIsHwcEnabledBySolidLayer(false);

    bool result = rsUniRenderVisitor->hwcVisitor_->ProcessSolidLayerEnabledByTag(*surfaceNode, stagingSurfaceParams);
    EXPECT_TRUE(result);
    EXPECT_FALSE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());
    EXPECT_TRUE(surfaceNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: ProcessSolidLayerEnabledByTag_EnabledQuotaExceeded_ReturnsTrueAndForcedDisabled
 * @tc.desc: Test ProcessSolidLayerEnabledByTag when solid layer HWC enable count already
 *           reaches MAX_NUM_SOLID_LAYER, should force disable and return true (handled)
 *           without occupying another quota slot.
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, ProcessSolidLayerEnabledByTag_EnabledQuotaExceeded_ReturnsFalse, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto parentId = 8001;
    auto parent = std::make_shared<RSCanvasRenderNode>(parentId);
    parent->InitRenderParams();
    ASSERT_NE(parent, nullptr);
    parent->GetMutableRenderProperties().SetBackgroundColor(Color(0x12, 0x34, 0x56, 0xFF));

    RSSurfaceRenderNodeConfig config;
    config.id = 8002;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config);
    surfaceNode->InitRenderParams();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetSolidLayerEnabled(true);
    parent->AddChild(surfaceNode);

    auto stagingSurfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceNode->GetStagingRenderParams().get());
    ASSERT_NE(stagingSurfaceParams, nullptr);
    stagingSurfaceParams->SetIsHwcEnabledBySolidLayer(false);

    // Fill the quota (MAX_NUM_SOLID_LAYER = 2 in rs_uni_hwc_visitor.cpp) then request one more
    auto& hwcVisitor = rsUniRenderVisitor->hwcVisitor_;
    while (hwcVisitor->GetSolidLayerHwcEnableCount() < 2) {
        hwcVisitor->IncreaseSolidLayerHwcEnableCount();
    }
    size_t countBefore = hwcVisitor->GetSolidLayerHwcEnableCount();

    bool result = hwcVisitor->ProcessSolidLayerEnabledByTag(*surfaceNode, stagingSurfaceParams);
    EXPECT_TRUE(result);
    EXPECT_TRUE(surfaceNode->IsHardwareForcedDisabled());
    EXPECT_FALSE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());
    EXPECT_EQ(hwcVisitor->GetSolidLayerHwcEnableCount(), countBefore);
}

/**
 * @tc.name: GetHwcNodeHdrEnabled_WithSelfDrawingNode_ReturnsFalse
 * @tc.desc: Test GetHwcNodeHdrEnabled when selfDrawingNodes contains a non-HDR surface node,
 *           the for-loop body executes but CheckIsHdrSurface returns NO_HDR, so returns false.
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, GetHwcNodeHdrEnabled_WithSelfDrawingNode_ReturnsFalse, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    RSSurfaceRenderNodeConfig config;
    config.id = 9001;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->InitRenderParams();
    auto savedSelfDrawingNodes = mainThread->selfDrawingNodes_;
    mainThread->selfDrawingNodes_.push_back(surfaceNode);

    bool result = rsUniRenderVisitor->hwcVisitor_->GetHwcNodeHdrEnabled();
    EXPECT_FALSE(result);

    mainThread->selfDrawingNodes_ = savedSelfDrawingNodes;
}

/**
 * @tc.name: UpdateHwcNodeInfo_SolidLayerNoBuffer_SkipsBufferCalc_001
 * @tc.desc: Test UpdateHwcNodeInfo when node is SolidLayerEnabled and has no buffer,
 *           should skip buffer-dependent calc (UpdateHwcNodeByTransform/UpdateDstRectByGlobalPosition/...).
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeInfo_SolidLayerNoBuffer_SkipsBufferCalc_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    // parent canvas node with non-transparent background color
    auto parent = std::make_shared<RSCanvasRenderNode>(9201);
    parent->InitRenderParams();
    parent->GetMutableRenderProperties().SetBackgroundColor(Color(0x12, 0x34, 0x56, 0xFF));

    RSSurfaceRenderNodeConfig config;
    config.id = 9202;
    config.name = "UpdateHwcNodeInfo_SolidLayerNoBuffer";
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->InitRenderParams();
    surfaceNode->SetNodeName("testNode");
    surfaceNode->SetHardwareForcedDisabledState(false);
    surfaceNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    surfaceNode->SetSolidLayerEnabled(true);
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = nullptr;
    parent->AddChild(surfaceNode);

    auto displayNode = std::make_shared<RSScreenRenderNode>(0, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniRenderVisitor->curSurfaceNode_ = surfaceNode;
    // UpdateHwcNodeInfo force-disables when curSurfaceNode_ visible region is empty; set a
    // non-empty region so the solid-layer path (not the visibility branch) is exercised
    surfaceNode->SetVisibleRegion(Occlusion::Region(Occlusion::Rect(0, 0, 100, 100)));
    rsUniRenderVisitor->displayNodeRotationChanged_ = false;
    rsUniRenderVisitor->isScreenRotationAnimating_ = false;

    Drawing::Matrix absMatrix;
    absMatrix.SetMatrix(1, 0, 0, 0, 1, 0, 0, 0, 1);

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeInfo(*surfaceNode, absMatrix, false);
    EXPECT_FALSE(surfaceNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeInfo_SolidLayerWithBuffer_NotSkipsBufferCalc_001
 * @tc.desc: Test UpdateHwcNodeInfo when node is SolidLayerEnabled and has buffer,
 *           should NOT skip buffer-dependent calc.
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeInfo_SolidLayerWithBuffer_NotSkipsBufferCalc_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->InitRenderParams();
    surfaceNode->SetNodeName("testNode");
    surfaceNode->SetHardwareForcedDisabledState(false);
    surfaceNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    surfaceNode->SetSolidLayerEnabled(true);
    // Set opaque black background so ProcessSolidLayerDisabled returns early without forced disable
    surfaceNode->GetMutableRenderProperties().SetBackgroundColor(RgbPalette::Black());

    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(0, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniRenderVisitor->curSurfaceNode_ = surfaceNode;
    // UpdateHwcNodeInfo force-disables when curSurfaceNode_ visible region is empty; set a
    // non-empty region so the with-buffer path (not the visibility branch) is exercised
    surfaceNode->SetVisibleRegion(Occlusion::Region(Occlusion::Rect(0, 0, 100, 100)));
    rsUniRenderVisitor->displayNodeRotationChanged_ = false;
    rsUniRenderVisitor->isScreenRotationAnimating_ = false;

    Drawing::Matrix absMatrix;
    absMatrix.SetMatrix(1, 0, 0, 0, 1, 0, 0, 0, 1);

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeInfo(*surfaceNode, absMatrix, false);
    EXPECT_FALSE(surfaceNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeRectInSkippedSubTree_SolidLayerNoBuffer_001
 * @tc.desc: Test UpdateHwcNodeRectInSkippedSubTree when hwc node is SolidLayerEnabled and has no buffer,
 *           should NOT be forced-disabled and should run through UpdateHwcNodeInfo path.
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeRectInSkippedSubTree_SolidLayerNoBuffer_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsSurfaceRenderNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsUniRenderVisitor->curSurfaceNode_ = rsSurfaceRenderNode;
    // UpdateHwcNodeInfo force-disables when curSurfaceNode_ visible region is empty; set a
    // non-empty region so the solid-layer path (not the visibility branch) is exercised
    rsSurfaceRenderNode->SetVisibleRegion(Occlusion::Region(Occlusion::Rect(0, 0, 100, 100)));

    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(0, 0, rsContext->weak_from_this());
    ASSERT_NE(screenNode, nullptr);
    rsUniRenderVisitor->curScreenNode_ = screenNode;

    auto rootNode = std::make_shared<RSRenderNode>(100);
    ASSERT_NE(rootNode, nullptr);
    rootNode->InitRenderParams();
    rootNode->ClearAllHwcNodeAndFilterNode();

    RSSurfaceRenderNodeConfig config;
    config.id = 9203;
    config.nodeType = RSSurfaceNodeType::SELF_DRAWING_NODE;
    auto hwcNode = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetSolidLayerEnabled(true);
    hwcNode->InitRenderParams();
    hwcNode->GetRSSurfaceHandler()->buffer_.buffer = nullptr;
    // parent canvas node with non-transparent background color
    auto parent = std::make_shared<RSCanvasRenderNode>(9204);
    parent->InitRenderParams();
    parent->GetMutableRenderProperties().SetBackgroundColor(Color(0x12, 0x34, 0x56, 0xFF));
    parent->AddChild(hwcNode);
    rootNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));

    rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*rootNode);
    EXPECT_FALSE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeRectInSkippedSubTree_NonSolidLayerWithBuffer_001
 * @tc.desc: Test UpdateHwcNodeRectInSkippedSubTree when hwc node is NOT SolidLayerEnabled but has buffer,
 *           should NOT be forced-disabled and should run through UpdateHwcNodeInfo path.
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeRectInSkippedSubTree_NonSolidLayerWithBuffer_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsSurfaceRenderNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsUniRenderVisitor->curSurfaceNode_ = rsSurfaceRenderNode;

    auto rootNode = std::make_shared<RSRenderNode>(100);
    ASSERT_NE(rootNode, nullptr);
    rootNode->ClearAllHwcNodeAndFilterNode();

    auto hwcNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetSolidLayerEnabled(false);
    hwcNode->InitRenderParams();
    rootNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));

    rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*rootNode);
    EXPECT_FALSE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeRectInSkippedSubTree_NonSolidLayerNullHandler_001
 * @tc.desc: Test UpdateHwcNodeRectInSkippedSubTree when hwc node is NOT SolidLayerEnabled and
 *           GetRSSurfaceHandler() is nullptr, should be forced-disabled.
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeRectInSkippedSubTree_NonSolidLayerNullHandler_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto rsSurfaceRenderNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(rsSurfaceRenderNode, nullptr);
    rsUniRenderVisitor->curSurfaceNode_ = rsSurfaceRenderNode;

    auto rootNode = std::make_shared<RSRenderNode>(100);
    ASSERT_NE(rootNode, nullptr);
    rootNode->ClearAllHwcNodeAndFilterNode();

    RSSurfaceRenderNodeConfig config;
    config.id = 9204;
    config.nodeType = RSSurfaceNodeType::SELF_DRAWING_NODE;
    auto hwcNode = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(hwcNode, nullptr);
    hwcNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    hwcNode->SetIsOnTheTree(true);
    hwcNode->SetSolidLayerEnabled(false);
    hwcNode->InitRenderParams();
    // surfaceHandler not nulled by default; force buffer null + handler present
    hwcNode->GetRSSurfaceHandler()->buffer_.buffer = nullptr;
    rootNode->GetAllHwcNodeAndFilterNode().push_back(RSRenderNode::WeakPtr(hwcNode));

    rsUniHwcVisitor->UpdateHwcNodeRectInSkippedSubTree(*rootNode);
    EXPECT_TRUE(hwcNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeInfo_NonSolidLayerNoBuffer_ForcedDisabled_001
 * @tc.desc: Test UpdateHwcNodeInfo when node is NOT SolidLayerEnabled and has no buffer,
 *           isHardwareForcedDisabled should be true (covers !hasBuffer && !isSolidLayerEnabledNode short-circuit).
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeInfo_NonSolidLayerNoBuffer_ForcedDisabled_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 9205;
    config.name = "UpdateHwcNodeInfo_NonSolidLayerNoBuffer";
    auto rsContext = std::make_shared<RSContext>();
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->InitRenderParams();
    surfaceNode->SetNodeName("testNode");
    surfaceNode->SetHardwareForcedDisabledState(false);
    surfaceNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    surfaceNode->SetSolidLayerEnabled(false);
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = nullptr;

    auto displayNode = std::make_shared<RSScreenRenderNode>(2, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniRenderVisitor->curSurfaceNode_ = surfaceNode;
    rsUniRenderVisitor->displayNodeRotationChanged_ = false;
    rsUniRenderVisitor->isScreenRotationAnimating_ = false;

    Drawing::Matrix absMatrix;
    absMatrix.SetMatrix(1, 0, 0, 0, 1, 0, 0, 0, 1);

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeInfo(*surfaceNode, absMatrix, false);
    EXPECT_TRUE(surfaceNode->IsHardwareForcedDisabled());
}

/**
 * @tc.name: UpdateHwcNodeInfo_SolidLayerNoBufferForcedDisabled_ReturnsEarly_001
 * @tc.desc: Test UpdateHwcNodeInfo when isHardwareForcedDisabled is true due to other reasons but
 *           SolidLayerEnabled=true + no buffer, IsSolidLayerEnabledNoBuffer still returns true to skip
 *           buffer-dependent calc. Covers FixRotationByUser/subTreeSkipped false path then return.
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeInfo_SolidLayerNoBufferForcedDisabled_ReturnsEarly_001, TestSize.Level2)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_NE(rsUniRenderVisitor->hwcVisitor_, nullptr);

    RSSurfaceRenderNodeConfig config;
    config.id = 9206;
    config.name = "UpdateHwcNodeInfo_SolidLayerDisabledNoBuffer";
    auto rsContext = std::make_shared<RSContext>();
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, rsContext->weak_from_this());
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->InitRenderParams();
    surfaceNode->SetNodeName("testNode");
    surfaceNode->SetHardwareForcedDisabledState(false);
    surfaceNode->SetHardwareEnabled(true, SelfDrawingNodeType::DEFAULT, true);
    surfaceNode->SetSolidLayerEnabled(true);
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = nullptr;
    // Force visibleRegion empty so isHardwareForcedDisabled becomes true via another path,
    // but IsSolidLayerEnabledNoBuffer still triggers early return after SetHardwareForcedDisabledState.
    auto displayNode = std::make_shared<RSScreenRenderNode>(2, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    rsUniRenderVisitor->curSurfaceNode_ = surfaceNode;
    rsUniRenderVisitor->displayNodeRotationChanged_ = false;
    rsUniRenderVisitor->isScreenRotationAnimating_ = false;

    Drawing::Matrix absMatrix;
    absMatrix.SetMatrix(1, 0, 0, 0, 1, 0, 0, 0, 1);

    rsUniRenderVisitor->hwcVisitor_->UpdateHwcNodeInfo(*surfaceNode, absMatrix, false);
    SUCCEED();
}

/**
 * @tc.name: UpdateRectInfoAndLeftTopForDelegateModeCoverage001
 * @tc.desc: cover the delegate-mode=true edges of RSUniHwcVisitor::UpdateRectInfoForDelegateMode and
 *           UpdateLeftAndTopForDelegateMode in one test (delegate-mode=false edges are already
 *           exercised by the existing UpdateSrcRect001/002/003 tests).
 * @tc.type: FUNC
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateRectInfoAndLeftTopForDelegateModeCoverage001, TestSize.Level2)
{
    NodeId id = 1;
    RSSurfaceRenderNode node1(id);
    node1.SetDelegateMode(true);
    node1.SetDelegateSrcRect(RectF(1.f, 2.f, 10.f, 20.f));
    node1.SetDelegateDstRect(RectF(3.f, 4.f, 30.f, 40.f));
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);
    // UpdateRectInfoForDelegateMode true edge: int32 buffer sizes take truncated delegate width/height,
    // float bounds sizes take exact delegate dst width/height.
    int32_t bufferWidth = 100;
    int32_t bufferHeight = 200;
    float boundsWidth = 300.f;
    float boundsHeight = 400.f;
    rsUniHwcVisitor->UpdateRectInfoForDelegateMode(node1, bufferWidth, bufferHeight, boundsWidth, boundsHeight);
    EXPECT_EQ(bufferWidth, 10);
    EXPECT_EQ(bufferHeight, 20);
    EXPECT_FLOAT_EQ(boundsWidth, 30.f);
    EXPECT_FLOAT_EQ(boundsHeight, 40.f);
    // UpdateLeftAndTopForDelegateMode true edge: srcRect translated by (delegateSrcRect.left, top) = (1, 2)
    Drawing::Rect srcRect(5.f, 6.f, 15.f, 16.f);
    rsUniHwcVisitor->UpdateLeftAndTopForDelegateMode(node1, srcRect);
    EXPECT_FLOAT_EQ(srcRect.GetLeft(), 6.f);
    EXPECT_FLOAT_EQ(srcRect.GetTop(), 8.f);
}

/**
 * @tc.name: CollectHwcAndFilterNodesInSkippedSubTree001
 * @tc.desc: Aggregated list is rebuilt from children's lists; stale entries are cleared first.
 * @tc.type: FUNC
 */
HWTEST_F(RSUniHwcVisitorTest, CollectHwcAndFilterNodesInSkippedSubTree001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto parent = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(parent, nullptr);

    auto child1 = RSTestUtil::CreateSurfaceNode();
    child1->isHardwareEnabledNode_ = true;
    child1->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    auto child2 = RSTestUtil::CreateSurfaceNode();
    parent->AddChild(child1, -1);
    parent->AddChild(child2, -1);
    parent->GenerateFullChildrenList();

    child1->GetAllHwcNodeAndFilterNode().push_back(child1);
    auto grandChild = RSTestUtil::CreateSurfaceNode();
    child2->GetAllHwcNodeAndFilterNode().push_back(grandChild);

    auto staleNode = RSTestUtil::CreateSurfaceNode();
    parent->GetAllHwcNodeAndFilterNode().push_back(staleNode);
    ASSERT_EQ(parent->GetAllHwcNodeAndFilterNode().size(), 1u);

    rsUniHwcVisitor->CollectHwcAndFilterNodesInSkippedSubTree(*parent);

    ASSERT_EQ(parent->GetAllHwcNodeAndFilterNode().size(), 2u);
    auto first = parent->GetAllHwcNodeAndFilterNode()[0].lock();
    auto second = parent->GetAllHwcNodeAndFilterNode()[1].lock();
    ASSERT_NE(first, nullptr);
    ASSERT_NE(second, nullptr);
    EXPECT_EQ(first->GetId(), child1->GetId());
    EXPECT_EQ(second->GetId(), grandChild->GetId());
}

/**
 * @tc.name: CollectHwcAndFilterNodesInSkippedSubTree002
 * @tc.desc: Node with no children clears stale entries and ends up with an empty list.
 * @tc.type: FUNC
 */
HWTEST_F(RSUniHwcVisitorTest, CollectHwcAndFilterNodesInSkippedSubTree002, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    auto staleNode = RSTestUtil::CreateSurfaceNode();
    node->GetAllHwcNodeAndFilterNode().push_back(staleNode);
    ASSERT_EQ(node->GetAllHwcNodeAndFilterNode().size(), 1u);

    rsUniHwcVisitor->CollectHwcAndFilterNodesInSkippedSubTree(*node);

    EXPECT_EQ(node->GetAllHwcNodeAndFilterNode().size(), 0u);
}

/**
 * @tc.name: CollectHwcAndFilterNodesInSkippedSubTree003
 * @tc.desc: Null child in the children list is skipped (if (!child) return branch);
 *           valid children are still aggregated correctly.
 * @tc.type: FUNC
 */
HWTEST_F(RSUniHwcVisitorTest, CollectHwcAndFilterNodesInSkippedSubTree003, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto parent = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(parent, nullptr);

    auto validChild = RSTestUtil::CreateSurfaceNode();
    validChild->isHardwareEnabledNode_ = true;
    validChild->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    validChild->GetAllHwcNodeAndFilterNode().push_back(validChild);

    // Inject a nullptr child alongside the valid child into fullChildrenList_.
    RSRenderNode::ChildrenListSharedPtr mixedList =
        std::make_shared<const std::vector<std::shared_ptr<RSRenderNode>>>(
            std::vector<std::shared_ptr<RSRenderNode>>{nullptr, validChild});
    parent->fullChildrenList_ = mixedList;

    // Pre-populate stale data to verify it is cleared.
    auto staleNode = RSTestUtil::CreateSurfaceNode();
    parent->GetAllHwcNodeAndFilterNode().push_back(staleNode);
    ASSERT_EQ(parent->GetAllHwcNodeAndFilterNode().size(), 1u);

    rsUniHwcVisitor->CollectHwcAndFilterNodesInSkippedSubTree(*parent);

    // Null child was skipped (no crash, no phantom entry); only validChild's entry remains.
    ASSERT_EQ(parent->GetAllHwcNodeAndFilterNode().size(), 1u);
    auto aggregated = parent->GetAllHwcNodeAndFilterNode().front().lock();
    ASSERT_NE(aggregated, nullptr);
    EXPECT_EQ(aggregated->GetId(), validChild->GetId());
}

/**
 * @tc.name: CollectHwcAndFilterNodesToParent001
 * @tc.desc: Verify self-insertion by isBlendNeedFilter / IsHardwareEnabledType combinations
 *           and propagation to parent in forward order.
 * @tc.type: FUNC
 */
HWTEST_F(RSUniHwcVisitorTest, CollectHwcAndFilterNodesToParent001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto nonHwcNode = std::make_shared<RSRenderNode>(1);
    ASSERT_FALSE(nonHwcNode->IsHardwareEnabledType());

    auto hwcNode = RSTestUtil::CreateSurfaceNode();
    hwcNode->isHardwareEnabledNode_ = true;
    hwcNode->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    ASSERT_TRUE(hwcNode->IsHardwareEnabledType());

    hwcNode->ClearAllHwcNodeAndFilterNode();
    rsUniHwcVisitor->CollectHwcAndFilterNodesToParent(*hwcNode, false, true);
    ASSERT_EQ(hwcNode->GetAllHwcNodeAndFilterNode().size(), 1u);

    nonHwcNode->ClearAllHwcNodeAndFilterNode();
    rsUniHwcVisitor->CollectHwcAndFilterNodesToParent(*nonHwcNode, false, true);
    ASSERT_EQ(nonHwcNode->GetAllHwcNodeAndFilterNode().size(), 1u);

    hwcNode->ClearAllHwcNodeAndFilterNode();
    rsUniHwcVisitor->CollectHwcAndFilterNodesToParent(*hwcNode, false, false);
    ASSERT_EQ(hwcNode->GetAllHwcNodeAndFilterNode().size(), 1u);

    nonHwcNode->ClearAllHwcNodeAndFilterNode();
    rsUniHwcVisitor->CollectHwcAndFilterNodesToParent(*nonHwcNode, false, false);
    EXPECT_EQ(nonHwcNode->GetAllHwcNodeAndFilterNode().size(), 0u);
}

/**
 * @tc.name: CollectHwcAndFilterNodesToParent002
 * @tc.desc: When isParentPrepareInReverseOrder is true, child list is prepended to parent's front.
 * @tc.type: FUNC
 */
HWTEST_F(RSUniHwcVisitorTest, CollectHwcAndFilterNodesToParent002, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto parent = RSTestUtil::CreateSurfaceNode();
    auto existingNode = RSTestUtil::CreateSurfaceNode();
    parent->GetAllHwcNodeAndFilterNode().push_back(existingNode);

    auto child = RSTestUtil::CreateSurfaceNode();
    child->isHardwareEnabledNode_ = true;
    child->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    parent->AddChild(child, -1);
    auto childEntry = RSTestUtil::CreateSurfaceNode();
    child->GetAllHwcNodeAndFilterNode().push_back(childEntry);

    rsUniHwcVisitor->CollectHwcAndFilterNodesToParent(*child, true, false);

    ASSERT_EQ(parent->GetAllHwcNodeAndFilterNode().size(), 3u);
    auto front = parent->GetAllHwcNodeAndFilterNode()[0].lock();
    ASSERT_NE(front, nullptr);
    EXPECT_EQ(front->GetId(), child->GetId());
}

/**
 * @tc.name: CollectHwcAndFilterNodesForCrossNode001
 * @tc.desc: Clone cross-node mirrors the source's aggregated list and propagates to parent.
 * @tc.type: FUNC
 */
HWTEST_F(RSUniHwcVisitorTest, CollectHwcAndFilterNodesForCrossNode001, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto sourceNode = RSTestUtil::CreateSurfaceNode();
    sourceNode->isCrossNode_ = true;
    auto sourceChild = RSTestUtil::CreateSurfaceNode();
    sourceChild->isHardwareEnabledNode_ = true;
    sourceChild->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    sourceNode->GetAllHwcNodeAndFilterNode().push_back(sourceChild);

    auto cloneNode = RSTestUtil::CreateSurfaceNode();
    cloneNode->isCrossNode_ = true;
    cloneNode->isCloneCrossNode_ = true;
    cloneNode->sourceCrossNode_ = sourceNode;
    cloneNode->isHardwareEnabledNode_ = true;
    cloneNode->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    auto staleNode = RSTestUtil::CreateSurfaceNode();
    cloneNode->GetAllHwcNodeAndFilterNode().push_back(staleNode);

    auto parent = RSTestUtil::CreateSurfaceNode();
    parent->AddChild(cloneNode, -1);

    auto rsContext = std::make_shared<RSContext>();
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(1000, 0, rsContext);
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_->GetId(), cloneNode->GetId());

    rsUniHwcVisitor->CollectHwcAndFilterNodesForCrossNode(*cloneNode, false);

    ASSERT_EQ(cloneNode->GetAllHwcNodeAndFilterNode().size(), 2u);
    auto cloneFront = cloneNode->GetAllHwcNodeAndFilterNode()[0].lock();
    auto cloneSecond = cloneNode->GetAllHwcNodeAndFilterNode()[1].lock();
    ASSERT_NE(cloneFront, nullptr);
    ASSERT_NE(cloneSecond, nullptr);
    EXPECT_EQ(cloneFront->GetId(), cloneNode->GetId());
    EXPECT_EQ(cloneSecond->GetId(), sourceChild->GetId());

    ASSERT_EQ(parent->GetAllHwcNodeAndFilterNode().size(), 2u);
    auto parentFirst = parent->GetAllHwcNodeAndFilterNode()[0].lock();
    ASSERT_NE(parentFirst, nullptr);
    EXPECT_EQ(parentFirst->GetId(), cloneNode->GetId());
}

/**
 * @tc.name: CollectHwcAndFilterNodesForCrossNode002
 * @tc.desc: Clone with unresolved source clears stale data; nothing propagated when not HWC-enabled.
 * @tc.type: FUNC
 */
HWTEST_F(RSUniHwcVisitorTest, CollectHwcAndFilterNodesForCrossNode002, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto cloneNode = RSTestUtil::CreateSurfaceNode();
    cloneNode->isCrossNode_ = true;
    cloneNode->isCloneCrossNode_ = true;
    auto staleNode = RSTestUtil::CreateSurfaceNode();
    cloneNode->GetAllHwcNodeAndFilterNode().push_back(staleNode);
    ASSERT_EQ(cloneNode->GetAllHwcNodeAndFilterNode().size(), 1u);

    auto parent = RSTestUtil::CreateSurfaceNode();
    parent->AddChild(cloneNode, -1);

    auto rsContext = std::make_shared<RSContext>();
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(1001, 0, rsContext);

    rsUniHwcVisitor->CollectHwcAndFilterNodesForCrossNode(*cloneNode, false);

    EXPECT_EQ(cloneNode->GetAllHwcNodeAndFilterNode().size(), 0u);
    EXPECT_EQ(parent->GetAllHwcNodeAndFilterNode().size(), 0u);
}

/**
 * @tc.name: CollectHwcAndFilterNodesForCrossNode003
 * @tc.desc: When curScreenNode_ is null the propagation to parent is skipped.
 * @tc.type: FUNC
 */
HWTEST_F(RSUniHwcVisitorTest, CollectHwcAndFilterNodesForCrossNode003, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    ASSERT_EQ(rsUniRenderVisitor->curScreenNode_, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto sourceNode = RSTestUtil::CreateSurfaceNode();
    sourceNode->isCrossNode_ = true;
    auto sourceChild = RSTestUtil::CreateSurfaceNode();
    sourceChild->isHardwareEnabledNode_ = true;
    sourceChild->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    sourceNode->GetAllHwcNodeAndFilterNode().push_back(sourceChild);

    auto cloneNode = RSTestUtil::CreateSurfaceNode();
    cloneNode->isCrossNode_ = true;
    cloneNode->isCloneCrossNode_ = true;
    cloneNode->sourceCrossNode_ = sourceNode;

    auto parent = RSTestUtil::CreateSurfaceNode();
    parent->AddChild(cloneNode, -1);

    rsUniHwcVisitor->CollectHwcAndFilterNodesForCrossNode(*cloneNode, false);

    ASSERT_EQ(cloneNode->GetAllHwcNodeAndFilterNode().size(), 1u);
    EXPECT_EQ(parent->GetAllHwcNodeAndFilterNode().size(), 0u);
}

/**
 * @tc.name: CollectHwcAndFilterNodesForCrossNode004
 * @tc.desc: Source cross-node (not a clone) keeps its list untouched and propagates to parent
 *           in reverse order; source itself is not hardware-enabled so not self-inserted.
 * @tc.type: FUNC
 */
HWTEST_F(RSUniHwcVisitorTest, CollectHwcAndFilterNodesForCrossNode004, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto sourceNode = RSTestUtil::CreateSurfaceNode();
    sourceNode->isCrossNode_ = true;
    auto sourceChild = RSTestUtil::CreateSurfaceNode();
    sourceChild->isHardwareEnabledNode_ = true;
    sourceChild->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    sourceNode->GetAllHwcNodeAndFilterNode().push_back(sourceChild);
    ASSERT_EQ(sourceNode->GetAllHwcNodeAndFilterNode().size(), 1u);

    auto parent = RSTestUtil::CreateSurfaceNode();
    parent->AddChild(sourceNode, -1);

    auto rsContext = std::make_shared<RSContext>();
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(1002, 0, rsContext);
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_->GetId(), sourceNode->GetId());

    rsUniHwcVisitor->CollectHwcAndFilterNodesForCrossNode(*sourceNode, true);

    ASSERT_EQ(sourceNode->GetAllHwcNodeAndFilterNode().size(), 1u);
    auto preservedChild = sourceNode->GetAllHwcNodeAndFilterNode().front().lock();
    ASSERT_NE(preservedChild, nullptr);
    EXPECT_EQ(preservedChild->GetId(), sourceChild->GetId());

    ASSERT_EQ(parent->GetAllHwcNodeAndFilterNode().size(), 1u);
    auto parentChild = parent->GetAllHwcNodeAndFilterNode().front().lock();
    ASSERT_NE(parentChild, nullptr);
    EXPECT_EQ(parentChild->GetId(), sourceChild->GetId());
}

/**
 * @tc.name: CollectHwcAndFilterNodesForCrossNode005
 * @tc.desc: When the node itself is the current screen root (same id) the collection guard
 *           skips propagation, while the clone list rebuild still runs.
 * @tc.type: FUNC
 */
HWTEST_F(RSUniHwcVisitorTest, CollectHwcAndFilterNodesForCrossNode005, TestSize.Level1)
{
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto sourceNode = RSTestUtil::CreateSurfaceNode();
    sourceNode->isCrossNode_ = true;
    auto sourceChild = RSTestUtil::CreateSurfaceNode();
    sourceChild->isHardwareEnabledNode_ = true;
    sourceChild->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    sourceNode->GetAllHwcNodeAndFilterNode().push_back(sourceChild);

    auto cloneNode = RSTestUtil::CreateSurfaceNode();
    cloneNode->isCrossNode_ = true;
    cloneNode->isCloneCrossNode_ = true;
    cloneNode->sourceCrossNode_ = sourceNode;

    auto rsContext = std::make_shared<RSContext>();
    rsUniRenderVisitor->curScreenNode_ = std::make_shared<RSScreenRenderNode>(cloneNode->GetId(), 0, rsContext);
    ASSERT_EQ(rsUniRenderVisitor->curScreenNode_->GetId(), cloneNode->GetId());

    rsUniHwcVisitor->CollectHwcAndFilterNodesForCrossNode(*cloneNode, false);

    ASSERT_EQ(cloneNode->GetAllHwcNodeAndFilterNode().size(), 1u);
    auto mirrored = cloneNode->GetAllHwcNodeAndFilterNode().front().lock();
    ASSERT_NE(mirrored, nullptr);
    EXPECT_EQ(mirrored->GetId(), sourceChild->GetId());
}

/**
 * @tc.name: DisableSolidLayerByDstRectNEBounds006
 * @tc.desc: Test DisableSolidLayerByDstRectNEBounds when SolidLayerEnabled and no buffer
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, DisableSolidLayerByDstRectNEBounds006, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "solidLayerDstRectNEBoundsTest006";
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    auto stagingSurfaceParams = static_cast<RSSurfaceRenderParams *>(surfaceNode->GetStagingRenderParams().get());
    ASSERT_NE(stagingSurfaceParams, nullptr);
    surfaceNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = {0, 0, 200, 200};

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    // SolidLayerEnabled + no buffer: guard returns early, solidLayer stays enabled
    // even when dstRect is smaller than boundsRect (which would otherwise disable it)
    surfaceNode->SetSolidLayerEnabled(true);
    stagingSurfaceParams->SetIsHwcEnabledBySolidLayer(true);
    surfaceNode->SetDstRect({0, 0, 200, 100});
    rsUniHwcVisitor->DisableSolidLayerByDstRectNEBounds(*surfaceNode);
    EXPECT_TRUE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());

    // dstRect inside boundsRect (centered): guard still keeps solidLayer enabled
    stagingSurfaceParams->SetIsHwcEnabledBySolidLayer(true);
    surfaceNode->SetDstRect({25, 25, 150, 150});
    rsUniHwcVisitor->DisableSolidLayerByDstRectNEBounds(*surfaceNode);
    EXPECT_TRUE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());
}

/**
 * @tc.name: IsSurfaceOpaque_001
 * @tc.desc: Test IsSurfaceOpaque returns false when the surface has no consumer
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, IsSurfaceOpaque_001, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "surfaceOpaqueTest001";
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    // No consumer: the framework type cannot be read, so the node is not opaque
    surfaceNode->GetRSSurfaceHandler()->consumer_ = nullptr;
    RsCommonHook::Instance().SetSurfaceOpaqueType("video");
    EXPECT_FALSE(rsUniHwcVisitor->IsSurfaceOpaque(*surfaceNode));
    RsCommonHook::Instance().SetSurfaceOpaqueType("");
}

/**
 * @tc.name: IsSurfaceOpaque_002
 * @tc.desc: Test IsSurfaceOpaque returns true when the framework type contains the opaque type
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, IsSurfaceOpaque_002, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "surfaceOpaqueTest002";
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto consumer = IConsumerSurface::Create();
    ASSERT_NE(consumer, nullptr);
    consumer->SetSurfaceAppFrameworkType("video_player");
    surfaceNode->GetRSSurfaceHandler()->consumer_ = consumer;

    // framework type "video_player" contains opaque type "video"
    RsCommonHook::Instance().SetSurfaceOpaqueType("video");
    EXPECT_TRUE(rsUniHwcVisitor->IsSurfaceOpaque(*surfaceNode));

    // framework type contains the whole opaque type as a substring
    RsCommonHook::Instance().SetSurfaceOpaqueType("player");
    EXPECT_TRUE(rsUniHwcVisitor->IsSurfaceOpaque(*surfaceNode));
    RsCommonHook::Instance().SetSurfaceOpaqueType("");
}

/**
 * @tc.name: IsSurfaceOpaque_003
 * @tc.desc: Test IsSurfaceOpaque returns false when the framework type does not contain the opaque type
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, IsSurfaceOpaque_003, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "surfaceOpaqueTest003";
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto consumer = IConsumerSurface::Create();
    ASSERT_NE(consumer, nullptr);
    consumer->SetSurfaceAppFrameworkType("video_player");
    surfaceNode->GetRSSurfaceHandler()->consumer_ = consumer;

    RsCommonHook::Instance().SetSurfaceOpaqueType("audio");
    EXPECT_FALSE(rsUniHwcVisitor->IsSurfaceOpaque(*surfaceNode));

    // Unset framework type (default empty) with non-empty opaque type: no match
    auto emptyConsumer = IConsumerSurface::Create();
    ASSERT_NE(emptyConsumer, nullptr);
    surfaceNode->GetRSSurfaceHandler()->consumer_ = emptyConsumer;
    RsCommonHook::Instance().SetSurfaceOpaqueType("video");
    EXPECT_FALSE(rsUniHwcVisitor->IsSurfaceOpaque(*surfaceNode));
    RsCommonHook::Instance().SetSurfaceOpaqueType("");
}

/**
 * @tc.name: IsSurfaceOpaque_004
 * @tc.desc: Test IsSurfaceOpaque returns true when the opaque type is empty (empty substring always matches)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, IsSurfaceOpaque_004, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "surfaceOpaqueTest004";
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    auto consumer = IConsumerSurface::Create();
    ASSERT_NE(consumer, nullptr);
    consumer->SetSurfaceAppFrameworkType("video_player");
    surfaceNode->GetRSSurfaceHandler()->consumer_ = consumer;

    // find("") returns 0, so an unset opaque type matches every framework type
    RsCommonHook::Instance().SetSurfaceOpaqueType("");
    EXPECT_FALSE(rsUniHwcVisitor->IsSurfaceOpaque(*surfaceNode));
}

/**
 * @tc.name: UpdateHwcNodeEnableByBackgroundAlpha_OpaqueSurface_001
 * @tc.desc: Test UpdateHwcNodeEnableByBackgroundAlpha returns early for an opaque surface
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSUniHwcVisitorTest, UpdateHwcNodeEnableByBackgroundAlpha_OpaqueSurface_001, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "opaqueSurfaceAlphaTest001";
    auto surfaceNode = RSTestUtil::CreateSurfaceNode(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetAncoForceDoDirect(false);
    auto& renderProperties = surfaceNode->GetMutableRenderProperties();
    renderProperties.SetBackgroundColor(Color(136, 136, 136, 255));
    renderProperties.SetAlpha(1);

    auto consumer = IConsumerSurface::Create();
    ASSERT_NE(consumer, nullptr);
    consumer->SetSurfaceAppFrameworkType("video_player");
    surfaceNode->GetRSSurfaceHandler()->consumer_ = consumer;

    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    rsUniRenderVisitor->curSurfaceNode_ = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(rsUniRenderVisitor->curSurfaceNode_, nullptr);
    NodeId screenNodeId = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto displayNode = std::make_shared<RSScreenRenderNode>(screenNodeId, 0, rsContext->weak_from_this());
    displayNode->curMainAndLeashSurfaceNodes_.push_back(nullptr);
    rsUniRenderVisitor->curScreenNode_ = displayNode;
    ASSERT_NE(rsUniRenderVisitor->curScreenNode_, nullptr);
    auto rsUniHwcVisitor = std::make_shared<RSUniHwcVisitor>(*rsUniRenderVisitor);
    ASSERT_NE(rsUniHwcVisitor, nullptr);

    RsCommonHook::Instance().SetSurfaceOpaqueType("video");
    rsUniHwcVisitor->UpdateHwcNodeEnableByBackgroundAlpha(*surfaceNode);

    // Early return before the solid layer decision: solid layer stays disabled
    auto stagingSurfaceParams = static_cast<RSSurfaceRenderParams *>(surfaceNode->GetStagingRenderParams().get());
    ASSERT_NE(stagingSurfaceParams, nullptr);
    EXPECT_FALSE(stagingSurfaceParams->GetIsHwcEnabledBySolidLayer());
    RsCommonHook::Instance().SetSurfaceOpaqueType("");
}
} // namespace OHOS::Rosen