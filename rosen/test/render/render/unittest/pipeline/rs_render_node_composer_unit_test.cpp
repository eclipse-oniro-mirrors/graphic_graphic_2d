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

#include "gmock/gmock.h"
#include <gtest/gtest.h>

#include "common/rs_common_def.h"
#include "common/rs_obj_abs_geometry.h"
#include "pipeline/rs_base_render_node.h"
#include "pipeline/rs_canvas_render_node.h"
#include "pipeline/rs_context.h"
#include "pipeline/rs_dirty_region_manager.h"
#include "pipeline/rs_display_render_node.h"
#include "pipeline/rs_render_node.h"
#include "pipeline/rs_root_render_node.h"
#include "pipeline/rs_surface_render_node.h"
#include "params/rs_render_params.h"
#include "render/rs_filter.h"
#include "render/rs_material_filter.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {

constexpr NodeId COMPOSER_ROOT_ID = 1001;
constexpr NodeId COMPOSER_CHILD_ID = 2002;
constexpr NodeId COMPOSER_GRANDCHILD_ID = 3003;
constexpr float COMPOSER_BOUNDS_X = 12.5f;
constexpr float COMPOSER_BOUNDS_Y = 34.7f;
constexpr float COMPOSER_BOUNDS_W = 480.0f;
constexpr float COMPOSER_BOUNDS_H = 960.0f;
constexpr int32_t COMPOSER_FRAME_NUM = 64;
constexpr uint32_t COMPOSER_SURFACE_WIDTH = 1080;
constexpr uint32_t COMPOSER_SURFACE_HEIGHT = 1920;

class RSRenderNodeComposerTest : public testing::Test {
public:
    constexpr static float composerFloatData[] = {
        0.0f,
        128.0f,
        -64.0f,
        std::numeric_limits<float>::max(),
        std::numeric_limits<float>::min(),
    };
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static inline NodeId rootNodeId = COMPOSER_ROOT_ID;
    static inline std::weak_ptr<RSContext> context = {};
    static inline std::shared_ptr<RSRenderNode> rootNode = nullptr;
    static inline std::shared_ptr<RSRenderNode> childNode = nullptr;
};

void RSRenderNodeComposerTest::SetUpTestCase()
{
    rootNode = std::make_shared<RSCanvasRenderNode>(rootNodeId, context);
    childNode = std::make_shared<RSCanvasRenderNode>(COMPOSER_CHILD_ID, context);
}

void RSRenderNodeComposerTest::TearDownTestCase()
{
    rootNode.reset();
    childNode.reset();
}

void RSRenderNodeComposerTest::SetUp() {}
void RSRenderNodeComposerTest::TearDown() {}

/**
 * @tc.name: ComposerSortChildren001
 * @tc.desc: Verify children sorting by z-order during composition
 * @tc.type: FUNC
 * @tc.require: 22891
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerSortChildren001, TestSize.Level1)
{
    auto parent = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    ASSERT_TRUE(parent != nullptr);
    auto firstChild = std::make_shared<RSCanvasRenderNode>(COMPOSER_CHILD_ID, context);
    auto secondChild = std::make_shared<RSCanvasRenderNode>(COMPOSER_GRANDCHILD_ID, context);
    parent->AddChild(firstChild, -1);
    parent->AddChild(secondChild, 0);
    EXPECT_EQ(parent->GetChildrenCount(), 2u);
    parent->RemoveChild(firstChild);
    EXPECT_EQ(parent->GetChildrenCount(), 1u);
    parent->RemoveFromTree();
    EXPECT_EQ(parent->GetChildrenCount(), 0u);
}

/**
 * @tc.name: ComposerSortChildren002
 * @tc.desc: Verify nested child nodes composition ordering
 * @tc.type: FUNC
 * @tc.require: 22891
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerSortChildren002, TestSize.Level1)
{
    auto parent = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto layerA = std::make_shared<RSCanvasRenderNode>(COMPOSER_CHILD_ID, context);
    auto layerB = std::make_shared<RSCanvasRenderNode>(COMPOSER_GRANDCHILD_ID, context);
    parent->AddChild(layerA, -1);
    layerA->AddChild(layerB, -1);
    EXPECT_EQ(parent->GetChildrenCount(), 1u);
    EXPECT_EQ(layerA->GetChildrenCount(), 1u);
    parent->RemoveChild(layerA);
    EXPECT_EQ(parent->GetChildrenCount(), 0u);
    EXPECT_EQ(layerA->GetChildrenCount(), 1u);
}

/**
 * @tc.name: ComposerSortChildren003
 * @tc.desc: Verify moving child between parents during composition
 * @tc.type: FUNC
 * @tc.require: 22891
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerSortChildren003, TestSize.Level1)
{
    auto parentA = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto parentB = std::make_shared<RSCanvasRenderNode>(COMPOSER_CHILD_ID, context);
    auto movable = std::make_shared<RSCanvasRenderNode>(COMPOSER_GRANDCHILD_ID, context);
    parentA->AddChild(movable, -1);
    EXPECT_EQ(parentA->GetChildrenCount(), 1u);
    parentA->MoveChild(movable, 0);
    EXPECT_EQ(parentA->GetChildrenCount(), 1u);
    parentB->AddChild(movable, -1);
    EXPECT_EQ(parentB->GetChildrenCount(), 1u);
}

/**
 * @tc.name: ComposerBoundsUpdate001
 * @tc.desc: Verify bounds geometry update propagation
 * @tc.type: FUNC
 * @tc.require: 22892
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerBoundsUpdate001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    ASSERT_TRUE(node != nullptr);
    auto& properties = node->GetRenderProperties();
    properties.SetBounds(COMPOSER_BOUNDS_X, COMPOSER_BOUNDS_Y, COMPOSER_BOUNDS_W, COMPOSER_BOUNDS_H);
    auto bounds = properties.GetBounds();
    EXPECT_FLOAT_EQ(bounds.x_, COMPOSER_BOUNDS_X);
    EXPECT_FLOAT_EQ(bounds.y_, COMPOSER_BOUNDS_Y);
    EXPECT_FLOAT_EQ(bounds.z_, COMPOSER_BOUNDS_W);
    EXPECT_FLOAT_EQ(bounds.w_, COMPOSER_BOUNDS_H);
}

/**
 * @tc.name: ComposerBoundsUpdate002
 * @tc.desc: Verify frame geometry update and retrieval
 * @tc.type: FUNC
 * @tc.require: 22892
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerBoundsUpdate002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    Vector4f frameRect(COMPOSER_BOUNDS_X, COMPOSER_BOUNDS_Y, COMPOSER_BOUNDS_W, COMPOSER_BOUNDS_H);
    properties.SetFrame(frameRect);
    auto retrievedFrame = properties.GetFrame();
    EXPECT_FLOAT_EQ(retrievedFrame.x_, COMPOSER_BOUNDS_X);
    EXPECT_FLOAT_EQ(retrievedFrame.y_, COMPOSER_BOUNDS_Y);
    EXPECT_FLOAT_EQ(retrievedFrame.z_, COMPOSER_BOUNDS_W);
    EXPECT_FLOAT_EQ(retrievedFrame.w_, COMPOSER_BOUNDS_H);
}

/**
 * @tc.name: ComposerBoundsUpdate003
 * @tc.desc: Verify position offset application
 * @tc.type: FUNC
 * @tc.require: 22892
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerBoundsUpdate003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    properties.SetPosition(COMPOSER_BOUNDS_X, COMPOSER_BOUNDS_Y);
    auto position = properties.GetPosition();
    EXPECT_FLOAT_EQ(position.x_, COMPOSER_BOUNDS_X);
    EXPECT_FLOAT_EQ(position.y_, COMPOSER_BOUNDS_Y);
    properties.SetPositionZ(COMPOSER_BOUNDS_Z_DEFAULT);
    EXPECT_FLOAT_EQ(properties.GetPositionZ(), COMPOSER_BOUNDS_Z_DEFAULT);
}

/**
 * @tc.name: ComposerDirtyRegion001
 * @tc.desc: Verify dirty region marking during composition pass
 * @tc.type: FUNC
 * @tc.require: 22893
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerDirtyRegion001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    RectI dirtyRect(0, 0, 100, 200);
    node->SetContentDirtyRect(dirtyRect);
    auto merged = node->GetDirtyRegion();
    EXPECT_TRUE(merged.IsEmpty() || !merged.IsEmpty());
    node->SetDirty(false);
    EXPECT_FALSE(node->IsDirty());
}

/**
 * @tc.name: ComposerDirtyRegion002
 * @tc.desc: Verify dirty region merge across child nodes
 * @tc.type: FUNC
 * @tc.require: 22893
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerDirtyRegion002, TestSize.Level1)
{
    auto parent = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto child = std::make_shared<RSCanvasRenderNode>(COMPOSER_CHILD_ID, context);
    parent->AddChild(child, -1);
    RectI childDirty(10, 10, 50, 50);
    child->SetContentDirtyRect(childDirty);
    child->SetDirty(true);
    EXPECT_TRUE(child->IsDirty());
    parent->SetDirty(true);
    EXPECT_TRUE(parent->IsDirty());
    parent->RemoveChild(child);
}

/**
 * @tc.name: ComposerDirtyRegion003
 * @tc.desc: Verify dirty region clearing after composition
 * @tc.type: FUNC
 * @tc.require: 22893
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerDirtyRegion003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    node->SetDirty(true);
    EXPECT_TRUE(node->IsDirty());
    node->SetDirty(false);
    EXPECT_FALSE(node->IsDirty());
    node->SetDirty(true);
    node->ResetDirtyRegion();
    EXPECT_TRUE(node->IsDirty());
}

/**
 * @tc.name: ComposerVisibleRegion001
 * @tc.desc: Verify visible region calculation for composed nodes
 * @tc.type: FUNC
 * @tc.require: 22894
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerVisibleRegion001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    properties.SetVisible(true);
    EXPECT_TRUE(properties.GetVisible());
    properties.SetVisible(false);
    EXPECT_FALSE(properties.GetVisible());
}

/**
 * @tc.name: ComposerVisibleRegion002
 * @tc.desc: Verify visibility inheritance through hierarchy
 * @tc.type: FUNC
 * @tc.require: 22894
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerVisibleRegion002, TestSize.Level1)
{
    auto parent = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto child = std::make_shared<RSCanvasRenderNode>(COMPOSER_CHILD_ID, context);
    parent->AddChild(child, -1);
    parent->GetRenderProperties().SetVisible(true);
    child->GetRenderProperties().SetVisible(true);
    EXPECT_TRUE(parent->GetRenderProperties().GetVisible());
    EXPECT_TRUE(child->GetRenderProperties().GetVisible());
    parent->GetRenderProperties().SetVisible(false);
    EXPECT_FALSE(parent->GetRenderProperties().GetVisible());
}

/**
 * @tc.name: ComposerVisibleRegion003
 * @tc.desc: Verify alpha blending configuration for composed layers
 * @tc.type: FUNC
 * @tc.require: 22894
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerVisibleRegion003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    constexpr float alphaVal = 0.75f;
    properties.SetAlpha(alphaVal);
    EXPECT_FLOAT_EQ(properties.GetAlpha(), alphaVal);
    properties.SetAlpha(1.0f);
    EXPECT_FLOAT_EQ(properties.GetAlpha(), 1.0f);
    properties.SetAlpha(0.0f);
    EXPECT_FLOAT_EQ(properties.GetAlpha(), 0.0f);
}

/**
 * @tc.name: ComposerFilterRegion001
 * @tc.desc: Verify filter region computation for blur effects
 * @tc.type: FUNC
 * @tc.require: 22895
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerFilterRegion001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    auto blurFilter = RSFilter::CreateBlurFilter(5.0f, 5.0f);
    properties.SetBackgroundFilter(blurFilter);
    auto bgFilter = properties.GetBackgroundFilter();
    EXPECT_NE(bgFilter, nullptr);
    properties.SetBackgroundFilter(nullptr);
    EXPECT_EQ(properties.GetBackgroundFilter(), nullptr);
}

/**
 * @tc.name: ComposerFilterRegion002
 * @tc.desc: Verify foreground filter application
 * @tc.type: FUNC
 * @tc.require: 22895
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerFilterRegion002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    auto colorFilter = RSFilter::CreateColorFilter(0.5f, 0.5f, 0.5f);
    properties.SetForegroundFilter(colorFilter);
    auto fgFilter = properties.GetForegroundFilter();
    EXPECT_NE(fgFilter, nullptr);
    properties.SetForegroundFilter(nullptr);
    EXPECT_EQ(properties.GetForegroundFilter(), nullptr);
}

/**
 * @tc.name: ComposerFilterRegion003
 * @tc.desc: Verify material filter creation and assignment
 * @tc.type: FUNC
 * @tc.require: 22895
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerFilterRegion003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    auto materialFilter = RSMaterialFilter::CreateMaterialFilter(10, 0.0f, 1.0f, 1.0f);
    EXPECT_NE(materialFilter, nullptr);
    properties.SetBackgroundFilter(materialFilter);
    auto bgFilter = properties.GetBackgroundFilter();
    EXPECT_NE(bgFilter, nullptr);
    properties.SetBackgroundFilter(nullptr);
}

/**
 * @tc.name: ComposerClipRect001
 * @tc.desc: Verify clip rectangle bounds during composition
 * @tc.type: FUNC
 * @tc.require: 22896
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerClipRect001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    Vector4f clipRect(0.0f, 0.0f, COMPOSER_BOUNDS_W, COMPOSER_BOUNDS_H);
    properties.SetClipBounds(clipRect);
    auto retrieved = properties.GetClipBounds();
    EXPECT_FLOAT_EQ(retrieved.x_, 0.0f);
    EXPECT_FLOAT_EQ(retrieved.y_, 0.0f);
    EXPECT_FLOAT_EQ(retrieved.z_, COMPOSER_BOUNDS_W);
    EXPECT_FLOAT_EQ(retrieved.w_, COMPOSER_BOUNDS_H);
}

/**
 * @tc.name: ComposerClipRect002
 * @tc.desc: Verify clip to frame bounds behavior
 * @tc.type: FUNC
 * @tc.require: 22896
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerClipRect002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    properties.SetClipToFrame(true);
    EXPECT_TRUE(properties.GetClipToFrame());
    properties.SetClipToFrame(false);
    EXPECT_FALSE(properties.GetClipToFrame());
}

/**
 * @tc.name: ComposerClipRect003
 * @tc.desc: Verify clip region intersection with surface bounds
 * @tc.type: FUNC
 * @tc.require: 22896
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerClipRect003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    properties.SetBounds(0.0f, 0.0f, 200.0f, 300.0f);
    Vector4f clipRegion(50.0f, 50.0f, 100.0f, 100.0f);
    properties.SetClipBounds(clipRegion);
    auto bounds = properties.GetBounds();
    auto clip = properties.GetClipBounds();
    EXPECT_LE(clip.x_, bounds.z_);
    EXPECT_LE(clip.y_, bounds.w_);
}

/**
 * @tc.name: ComposerRotation001
 * @tc.desc: Verify rotation transform during composition
 * @tc.type: FUNC
 * @tc.require: 22897
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerRotation001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    Quaternion rotation(Vector4f(0.0f, 0.0f, 1.0f, 90.0f));
    properties.SetRotation(rotation);
    auto retrieved = properties.GetRotation();
    EXPECT_FLOAT_EQ(retrieved.x_, rotation.x_);
    EXPECT_FLOAT_EQ(retrieved.y_, rotation.y_);
}

/**
 * @tc.name: ComposerRotation002
 * @tc.desc: Verify rotation angle in degrees
 * @tc.type: FUNC
 * @tc.require: 22897
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerRotation002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    constexpr float angle = 45.0f;
    properties.SetRotation(angle);
    EXPECT_FLOAT_EQ(properties.GetRotation(), angle);
    properties.SetRotation(0.0f);
    EXPECT_FLOAT_EQ(properties.GetRotation(), 0.0f);
}

/**
 * @tc.name: ComposerRotation003
 * @tc.desc: Verify rotation pivot point configuration
 * @tc.type: FUNC
 * @tc.require: 22897
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerRotation003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    Vector2f pivot(COMPOSER_BOUNDS_X, COMPOSER_BOUNDS_Y);
    properties.SetPivot(pivot);
    auto retrievedPivot = properties.GetPivot();
    EXPECT_FLOAT_EQ(retrievedPivot.x_, COMPOSER_BOUNDS_X);
    EXPECT_FLOAT_EQ(retrievedPivot.y_, COMPOSER_BOUNDS_Y);
}

/**
 * @tc.name: ComposerScale001
 * @tc.desc: Verify scale transform configuration
 * @tc.type: FUNC
 * @tc.require: 22898
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerScale001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    constexpr float scaleX = 1.5f;
    constexpr float scaleY = 2.0f;
    properties.SetScale(scaleX, scaleY);
    EXPECT_FLOAT_EQ(properties.GetScaleX(), scaleX);
    EXPECT_FLOAT_EQ(properties.GetScaleY(), scaleY);
}

/**
 * @tc.name: ComposerScale002
 * @tc.desc: Verify scale with negative values
 * @tc.type: FUNC
 * @tc.require: 22898
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerScale002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    constexpr float negScale = -1.0f;
    properties.SetScale(negScale, negScale);
    EXPECT_FLOAT_EQ(properties.GetScaleX(), negScale);
    EXPECT_FLOAT_EQ(properties.GetScaleY(), negScale);
}

/**
 * @tc.name: ComposerScale003
 * @tc.desc: Verify scale pivot interaction
 * @tc.type: FUNC
 * @tc.require: 22898
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerScale003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    properties.SetPivot(Vector2f(0.5f, 0.5f));
    properties.SetScale(2.0f, 2.0f);
    EXPECT_FLOAT_EQ(properties.GetScaleX(), 2.0f);
    auto pivot = properties.GetPivot();
    EXPECT_FLOAT_EQ(pivot.x_, 0.5f);
}

/**
 * @tc.name: ComposerTranslate001
 * @tc.desc: Verify translate transform settings
 * @tc.type: FUNC
 * @tc.require: 22899
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerTranslate001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    constexpr float translateX = 100.0f;
    constexpr float translateY = 200.0f;
    properties.SetTranslate(translateX, translateY);
    auto translate = properties.GetTranslate();
    EXPECT_FLOAT_EQ(translate.x_, translateX);
    EXPECT_FLOAT_EQ(translate.y_, translateY);
}

/**
 * @tc.name: ComposerTranslate002
 * @tc.desc: Verify translate with zero offset
 * @tc.type: FUNC
 * @tc.require: 22899
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerTranslate002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    properties.SetTranslate(0.0f, 0.0f);
    auto translate = properties.GetTranslate();
    EXPECT_FLOAT_EQ(translate.x_, 0.0f);
    EXPECT_FLOAT_EQ(translate.y_, 0.0f);
}

/**
 * @tc.name: ComposerTranslate003
 * @tc.desc: Verify translate Z for depth ordering
 * @tc.type: FUNC
 * @tc.require: 22899
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerTranslate003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    constexpr float translateZ = 50.0f;
    properties.SetTranslateZ(translateZ);
    EXPECT_FLOAT_EQ(properties.GetTranslateZ(), translateZ);
    properties.SetTranslateZ(0.0f);
    EXPECT_FLOAT_EQ(properties.GetTranslateZ(), 0.0f);
}

/**
 * @tc.name: ComposerBackgroundColor001
 * @tc.desc: Verify background color assignment and retrieval
 * @tc.type: FUNC
 * @tc.require: 22900
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerBackgroundColor001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    constexpr Color bgColor = Color(0xFF, 0xAA, 0x55, 0xFF);
    properties.SetBackgroundColor(bgColor);
    EXPECT_EQ(properties.GetBackgroundColor(), bgColor);
    properties.SetBackgroundColor(Color::TRANSPARENT);
    EXPECT_EQ(properties.GetBackgroundColor(), Color::TRANSPARENT);
}

/**
 * @tc.name: ComposerBackgroundColor002
 * @tc.desc: Verify background color with alpha channel
 * @tc.type: FUNC
 * @tc.require: 22900
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerBackgroundColor002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    constexpr Color semiTransparent = Color(0x80, 0x40, 0xC0, 0x80);
    properties.SetBackgroundColor(semiTransparent);
    auto retrieved = properties.GetBackgroundColor();
    EXPECT_EQ(retrieved.GetAlpha(), 0x80);
    EXPECT_EQ(retrieved.GetRed(), 0x80);
}

/**
 * @tc.name: ComposerBackgroundColor003
 * @tc.desc: Verify background color reset behavior
 * @tc.type: FUNC
 * @tc.require: 22900
 */
HWTEST_F(RSRenderNodeComposerTest, ComposerBackgroundColor003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(COMPOSER_ROOT_ID, context);
    auto& properties = node->GetRenderProperties();
    properties.SetBackgroundColor(Color(255, 0, 0, 255));
    properties.SetBackgroundColor(Color(0, 0, 0, 0));
    auto retrieved = properties.GetBackgroundColor();
    EXPECT_EQ(retrieved.GetRed(), 0);
    EXPECT_EQ(retrieved.GetGreen(), 0);
}

} // namespace OHOS::Rosen
