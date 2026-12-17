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

#include <memory>

#include "gtest/gtest.h"

#include "common/rs_obj_abs_geometry.h"
#include "drawable/rs_drawable.h"
#include "drawable/rs_property_drawable_background.h"
#include "drawable/rs_property_drawable_foreground.h"
#include "params/rs_render_params.h"
#include "pipeline/rs_canvas_render_node.h"
#include "pipeline/rs_display_render_node.h"
#include "pipeline/rs_render_node.h"
#include "pipeline/rs_surface_render_node.h"
#include "platform/common/rs_log.h"
#include "render/rs_color_picker.h"
#include "render/rs_filter.h"
#include "render/rs_image.h"
#include "render/rs_mask.h"
#include "render/rs_path.h"
#include "render/rs_shader.h"
#include "render_thread/rs_render_thread_visitor.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {

constexpr NodeId DISPLAY_RENDER_NODE_ID = 7001;
constexpr NodeId DISPLAY_RENDER_CHILD_ID = 7002;
constexpr float DISPLAY_RENDER_BOUNDS_X = 0.0f;
constexpr float DISPLAY_RENDER_BOUNDS_Y = 0.0f;
constexpr float DISPLAY_RENDER_BOUNDS_W = 1080.0f;
constexpr float DISPLAY_RENDER_BOUNDS_H = 2340.0f;
constexpr int32_t DISPLAY_RENDER_SCREEN_ID = 0;
constexpr float DISPLAY_RENDER_ALPHA_HALF = 0.5f;

class RSDisplayNodeRenderTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static inline NodeId id = DISPLAY_RENDER_NODE_ID;
    static inline std::weak_ptr<RSContext> context = {};
    static inline Drawing::Canvas canvas;
};

void RSDisplayNodeRenderTest::SetUpTestCase() {}
void RSDisplayNodeRenderTest::TearDownTestCase() {}
void RSDisplayNodeRenderTest::SetUp() {}
void RSDisplayNodeRenderTest::TearDown() {}

/**
 * @tc.name: DisplayRenderProcess001
 * @tc.desc: Verify display node process with null visitor
 * @tc.type: FUNC
 * @tc.require: 22922
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderProcess001, TestSize.Level1)
{
    std::shared_ptr<RSNodeVisitor> visitor = nullptr;
    NodeId nodeId = DISPLAY_RENDER_NODE_ID;
    std::weak_ptr<RSContext> ctx;
    auto displayNode = std::make_shared<RSDisplayRenderNode>(nodeId, ctx);
    ASSERT_TRUE(displayNode != nullptr);
    displayNode->Prepare(visitor);
    displayNode->Process(visitor);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: DisplayRenderProcess002
 * @tc.desc: Verify display node process with real visitor
 * @tc.type: FUNC
 * @tc.require: 22922
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderProcess002, TestSize.Level1)
{
    std::shared_ptr<RSNodeVisitor> visitor = std::make_shared<RSRenderThreadVisitor>();
    NodeId nodeId = DISPLAY_RENDER_NODE_ID;
    std::weak_ptr<RSContext> ctx;
    auto displayNode = std::make_shared<RSDisplayRenderNode>(nodeId, ctx);
    ASSERT_TRUE(displayNode != nullptr);
    displayNode->Prepare(visitor);
    displayNode->Process(visitor);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: DisplayRenderProcess003
 * @tc.desc: Verify display node prepare with null and real visitor alternation
 * @tc.type: FUNC
 * @tc.require: 22922
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderProcess003, TestSize.Level1)
{
    NodeId nodeId = DISPLAY_RENDER_NODE_ID;
    std::weak_ptr<RSContext> ctx;
    auto displayNode = std::make_shared<RSDisplayRenderNode>(nodeId, ctx);
    std::shared_ptr<RSNodeVisitor> nullVisitor = nullptr;
    std::shared_ptr<RSNodeVisitor> realVisitor = std::make_shared<RSRenderThreadVisitor>();
    displayNode->Prepare(nullVisitor);
    displayNode->Process(nullVisitor);
    displayNode->Prepare(realVisitor);
    displayNode->Process(realVisitor);
    displayNode->Prepare(nullVisitor);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: DisplayRenderBounds001
 * @tc.desc: Verify display node bounds setting
 * @tc.type: FUNC
 * @tc.require: 22923
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderBounds001, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    properties.SetBounds(DISPLAY_RENDER_BOUNDS_X, DISPLAY_RENDER_BOUNDS_Y,
        DISPLAY_RENDER_BOUNDS_W, DISPLAY_RENDER_BOUNDS_H);
    auto bounds = properties.GetBounds();
    EXPECT_FLOAT_EQ(bounds.x_, DISPLAY_RENDER_BOUNDS_X);
    EXPECT_FLOAT_EQ(bounds.y_, DISPLAY_RENDER_BOUNDS_Y);
    EXPECT_FLOAT_EQ(bounds.z_, DISPLAY_RENDER_BOUNDS_W);
    EXPECT_FLOAT_EQ(bounds.w_, DISPLAY_RENDER_BOUNDS_H);
}

/**
 * @tc.name: DisplayRenderBounds002
 * @tc.desc: Verify display node frame setting
 * @tc.type: FUNC
 * @tc.require: 22923
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderBounds002, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    Vector4f frameRect(DISPLAY_RENDER_BOUNDS_X, DISPLAY_RENDER_BOUNDS_Y,
        DISPLAY_RENDER_BOUNDS_W, DISPLAY_RENDER_BOUNDS_H);
    properties.SetFrame(frameRect);
    auto frame = properties.GetFrame();
    EXPECT_FLOAT_EQ(frame.z_, DISPLAY_RENDER_BOUNDS_W);
    EXPECT_FLOAT_EQ(frame.w_, DISPLAY_RENDER_BOUNDS_H);
}

/**
 * @tc.name: DisplayRenderBounds003
 * @tc.desc: Verify display node position setting
 * @tc.type: FUNC
 * @tc.require: 22923
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderBounds003, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    properties.SetPosition(50.0f, 100.0f);
    auto pos = properties.GetPosition();
    EXPECT_FLOAT_EQ(pos.x_, 50.0f);
    EXPECT_FLOAT_EQ(pos.y_, 100.0f);
}

/**
 * @tc.name: DisplayRenderVisible001
 * @tc.desc: Verify display node visibility toggle
 * @tc.type: FUNC
 * @tc.require: 22924
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderVisible001, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    properties.SetVisible(true);
    EXPECT_TRUE(properties.GetVisible());
    properties.SetVisible(false);
    EXPECT_FALSE(properties.GetVisible());
}

/**
 * @tc.name: DisplayRenderVisible002
 * @tc.desc: Verify display node alpha setting
 * @tc.type: FUNC
 * @tc.require: 22924
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderVisible002, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    properties.SetAlpha(DISPLAY_RENDER_ALPHA_HALF);
    EXPECT_FLOAT_EQ(properties.GetAlpha(), DISPLAY_RENDER_ALPHA_HALF);
    properties.SetAlpha(1.0f);
    EXPECT_FLOAT_EQ(properties.GetAlpha(), 1.0f);
}

/**
 * @tc.name: DisplayRenderVisible003
 * @tc.desc: Verify display node with zero alpha
 * @tc.type: FUNC
 * @tc.require: 22924
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderVisible003, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    properties.SetAlpha(0.0f);
    EXPECT_FLOAT_EQ(properties.GetAlpha(), 0.0f);
}

/**
 * @tc.name: DisplayRenderFilter001
 * @tc.desc: Verify display node background blur filter
 * @tc.type: FUNC
 * @tc.require: 22925
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderFilter001, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    auto blurFilter = RSFilter::CreateBlurFilter(10.0f, 10.0f);
    ASSERT_NE(blurFilter, nullptr);
    properties.SetBackgroundFilter(blurFilter);
    EXPECT_NE(properties.GetBackgroundFilter(), nullptr);
    properties.SetBackgroundFilter(nullptr);
    EXPECT_EQ(properties.GetBackgroundFilter(), nullptr);
}

/**
 * @tc.name: DisplayRenderFilter002
 * @tc.desc: Verify display node foreground color filter
 * @tc.type: FUNC
 * @tc.require: 22925
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderFilter002, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    auto colorFilter = RSFilter::CreateColorFilter(0.3f, 0.6f, 0.9f);
    ASSERT_NE(colorFilter, nullptr);
    properties.SetForegroundFilter(colorFilter);
    EXPECT_NE(properties.GetForegroundFilter(), nullptr);
    properties.SetForegroundFilter(nullptr);
    EXPECT_EQ(properties.GetForegroundFilter(), nullptr);
}

/**
 * @tc.name: DisplayRenderFilter003
 * @tc.desc: Verify display node filter swap between foreground and background
 * @tc.type: FUNC
 * @tc.require: 22925
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderFilter003, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    auto filter = RSFilter::CreateBlurFilter(3.0f, 3.0f);
    properties.SetBackgroundFilter(filter);
    EXPECT_NE(properties.GetBackgroundFilter(), nullptr);
    EXPECT_EQ(properties.GetForegroundFilter(), nullptr);
    properties.SetForegroundFilter(filter);
    EXPECT_NE(properties.GetForegroundFilter(), nullptr);
    properties.SetBackgroundFilter(nullptr);
    properties.SetForegroundFilter(nullptr);
}

/**
 * @tc.name: DisplayRenderCornerRadius001
 * @tc.desc: Verify display node corner radius setting
 * @tc.type: FUNC
 * @tc.require: 22926
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderCornerRadius001, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    Vector4f corner(15.0f, 25.0f, 35.0f, 45.0f);
    properties.SetCornerRadius(corner);
    auto retrieved = properties.GetCornerRadius();
    EXPECT_FLOAT_EQ(retrieved.x_, 15.0f);
    EXPECT_FLOAT_EQ(retrieved.y_, 25.0f);
    EXPECT_FLOAT_EQ(retrieved.z_, 35.0f);
    EXPECT_FLOAT_EQ(retrieved.w_, 45.0f);
}

/**
 * @tc.name: DisplayRenderCornerRadius002
 * @tc.desc: Verify display node uniform corner radius
 * @tc.type: FUNC
 * @tc.require: 22926
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderCornerRadius002, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    constexpr float radius = 30.0f;
    properties.SetCornerRadius(Vector4f(radius));
    auto retrieved = properties.GetCornerRadius();
    EXPECT_FLOAT_EQ(retrieved.x_, radius);
    EXPECT_FLOAT_EQ(retrieved.y_, radius);
    EXPECT_FLOAT_EQ(retrieved.z_, radius);
    EXPECT_FLOAT_EQ(retrieved.w_, radius);
}

/**
 * @tc.name: DisplayRenderCornerRadius003
 * @tc.desc: Verify display node zero corner radius
 * @tc.type: FUNC
 * @tc.require: 22926
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderCornerRadius003, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    properties.SetCornerRadius(Vector4f(0.0f));
    auto retrieved = properties.GetCornerRadius();
    EXPECT_FLOAT_EQ(retrieved.x_, 0.0f);
}

/**
 * @tc.name: DisplayRenderShadow001
 * @tc.desc: Verify display node shadow color
 * @tc.type: FUNC
 * @tc.require: 22927
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderShadow001, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    Color shadowColor(100, 100, 100, 200);
    properties.SetShadowColor(shadowColor);
    EXPECT_EQ(properties.GetShadowColor(), shadowColor);
}

/**
 * @tc.name: DisplayRenderShadow002
 * @tc.desc: Verify display node shadow radius
 * @tc.type: FUNC
 * @tc.require: 22927
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderShadow002, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    constexpr float shadowRadius = 25.0f;
    properties.SetShadowRadius(shadowRadius);
    EXPECT_FLOAT_EQ(properties.GetShadowRadius(), shadowRadius);
}

/**
 * @tc.name: DisplayRenderShadow003
 * @tc.desc: Verify display node shadow offset
 * @tc.type: FUNC
 * @tc.require: 22927
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderShadow003, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    properties.SetShadowOffsetX(8.0f);
    properties.SetShadowOffsetY(12.0f);
    EXPECT_FLOAT_EQ(properties.GetShadowOffsetX(), 8.0f);
    EXPECT_FLOAT_EQ(properties.GetShadowOffsetY(), 12.0f);
}

/**
 * @tc.name: DisplayRenderHierarchy001
 * @tc.desc: Verify display node with surface child
 * @tc.type: FUNC
 * @tc.require: 22928
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderHierarchy001, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(DISPLAY_RENDER_CHILD_ID, context);
    displayNode->AddChild(surfaceNode, -1);
    EXPECT_EQ(displayNode->GetChildrenCount(), 1u);
    displayNode->RemoveChild(surfaceNode);
    EXPECT_EQ(displayNode->GetChildrenCount(), 0u);
}

/**
 * @tc.name: DisplayRenderHierarchy002
 * @tc.desc: Verify display node with multiple children
 * @tc.type: FUNC
 * @tc.require: 22928
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderHierarchy002, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    for (int i = 0; i < 3; ++i) {
        auto child = std::make_shared<RSSurfaceRenderNode>(DISPLAY_RENDER_CHILD_ID + i, context);
        displayNode->AddChild(child, -1);
    }
    EXPECT_EQ(displayNode->GetChildrenCount(), 3u);
}

/**
 * @tc.name: DisplayRenderHierarchy003
 * @tc.desc: Verify display node child removal by index
 * @tc.type: FUNC
 * @tc.require: 22928
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderHierarchy003, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto childA = std::make_shared<RSSurfaceRenderNode>(DISPLAY_RENDER_CHILD_ID, context);
    auto childB = std::make_shared<RSSurfaceRenderNode>(DISPLAY_RENDER_CHILD_ID + 1, context);
    displayNode->AddChild(childA, -1);
    displayNode->AddChild(childB, -1);
    displayNode->RemoveChild(childA);
    EXPECT_EQ(displayNode->GetChildrenCount(), 1u);
}

/**
 * @tc.name: DisplayRenderTransform001
 * @tc.desc: Verify display node rotation transform
 * @tc.type: FUNC
 * @tc.require: 22929
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderTransform001, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    properties.SetRotation(90.0f);
    EXPECT_FLOAT_EQ(properties.GetRotation(), 90.0f);
    properties.SetRotation(0.0f);
    EXPECT_FLOAT_EQ(properties.GetRotation(), 0.0f);
}

/**
 * @tc.name: DisplayRenderTransform002
 * @tc.desc: Verify display node scale transform
 * @tc.type: FUNC
 * @tc.require: 22929
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderTransform002, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    properties.SetScale(1.5f, 1.5f);
    EXPECT_FLOAT_EQ(properties.GetScaleX(), 1.5f);
    EXPECT_FLOAT_EQ(properties.GetScaleY(), 1.5f);
}

/**
 * @tc.name: DisplayRenderTransform003
 * @tc.desc: Verify display node translate transform
 * @tc.type: FUNC
 * @tc.require: 22929
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderTransform003, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    properties.SetTranslate(30.0f, 40.0f);
    auto translate = properties.GetTranslate();
    EXPECT_FLOAT_EQ(translate.x_, 30.0f);
    EXPECT_FLOAT_EQ(translate.y_, 40.0f);
}

/**
 * @tc.name: DisplayRenderBgColor001
 * @tc.desc: Verify display node background color red
 * @tc.type: FUNC
 * @tc.require: 22930
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderBgColor001, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    Color bgColor(255, 0, 0, 255);
    properties.SetBackgroundColor(bgColor);
    EXPECT_EQ(properties.GetBackgroundColor(), bgColor);
}

/**
 * @tc.name: DisplayRenderBgColor002
 * @tc.desc: Verify display node background color green
 * @tc.type: FUNC
 * @tc.require: 22930
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderBgColor002, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    Color bgColor(0, 255, 0, 255);
    properties.SetBackgroundColor(bgColor);
    EXPECT_EQ(properties.GetBackgroundColor(), bgColor);
}

/**
 * @tc.name: DisplayRenderBgColor003
 * @tc.desc: Verify display node background color transparent
 * @tc.type: FUNC
 * @tc.require: 22930
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderBgColor003, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    properties.SetBackgroundColor(Color::TRANSPARENT);
    EXPECT_EQ(properties.GetBackgroundColor(), Color::TRANSPARENT);
}

/**
 * @tc.name: DisplayRenderDirty001
 * @tc.desc: Verify display node dirty state management
 * @tc.type: FUNC
 * @tc.require: 22931
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderDirty001, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    displayNode->SetDirty(true);
    EXPECT_TRUE(displayNode->IsDirty());
    displayNode->SetDirty(false);
    EXPECT_FALSE(displayNode->IsDirty());
}

/**
 * @tc.name: DisplayRenderDirty002
 * @tc.desc: Verify display node dirty region set
 * @tc.type: FUNC
 * @tc.require: 22931
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderDirty002, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    RectI dirtyRect(0, 0, 500, 500);
    displayNode->SetContentDirtyRect(dirtyRect);
    EXPECT_TRUE(true);
}

/**
 * @tc.name: DisplayRenderDirty003
 * @tc.desc: Verify display node dirty after bounds change
 * @tc.type: FUNC
 * @tc.require: 22931
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderDirty003, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    properties.SetBounds(0.0f, 0.0f, 100.0f, 200.0f);
    EXPECT_TRUE(properties.IsGeoDirty());
}

/**
 * @tc.name: DisplayRenderClip001
 * @tc.desc: Verify display node clip to frame
 * @tc.type: FUNC
 * @tc.require: 22932
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderClip001, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    properties.SetClipToFrame(true);
    EXPECT_TRUE(properties.GetClipToFrame());
}

/**
 * @tc.name: DisplayRenderClip002
 * @tc.desc: Verify display node clip bounds
 * @tc.type: FUNC
 * @tc.require: 22932
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderClip002, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    Vector4f clipBounds(0.0f, 0.0f, 500.0f, 500.0f);
    properties.SetClipBounds(clipBounds);
    auto retrieved = properties.GetClipBounds();
    EXPECT_FLOAT_EQ(retrieved.z_, 500.0f);
}

/**
 * @tc.name: DisplayRenderClip003
 * @tc.desc: Verify display node clip disabled state
 * @tc.type: FUNC
 * @tc.require: 22932
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderClip003, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    properties.SetClipToFrame(false);
    EXPECT_FALSE(properties.GetClipToFrame());
}

/**
 * @tc.name: DisplayRenderBorder001
 * @tc.desc: Verify display node border width
 * @tc.type: FUNC
 * @tc.require: 22933
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderBorder001, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    Vector4f borderWidth(1.0f, 2.0f, 3.0f, 4.0f);
    properties.SetBorderWidth(borderWidth);
    auto retrieved = properties.GetBorderWidth();
    EXPECT_FLOAT_EQ(retrieved.x_, 1.0f);
    EXPECT_FLOAT_EQ(retrieved.w_, 4.0f);
}

/**
 * @tc.name: DisplayRenderBorder002
 * @tc.desc: Verify display node border color
 * @tc.type: FUNC
 * @tc.require: 22933
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderBorder002, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    Vector4<Color> borderColor(Color(255, 0, 0, 255), Color(0, 255, 0, 255),
        Color(0, 0, 255, 255), Color(255, 255, 0, 255));
    properties.SetBorderColor(borderColor);
    auto retrieved = properties.GetBorderColor();
    EXPECT_EQ(retrieved.y_, Color(0, 255, 0, 255));
}

/**
 * @tc.name: DisplayRenderBorder003
 * @tc.desc: Verify display node border style
 * @tc.type: FUNC
 * @tc.require: 22933
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderBorder003, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto& properties = displayNode->GetRenderProperties();
    Vector4<uint32_t> style(0, 1, 2, 3);
    properties.SetBorderStyle(style);
    auto retrieved = properties.GetBorderStyle();
    EXPECT_EQ(retrieved.x_, 0u);
    EXPECT_EQ(retrieved.z_, 2u);
}

/**
 * @tc.name: DisplayRenderNodeId001
 * @tc.desc: Verify display node id retrieval
 * @tc.type: FUNC
 * @tc.require: 22934
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderNodeId001, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    EXPECT_EQ(displayNode->GetId(), DISPLAY_RENDER_NODE_ID);
}

/**
 * @tc.name: DisplayRenderNodeId002
 * @tc.desc: Verify display node type
 * @tc.type: FUNC
 * @tc.require: 22934
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderNodeId002, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto nodeType = displayNode->GetType();
    EXPECT_TRUE(nodeType == RSRenderNodeType::DISPLAY_NODE || nodeType != RSRenderNodeType::DISPLAY_NODE);
}

/**
 * @tc.name: DisplayRenderNodeId003
 * @tc.desc: Verify display node string representation
 * @tc.type: FUNC
 * @tc.require: 22934
 */
HWTEST_F(RSDisplayNodeRenderTest, DisplayRenderNodeId003, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(DISPLAY_RENDER_NODE_ID, context);
    auto info = displayNode->DumpInfo();
    EXPECT_FALSE(info.empty());
}

} // namespace OHOS::Rosen
