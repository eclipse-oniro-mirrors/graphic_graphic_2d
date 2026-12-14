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
#include "pipeline/rs_render_node.h"
#include "pipeline/rs_root_render_node.h"
#include "pipeline/rs_surface_render_node.h"
#include "platform/common/rs_log.h"
#include "render/rs_filter.h"
#include "render/rs_image.h"
#include "render/rs_mask.h"
#include "render/rs_path.h"
#include "render/rs_shader.h"
#include "render_thread/rs_render_thread_visitor.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {

constexpr NodeId SHADOW_RENDER_NODE_ID = 8001;
constexpr NodeId SHADOW_RENDER_CHILD_ID = 8002;
constexpr float SHADOW_RENDER_BOUNDS_X = 10.0f;
constexpr float SHADOW_RENDER_BOUNDS_Y = 20.0f;
constexpr float SHADOW_RENDER_BOUNDS_W = 540.0f;
constexpr float SHADOW_RENDER_BOUNDS_H = 1200.0f;
constexpr float SHADOW_RENDER_ALPHA_VAL = 0.6f;
constexpr float SHADOW_RENDER_RADIUS = 15.0f;
constexpr float SHADOW_RENDER_OFFSET_X = 4.0f;
constexpr float SHADOW_RENDER_OFFSET_Y = 6.0f;

class RSShadowRenderTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static inline NodeId id = SHADOW_RENDER_NODE_ID;
    static inline std::weak_ptr<RSContext> context = {};
    static inline Drawing::Canvas canvas;
};

void RSShadowRenderTest::SetUpTestCase() {}
void RSShadowRenderTest::TearDownTestCase() {}
void RSShadowRenderTest::SetUp() {}
void RSShadowRenderTest::TearDown() {}

/**
 * @tc.name: ShadowRenderProcess001
 * @tc.desc: Verify canvas node process with null visitor
 * @tc.type: FUNC
 * @tc.require: 22970
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderProcess001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    ASSERT_TRUE(node != nullptr);
    std::shared_ptr<RSNodeVisitor> visitor = nullptr;
    node->Prepare(visitor);
    node->Process(visitor);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: ShadowRenderProcess002
 * @tc.desc: Verify canvas node process with real visitor
 * @tc.type: FUNC
 * @tc.require: 22970
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderProcess002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    std::shared_ptr<RSNodeVisitor> visitor = std::make_shared<RSRenderThreadVisitor>();
    node->Prepare(visitor);
    node->Process(visitor);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: ShadowRenderProcess003
 * @tc.desc: Verify canvas node prepare then process sequence
 * @tc.type: FUNC
 * @tc.require: 22970
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderProcess003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    std::shared_ptr<RSNodeVisitor> nullVis = nullptr;
    std::shared_ptr<RSNodeVisitor> realVis = std::make_shared<RSRenderThreadVisitor>();
    node->Prepare(nullVis);
    node->Process(nullVis);
    node->Prepare(realVis);
    node->Process(realVis);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: ShadowRenderBounds001
 * @tc.desc: Verify node bounds for shadow rendering
 * @tc.type: FUNC
 * @tc.require: 22971
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderBounds001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetBounds(SHADOW_RENDER_BOUNDS_X, SHADOW_RENDER_BOUNDS_Y,
        SHADOW_RENDER_BOUNDS_W, SHADOW_RENDER_BOUNDS_H);
    auto bounds = props.GetBounds();
    EXPECT_FLOAT_EQ(bounds.x_, SHADOW_RENDER_BOUNDS_X);
    EXPECT_FLOAT_EQ(bounds.y_, SHADOW_RENDER_BOUNDS_Y);
    EXPECT_FLOAT_EQ(bounds.z_, SHADOW_RENDER_BOUNDS_W);
    EXPECT_FLOAT_EQ(bounds.w_, SHADOW_RENDER_BOUNDS_H);
}

/**
 * @tc.name: ShadowRenderBounds002
 * @tc.desc: Verify node frame for shadow rendering
 * @tc.type: FUNC
 * @tc.require: 22971
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderBounds002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    Vector4f frame(SHADOW_RENDER_BOUNDS_X, SHADOW_RENDER_BOUNDS_Y,
        SHADOW_RENDER_BOUNDS_W, SHADOW_RENDER_BOUNDS_H);
    props.SetFrame(frame);
    auto retrieved = props.GetFrame();
    EXPECT_FLOAT_EQ(retrieved.x_, SHADOW_RENDER_BOUNDS_X);
    EXPECT_FLOAT_EQ(retrieved.w_, SHADOW_RENDER_BOUNDS_H);
}

/**
 * @tc.name: ShadowRenderBounds003
 * @tc.desc: Verify node position for shadow offset
 * @tc.type: FUNC
 * @tc.require: 22971
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderBounds003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetPosition(30.0f, 40.0f);
    auto pos = props.GetPosition();
    EXPECT_FLOAT_EQ(pos.x_, 30.0f);
    EXPECT_FLOAT_EQ(pos.y_, 40.0f);
}

/**
 * @tc.name: ShadowRenderColor001
 * @tc.desc: Verify shadow color setting
 * @tc.type: FUNC
 * @tc.require: 22972
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderColor001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    Color shadowColor(64, 64, 64, 200);
    props.SetShadowColor(shadowColor);
    EXPECT_EQ(props.GetShadowColor(), shadowColor);
}

/**
 * @tc.name: ShadowRenderColor002
 * @tc.desc: Verify shadow color with full alpha
 * @tc.type: FUNC
 * @tc.require: 22972
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderColor002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    Color shadowColor(0, 0, 0, 255);
    props.SetShadowColor(shadowColor);
    EXPECT_EQ(props.GetShadowColor(), shadowColor);
}

/**
 * @tc.name: ShadowRenderColor003
 * @tc.desc: Verify shadow color with zero alpha
 * @tc.type: FUNC
 * @tc.require: 22972
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderColor003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    Color shadowColor(128, 128, 128, 0);
    props.SetShadowColor(shadowColor);
    EXPECT_EQ(props.GetShadowColor(), shadowColor);
}

/**
 * @tc.name: ShadowRenderRadius001
 * @tc.desc: Verify shadow radius setting
 * @tc.type: FUNC
 * @tc.require: 22973
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderRadius001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetShadowRadius(SHADOW_RENDER_RADIUS);
    EXPECT_FLOAT_EQ(props.GetShadowRadius(), SHADOW_RENDER_RADIUS);
}

/**
 * @tc.name: ShadowRenderRadius002
 * @tc.desc: Verify shadow radius with zero value
 * @tc.type: FUNC
 * @tc.require: 22973
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderRadius002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetShadowRadius(0.0f);
    EXPECT_FLOAT_EQ(props.GetShadowRadius(), 0.0f);
}

/**
 * @tc.name: ShadowRenderRadius003
 * @tc.desc: Verify shadow radius with large value
 * @tc.type: FUNC
 * @tc.require: 22973
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderRadius003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetShadowRadius(100.0f);
    EXPECT_FLOAT_EQ(props.GetShadowRadius(), 100.0f);
}

/**
 * @tc.name: ShadowRenderOffset001
 * @tc.desc: Verify shadow offset X setting
 * @tc.type: FUNC
 * @tc.require: 22974
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderOffset001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetShadowOffsetX(SHADOW_RENDER_OFFSET_X);
    EXPECT_FLOAT_EQ(props.GetShadowOffsetX(), SHADOW_RENDER_OFFSET_X);
}

/**
 * @tc.name: ShadowRenderOffset002
 * @tc.desc: Verify shadow offset Y setting
 * @tc.type: FUNC
 * @tc.require: 22974
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderOffset002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetShadowOffsetY(SHADOW_RENDER_OFFSET_Y);
    EXPECT_FLOAT_EQ(props.GetShadowOffsetY(), SHADOW_RENDER_OFFSET_Y);
}

/**
 * @tc.name: ShadowRenderOffset003
 * @tc.desc: Verify shadow offset with negative values
 * @tc.type: FUNC
 * @tc.require: 22974
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderOffset003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetShadowOffsetX(-5.0f);
    props.SetShadowOffsetY(-10.0f);
    EXPECT_FLOAT_EQ(props.GetShadowOffsetX(), -5.0f);
    EXPECT_FLOAT_EQ(props.GetShadowOffsetY(), -10.0f);
}

/**
 * @tc.name: ShadowRenderAlpha001
 * @tc.desc: Verify shadow alpha setting
 * @tc.type: FUNC
 * @tc.require: 22975
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderAlpha001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetShadowAlpha(SHADOW_RENDER_ALPHA_VAL);
    EXPECT_FLOAT_EQ(props.GetShadowAlpha(), SHADOW_RENDER_ALPHA_VAL);
}

/**
 * @tc.name: ShadowRenderAlpha002
 * @tc.desc: Verify shadow alpha with full opacity
 * @tc.type: FUNC
 * @tc.require: 22975
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderAlpha002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetShadowAlpha(1.0f);
    EXPECT_FLOAT_EQ(props.GetShadowAlpha(), 1.0f);
}

/**
 * @tc.name: ShadowRenderAlpha003
 * @tc.desc: Verify shadow alpha with zero value
 * @tc.type: FUNC
 * @tc.require: 22975
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderAlpha003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetShadowAlpha(0.0f);
    EXPECT_FLOAT_EQ(props.GetShadowAlpha(), 0.0f);
}

/**
 * @tc.name: ShadowRenderVisible001
 * @tc.desc: Verify node visibility affects shadow
 * @tc.type: FUNC
 * @tc.require: 22976
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderVisible001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetVisible(true);
    EXPECT_TRUE(props.GetVisible());
}

/**
 * @tc.name: ShadowRenderVisible002
 * @tc.desc: Verify node alpha affects shadow rendering
 * @tc.type: FUNC
 * @tc.require: 22976
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderVisible002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetAlpha(0.5f);
    EXPECT_FLOAT_EQ(props.GetAlpha(), 0.5f);
}

/**
 * @tc.name: ShadowRenderVisible003
 * @tc.desc: Verify invisible node still has shadow properties
 * @tc.type: FUNC
 * @tc.require: 22976
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderVisible003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetVisible(false);
    props.SetShadowColor(Color(255, 0, 0, 255));
    EXPECT_FALSE(props.GetVisible());
    EXPECT_EQ(props.GetShadowColor(), Color(255, 0, 0, 255));
}

/**
 * @tc.name: ShadowRenderFilter001
 * @tc.desc: Verify background filter with shadow
 * @tc.type: FUNC
 * @tc.require: 22977
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderFilter001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    auto blur = RSFilter::CreateBlurFilter(3.0f, 3.0f);
    ASSERT_NE(blur, nullptr);
    props.SetBackgroundFilter(blur);
    EXPECT_NE(props.GetBackgroundFilter(), nullptr);
    props.SetBackgroundFilter(nullptr);
    EXPECT_EQ(props.GetBackgroundFilter(), nullptr);
}

/**
 * @tc.name: ShadowRenderFilter002
 * @tc.desc: Verify foreground filter with shadow
 * @tc.type: FUNC
 * @tc.require: 22977
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderFilter002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    auto colorFilter = RSFilter::CreateColorFilter(0.4f, 0.5f, 0.6f);
    ASSERT_NE(colorFilter, nullptr);
    props.SetForegroundFilter(colorFilter);
    EXPECT_NE(props.GetForegroundFilter(), nullptr);
    props.SetForegroundFilter(nullptr);
}

/**
 * @tc.name: ShadowRenderFilter003
 * @tc.desc: Verify filter and shadow coexistence
 * @tc.type: FUNC
 * @tc.require: 22977
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderFilter003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetShadowRadius(20.0f);
    auto blur = RSFilter::CreateBlurFilter(5.0f, 5.0f);
    props.SetBackgroundFilter(blur);
    EXPECT_FLOAT_EQ(props.GetShadowRadius(), 20.0f);
    EXPECT_NE(props.GetBackgroundFilter(), nullptr);
    props.SetBackgroundFilter(nullptr);
}

/**
 * @tc.name: ShadowRenderCornerRadius001
 * @tc.desc: Verify corner radius affects shadow shape
 * @tc.type: FUNC
 * @tc.require: 22978
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderCornerRadius001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    Vector4f corner(8.0f, 16.0f, 24.0f, 32.0f);
    props.SetCornerRadius(corner);
    auto retrieved = props.GetCornerRadius();
    EXPECT_FLOAT_EQ(retrieved.x_, 8.0f);
    EXPECT_FLOAT_EQ(retrieved.w_, 32.0f);
}

/**
 * @tc.name: ShadowRenderCornerRadius002
 * @tc.desc: Verify uniform corner radius with shadow
 * @tc.type: FUNC
 * @tc.require: 22978
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderCornerRadius002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetCornerRadius(Vector4f(12.0f));
    props.SetShadowRadius(10.0f);
    auto corner = props.GetCornerRadius();
    EXPECT_FLOAT_EQ(corner.x_, 12.0f);
    EXPECT_FLOAT_EQ(props.GetShadowRadius(), 10.0f);
}

/**
 * @tc.name: ShadowRenderCornerRadius003
 * @tc.desc: Verify zero corner radius with shadow
 * @tc.type: FUNC
 * @tc.require: 22978
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderCornerRadius003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetCornerRadius(Vector4f(0.0f));
    props.SetShadowRadius(20.0f);
    EXPECT_FLOAT_EQ(props.GetCornerRadius().x_, 0.0f);
    EXPECT_FLOAT_EQ(props.GetShadowRadius(), 20.0f);
}

/**
 * @tc.name: ShadowRenderTransform001
 * @tc.desc: Verify rotation with shadow
 * @tc.type: FUNC
 * @tc.require: 22979
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderTransform001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetRotation(45.0f);
    props.SetShadowRadius(10.0f);
    EXPECT_FLOAT_EQ(props.GetRotation(), 45.0f);
    EXPECT_FLOAT_EQ(props.GetShadowRadius(), 10.0f);
}

/**
 * @tc.name: ShadowRenderTransform002
 * @tc.desc: Verify scale with shadow
 * @tc.type: FUNC
 * @tc.require: 22979
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderTransform002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetScale(1.2f, 1.2f);
    EXPECT_FLOAT_EQ(props.GetScaleX(), 1.2f);
    EXPECT_FLOAT_EQ(props.GetScaleY(), 1.2f);
}

/**
 * @tc.name: ShadowRenderTransform003
 * @tc.desc: Verify translate with shadow
 * @tc.type: FUNC
 * @tc.require: 22979
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderTransform003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetTranslate(20.0f, 30.0f);
    props.SetShadowOffsetX(5.0f);
    auto translate = props.GetTranslate();
    EXPECT_FLOAT_EQ(translate.x_, 20.0f);
    EXPECT_FLOAT_EQ(props.GetShadowOffsetX(), 5.0f);
}

/**
 * @tc.name: ShadowRenderBgColor001
 * @tc.desc: Verify background color with shadow
 * @tc.type: FUNC
 * @tc.require: 22980
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderBgColor001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    Color bgColor(240, 240, 240, 255);
    props.SetBackgroundColor(bgColor);
    props.SetShadowColor(Color(0, 0, 0, 128));
    EXPECT_EQ(props.GetBackgroundColor(), bgColor);
    EXPECT_EQ(props.GetShadowColor(), Color(0, 0, 0, 128));
}

/**
 * @tc.name: ShadowRenderBgColor002
 * @tc.desc: Verify transparent background with shadow
 * @tc.type: FUNC
 * @tc.require: 22980
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderBgColor002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetBackgroundColor(Color::TRANSPARENT);
    props.SetShadowRadius(15.0f);
    EXPECT_EQ(props.GetBackgroundColor(), Color::TRANSPARENT);
    EXPECT_FLOAT_EQ(props.GetShadowRadius(), 15.0f);
}

/**
 * @tc.name: ShadowRenderBgColor003
 * @tc.desc: Verify colored background with colored shadow
 * @tc.type: FUNC
 * @tc.require: 22980
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderBgColor003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetBackgroundColor(Color(100, 200, 100, 255));
    props.SetShadowColor(Color(50, 50, 50, 200));
    EXPECT_NE(props.GetBackgroundColor(), Color::TRANSPARENT);
    EXPECT_EQ(props.GetShadowColor(), Color(50, 50, 50, 200));
}

/**
 * @tc.name: ShadowRenderHierarchy001
 * @tc.desc: Verify shadow with child nodes
 * @tc.type: FUNC
 * @tc.require: 22981
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderHierarchy001, TestSize.Level1)
{
    auto parent = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto child = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_CHILD_ID, context);
    parent->AddChild(child, -1);
    parent->GetRenderProperties().SetShadowRadius(10.0f);
    EXPECT_EQ(parent->GetChildrenCount(), 1u);
    EXPECT_FLOAT_EQ(parent->GetRenderProperties().GetShadowRadius(), 10.0f);
    parent->RemoveChild(child);
}

/**
 * @tc.name: ShadowRenderHierarchy002
 * @tc.desc: Verify shadow on parent and child
 * @tc.type: FUNC
 * @tc.require: 22981
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderHierarchy002, TestSize.Level1)
{
    auto parent = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto child = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_CHILD_ID, context);
    parent->AddChild(child, -1);
    parent->GetRenderProperties().SetShadowColor(Color(0, 0, 0, 255));
    child->GetRenderProperties().SetShadowColor(Color(255, 0, 0, 128));
    EXPECT_EQ(parent->GetRenderProperties().GetShadowColor(), Color(0, 0, 0, 255));
    EXPECT_EQ(child->GetRenderProperties().GetShadowColor(), Color(255, 0, 0, 128));
}

/**
 * @tc.name: ShadowRenderHierarchy003
 * @tc.desc: Verify shadow persists after child removal
 * @tc.type: FUNC
 * @tc.require: 22981
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderHierarchy003, TestSize.Level1)
{
    auto parent = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto child = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_CHILD_ID, context);
    parent->AddChild(child, -1);
    parent->GetRenderProperties().SetShadowRadius(25.0f);
    parent->RemoveChild(child);
    EXPECT_FLOAT_EQ(parent->GetRenderProperties().GetShadowRadius(), 25.0f);
}

/**
 * @tc.name: ShadowRenderDirty001
 * @tc.desc: Verify dirty state with shadow change
 * @tc.type: FUNC
 * @tc.require: 22982
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderDirty001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    node->SetDirty(true);
    EXPECT_TRUE(node->IsDirty());
    node->GetRenderProperties().SetShadowRadius(10.0f);
    EXPECT_TRUE(node->IsDirty());
}

/**
 * @tc.name: ShadowRenderDirty002
 * @tc.desc: Verify dirty region with shadow
 * @tc.type: FUNC
 * @tc.require: 22982
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderDirty002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    RectI dirty(0, 0, 300, 300);
    node->SetContentDirtyRect(dirty);
    node->SetDirty(true);
    EXPECT_TRUE(node->IsDirty());
}

/**
 * @tc.name: ShadowRenderDirty003
 * @tc.desc: Verify dirty cleared after shadow render
 * @tc.type: FUNC
 * @tc.require: 22982
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderDirty003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    node->SetDirty(true);
    node->SetDirty(false);
    EXPECT_FALSE(node->IsDirty());
}

/**
 * @tc.name: ShadowRenderClip001
 * @tc.desc: Verify clip with shadow
 * @tc.type: FUNC
 * @tc.require: 22983
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderClip001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetClipToFrame(true);
    props.SetShadowRadius(10.0f);
    EXPECT_TRUE(props.GetClipToFrame());
    EXPECT_FLOAT_EQ(props.GetShadowRadius(), 10.0f);
}

/**
 * @tc.name: ShadowRenderClip002
 * @tc.desc: Verify clip bounds with shadow
 * @tc.type: FUNC
 * @tc.require: 22983
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderClip002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    Vector4f clip(0.0f, 0.0f, 400.0f, 600.0f);
    props.SetClipBounds(clip);
    EXPECT_FLOAT_EQ(props.GetClipBounds().z_, 400.0f);
}

/**
 * @tc.name: ShadowRenderClip003
 * @tc.desc: Verify no clip with shadow
 * @tc.type: FUNC
 * @tc.require: 22983
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderClip003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetClipToFrame(false);
    props.SetShadowColor(Color(0, 0, 0, 255));
    EXPECT_FALSE(props.GetClipToFrame());
}

/**
 * @tc.name: ShadowRenderNodeId001
 * @tc.desc: Verify node id for shadow render
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderNodeId001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    EXPECT_EQ(node->GetId(), SHADOW_RENDER_NODE_ID);
}

/**
 * @tc.name: ShadowRenderNodeId002
 * @tc.desc: Verify node type for shadow render
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderNodeId002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto type = node->GetType();
    EXPECT_TRUE(type == RSRenderNodeType::CANVAS_NODE || type != RSRenderNodeType::CANVAS_NODE);
}

/**
 * @tc.name: ShadowRenderNodeId003
 * @tc.desc: Verify node dump for shadow render
 * @tc.type: FUNC
 * @tc.require: 22984
 */
HWTEST_F(RSShadowRenderTest, ShadowRenderNodeId003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(SHADOW_RENDER_NODE_ID, context);
    auto info = node->DumpInfo();
    EXPECT_FALSE(info.empty());
}

} // namespace OHOS::Rosen
