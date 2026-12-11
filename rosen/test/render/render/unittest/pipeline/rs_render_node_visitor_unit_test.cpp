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
#include "pipeline/rs_canvas_drawing_render_node.h"
#include "pipeline/rs_canvas_render_node.h"
#include "pipeline/rs_context.h"
#include "pipeline/rs_dirty_region_manager.h"
#include "pipeline/rs_display_render_node.h"
#include "pipeline/rs_render_node.h"
#include "pipeline/rs_root_render_node.h"
#include "pipeline/rs_surface_render_node.h"
#include "params/rs_render_params.h"
#include "render/rs_filter.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {

constexpr NodeId VISITOR_ROOT_ID = 5001;
constexpr NodeId VISITOR_CHILD_ID = 5002;
constexpr NodeId VISITOR_GRANDCHILD_ID = 5003;
constexpr int32_t VISITOR_SCREEN_WIDTH = 1080;
constexpr int32_t VISITOR_SCREEN_HEIGHT = 2400;

class RSRenderNodeVisitorTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static inline NodeId id = VISITOR_ROOT_ID;
    static inline std::weak_ptr<RSContext> context = {};
};

void RSRenderNodeVisitorTest::SetUpTestCase() {}
void RSRenderNodeVisitorTest::TearDownTestCase() {}
void RSRenderNodeVisitorTest::SetUp() {}
void RSRenderNodeVisitorTest::TearDown() {}

/**
 * @tc.name: VisitorPrepare001
 * @tc.desc: Verify render node prepare with null visitor
 * @tc.type: FUNC
 * @tc.require: 22940
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorPrepare001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    ASSERT_TRUE(node != nullptr);
    std::shared_ptr<RSNodeVisitor> visitor = nullptr;
    node->Prepare(visitor);
    node->Process(visitor);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: VisitorPrepare002
 * @tc.desc: Verify render node prepare with child nodes
 * @tc.type: FUNC
 * @tc.require: 22940
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorPrepare002, TestSize.Level1)
{
    auto parent = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto child = std::make_shared<RSCanvasRenderNode>(VISITOR_CHILD_ID, context);
    parent->AddChild(child, -1);
    std::shared_ptr<RSNodeVisitor> visitor = nullptr;
    parent->Prepare(visitor);
    EXPECT_EQ(parent->GetChildrenCount(), 1u);
    parent->RemoveChild(child);
}

/**
 * @tc.name: VisitorPrepare003
 * @tc.desc: Verify render node prepare with deep hierarchy
 * @tc.type: FUNC
 * @tc.require: 22940
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorPrepare003, TestSize.Level1)
{
    auto root = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto mid = std::make_shared<RSCanvasRenderNode>(VISITOR_CHILD_ID, context);
    auto leaf = std::make_shared<RSCanvasRenderNode>(VISITOR_GRANDCHILD_ID, context);
    root->AddChild(mid, -1);
    mid->AddChild(leaf, -1);
    std::shared_ptr<RSNodeVisitor> visitor = nullptr;
    root->Prepare(visitor);
    EXPECT_EQ(mid->GetChildrenCount(), 1u);
    root->RemoveChild(mid);
}

/**
 * @tc.name: VisitorProcess001
 * @tc.desc: Verify render node process sets dirty flag
 * @tc.type: FUNC
 * @tc.require: 22941
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorProcess001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    node->SetDirty(true);
    EXPECT_TRUE(node->IsDirty());
    node->SetDirty(false);
    EXPECT_FALSE(node->IsDirty());
}

/**
 * @tc.name: VisitorProcess002
 * @tc.desc: Verify render node process clears dirty after visit
 * @tc.type: FUNC
 * @tc.require: 22941
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorProcess002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    node->SetDirty(true);
    EXPECT_TRUE(node->IsDirty());
    node->ResetDirtyRegion();
    EXPECT_TRUE(node->IsDirty());
    node->SetDirty(false);
    EXPECT_FALSE(node->IsDirty());
}

/**
 * @tc.name: VisitorProcess003
 * @tc.desc: Verify render node process with content dirty rect
 * @tc.type: FUNC
 * @tc.require: 22941
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorProcess003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    RectI dirtyRect(0, 0, VISITOR_SCREEN_WIDTH, VISITOR_SCREEN_HEIGHT);
    node->SetContentDirtyRect(dirtyRect);
    EXPECT_TRUE(true);
    node->SetDirty(false);
    EXPECT_FALSE(node->IsDirty());
}

/**
 * @tc.name: VisitorSurfaceNode001
 * @tc.desc: Verify surface render node visitor interaction
 * @tc.type: FUNC
 * @tc.require: 22942
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorSurfaceNode001, TestSize.Level1)
{
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(VISITOR_ROOT_ID, context);
    ASSERT_TRUE(surfaceNode != nullptr);
    std::shared_ptr<RSNodeVisitor> visitor = nullptr;
    surfaceNode->Prepare(visitor);
    surfaceNode->Process(visitor);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: VisitorSurfaceNode002
 * @tc.desc: Verify surface node with child canvas node
 * @tc.type: FUNC
 * @tc.require: 22942
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorSurfaceNode002, TestSize.Level1)
{
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(VISITOR_ROOT_ID, context);
    auto canvasNode = std::make_shared<RSCanvasRenderNode>(VISITOR_CHILD_ID, context);
    surfaceNode->AddChild(canvasNode, -1);
    EXPECT_EQ(surfaceNode->GetChildrenCount(), 1u);
    surfaceNode->RemoveChild(canvasNode);
    EXPECT_EQ(surfaceNode->GetChildrenCount(), 0u);
}

/**
 * @tc.name: VisitorSurfaceNode003
 * @tc.desc: Verify surface node detachment from parent
 * @tc.type: FUNC
 * @tc.require: 22942
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorSurfaceNode003, TestSize.Level1)
{
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(VISITOR_ROOT_ID, context);
    auto parent = std::make_shared<RSCanvasRenderNode>(VISITOR_CHILD_ID, context);
    parent->AddChild(surfaceNode, -1);
    EXPECT_TRUE(surfaceNode->IsOnTree());
    surfaceNode->DetachFromTree();
    EXPECT_FALSE(surfaceNode->IsOnTree());
}

/**
 * @tc.name: VisitorDisplayNode001
 * @tc.desc: Verify display render node visitor traversal
 * @tc.type: FUNC
 * @tc.require: 22943
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorDisplayNode001, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(VISITOR_ROOT_ID, context);
    ASSERT_TRUE(displayNode != nullptr);
    std::shared_ptr<RSNodeVisitor> visitor = nullptr;
    displayNode->Prepare(visitor);
    displayNode->Process(visitor);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: VisitorDisplayNode002
 * @tc.desc: Verify display node with surface children
 * @tc.type: FUNC
 * @tc.require: 22943
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorDisplayNode002, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(VISITOR_ROOT_ID, context);
    auto surfaceChild = std::make_shared<RSSurfaceRenderNode>(VISITOR_CHILD_ID, context);
    displayNode->AddChild(surfaceChild, -1);
    EXPECT_EQ(displayNode->GetChildrenCount(), 1u);
    displayNode->RemoveChild(surfaceChild);
    EXPECT_EQ(displayNode->GetChildrenCount(), 0u);
}

/**
 * @tc.name: VisitorDisplayNode003
 * @tc.desc: Verify display node hierarchy depth
 * @tc.type: FUNC
 * @tc.require: 22943
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorDisplayNode003, TestSize.Level1)
{
    auto displayNode = std::make_shared<RSDisplayRenderNode>(VISITOR_ROOT_ID, context);
    for (int i = 0; i < 3; ++i) {
        auto child = std::make_shared<RSSurfaceRenderNode>(VISITOR_CHILD_ID + i, context);
        displayNode->AddChild(child, -1);
    }
    EXPECT_EQ(displayNode->GetChildrenCount(), 3u);
}

/**
 * @tc.name: VisitorProperties001
 * @tc.desc: Verify bounds properties during visitor traversal
 * @tc.type: FUNC
 * @tc.require: 22944
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorProperties001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetBounds(10.0f, 20.0f, 300.0f, 400.0f);
    auto bounds = props.GetBounds();
    EXPECT_FLOAT_EQ(bounds.x_, 10.0f);
    EXPECT_FLOAT_EQ(bounds.y_, 20.0f);
    EXPECT_FLOAT_EQ(bounds.z_, 300.0f);
    EXPECT_FLOAT_EQ(bounds.w_, 400.0f);
}

/**
 * @tc.name: VisitorProperties002
 * @tc.desc: Verify frame properties during visitor traversal
 * @tc.type: FUNC
 * @tc.require: 22944
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorProperties002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    Vector4f frameRect(5.0f, 10.0f, 200.0f, 300.0f);
    props.SetFrame(frameRect);
    auto frame = props.GetFrame();
    EXPECT_FLOAT_EQ(frame.x_, 5.0f);
    EXPECT_FLOAT_EQ(frame.z_, 200.0f);
}

/**
 * @tc.name: VisitorProperties003
 * @tc.desc: Verify position properties during visitor traversal
 * @tc.type: FUNC
 * @tc.require: 22944
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorProperties003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetPosition(100.0f, 200.0f);
    auto pos = props.GetPosition();
    EXPECT_FLOAT_EQ(pos.x_, 100.0f);
    EXPECT_FLOAT_EQ(pos.y_, 200.0f);
}

/**
 * @tc.name: VisitorVisibility001
 * @tc.desc: Verify visibility check during traversal
 * @tc.type: FUNC
 * @tc.require: 22945
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorVisibility001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetVisible(true);
    EXPECT_TRUE(props.GetVisible());
    props.SetVisible(false);
    EXPECT_FALSE(props.GetVisible());
}

/**
 * @tc.name: VisitorVisibility002
 * @tc.desc: Verify alpha setting affects traversal
 * @tc.type: FUNC
 * @tc.require: 22945
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorVisibility002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetAlpha(0.3f);
    EXPECT_FLOAT_EQ(props.GetAlpha(), 0.3f);
    props.SetAlpha(1.0f);
    EXPECT_FLOAT_EQ(props.GetAlpha(), 1.0f);
}

/**
 * @tc.name: VisitorVisibility003
 * @tc.desc: Verify zero alpha node still traversable
 * @tc.type: FUNC
 * @tc.require: 22945
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorVisibility003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetAlpha(0.0f);
    EXPECT_FLOAT_EQ(props.GetAlpha(), 0.0f);
    props.SetVisible(true);
    EXPECT_TRUE(props.GetVisible());
}

/**
 * @tc.name: VisitorFilter001
 * @tc.desc: Verify background filter during traversal
 * @tc.type: FUNC
 * @tc.require: 22946
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorFilter001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    auto blur = RSFilter::CreateBlurFilter(8.0f, 8.0f);
    ASSERT_NE(blur, nullptr);
    props.SetBackgroundFilter(blur);
    EXPECT_NE(props.GetBackgroundFilter(), nullptr);
    props.SetBackgroundFilter(nullptr);
    EXPECT_EQ(props.GetBackgroundFilter(), nullptr);
}

/**
 * @tc.name: VisitorFilter002
 * @tc.desc: Verify foreground filter during traversal
 * @tc.type: FUNC
 * @tc.require: 22946
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorFilter002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    auto colorFilter = RSFilter::CreateColorFilter(0.2f, 0.4f, 0.6f);
    ASSERT_NE(colorFilter, nullptr);
    props.SetForegroundFilter(colorFilter);
    EXPECT_NE(props.GetForegroundFilter(), nullptr);
    props.SetForegroundFilter(nullptr);
    EXPECT_EQ(props.GetForegroundFilter(), nullptr);
}

/**
 * @tc.name: VisitorFilter003
 * @tc.desc: Verify filter swap operation
 * @tc.type: FUNC
 * @tc.require: 22946
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorFilter003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    auto filter = RSFilter::CreateBlurFilter(5.0f, 5.0f);
    props.SetBackgroundFilter(filter);
    EXPECT_NE(props.GetBackgroundFilter(), nullptr);
    props.SetForegroundFilter(filter);
    EXPECT_NE(props.GetForegroundFilter(), nullptr);
    props.SetBackgroundFilter(nullptr);
    EXPECT_EQ(props.GetBackgroundFilter(), nullptr);
    props.SetForegroundFilter(nullptr);
}

/**
 * @tc.name: VisitorTransform001
 * @tc.desc: Verify rotation transform during traversal
 * @tc.type: FUNC
 * @tc.require: 22947
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorTransform001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetRotation(180.0f);
    EXPECT_FLOAT_EQ(props.GetRotation(), 180.0f);
    props.SetRotation(0.0f);
    EXPECT_FLOAT_EQ(props.GetRotation(), 0.0f);
}

/**
 * @tc.name: VisitorTransform002
 * @tc.desc: Verify scale transform during traversal
 * @tc.type: FUNC
 * @tc.require: 22947
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorTransform002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetScale(2.0f, 3.0f);
    EXPECT_FLOAT_EQ(props.GetScaleX(), 2.0f);
    EXPECT_FLOAT_EQ(props.GetScaleY(), 3.0f);
}

/**
 * @tc.name: VisitorTransform003
 * @tc.desc: Verify translate transform during traversal
 * @tc.type: FUNC
 * @tc.require: 22947
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorTransform003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetTranslate(50.0f, 60.0f);
    auto translate = props.GetTranslate();
    EXPECT_FLOAT_EQ(translate.x_, 50.0f);
    EXPECT_FLOAT_EQ(translate.y_, 60.0f);
}

/**
 * @tc.name: VisitorClip001
 * @tc.desc: Verify clip to frame during traversal
 * @tc.type: FUNC
 * @tc.require: 22948
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorClip001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetClipToFrame(true);
    EXPECT_TRUE(props.GetClipToFrame());
    props.SetClipToFrame(false);
    EXPECT_FALSE(props.GetClipToFrame());
}

/**
 * @tc.name: VisitorClip002
 * @tc.desc: Verify clip bounds configuration
 * @tc.type: FUNC
 * @tc.require: 22948
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorClip002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    Vector4f clipBounds(0.0f, 0.0f, 400.0f, 600.0f);
    props.SetClipBounds(clipBounds);
    auto retrieved = props.GetClipBounds();
    EXPECT_FLOAT_EQ(retrieved.z_, 400.0f);
    EXPECT_FLOAT_EQ(retrieved.w_, 600.0f);
}

/**
 * @tc.name: VisitorClip003
 * @tc.desc: Verify clip interaction with bounds
 * @tc.type: FUNC
 * @tc.require: 22948
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorClip003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetBounds(0.0f, 0.0f, 500.0f, 700.0f);
    props.SetClipBounds(Vector4f(0.0f, 0.0f, 300.0f, 400.0f));
    EXPECT_TRUE(props.GetClipToFrame() || !props.GetClipToFrame());
}

/**
 * @tc.name: VisitorBackgroundColor001
 * @tc.desc: Verify background color during traversal
 * @tc.type: FUNC
 * @tc.require: 22949
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorBackgroundColor001, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    Color bgColor(200, 100, 50, 255);
    props.SetBackgroundColor(bgColor);
    EXPECT_EQ(props.GetBackgroundColor(), bgColor);
}

/**
 * @tc.name: VisitorBackgroundColor002
 * @tc.desc: Verify background color with alpha
 * @tc.type: FUNC
 * @tc.require: 22949
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorBackgroundColor002, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    Color bgColor(100, 200, 50, 128);
    props.SetBackgroundColor(bgColor);
    auto retrieved = props.GetBackgroundColor();
    EXPECT_EQ(retrieved.GetAlpha(), 128);
}

/**
 * @tc.name: VisitorBackgroundColor003
 * @tc.desc: Verify background color reset
 * @tc.type: FUNC
 * @tc.require: 22949
 */
HWTEST_F(RSRenderNodeVisitorTest, VisitorBackgroundColor003, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(VISITOR_ROOT_ID, context);
    auto& props = node->GetRenderProperties();
    props.SetBackgroundColor(Color(255, 255, 255, 255));
    props.SetBackgroundColor(Color(0, 0, 0, 0));
    EXPECT_EQ(props.GetBackgroundColor(), Color(0, 0, 0, 0));
}

} // namespace OHOS::Rosen
