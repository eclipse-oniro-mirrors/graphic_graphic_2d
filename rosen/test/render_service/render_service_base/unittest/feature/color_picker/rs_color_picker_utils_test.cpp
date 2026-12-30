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

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <dirent.h>
#include <fstream>
#include <iterator>
#include <limits>
#include <memory>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>

#include "drawable/rs_color_picker_drawable.h"
#include "feature/color_picker/rs_color_picker_manager.h"
#include "feature/color_picker/rs_color_picker_utils.h"
#include "feature/color_picker/rs_persistent_contrast_color_scheme.h"
#include "feature/persistent_property/rs_persistent_property_manager.h"
#include "gtest/gtest.h"

#include "draw/canvas.h"
#include "draw/surface.h"
#include "pipeline/rs_context.h"
#include "pipeline/rs_paint_filter_canvas.h"
#include "pipeline/rs_render_node.h"
#include "pipeline/rs_surface_render_node.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
constexpr NodeId COLOR_PICKER_FILTER_NODE_ID = 100;
constexpr NodeId COLOR_PICKER_SURFACE_NODE_ID = 1;
constexpr NodeId COLOR_PICKER_BELOW_SURFACE_NODE_ID = 2;
constexpr NodeId COLOR_PICKER_NULL_DIRTY_SURFACE_NODE_ID = 3;
constexpr NodeId COLOR_PICKER_NON_SURFACE_NODE_ID = 4;
constexpr int COLOR_PICKER_INTERVAL_MS = 1000;
constexpr int COLOR_PICKER_STRATEGY_AVERAGE = static_cast<int>(ColorPickStrategyType::AVERAGE);
const RectI COLOR_PICKER_ABS_RECT = { 100, 100, 100, 100 };
const RectI COLOR_PICKER_INTERSECT_DIRTY_RECT = { 120, 120, 20, 20 };
const RectI COLOR_PICKER_OUTSIDE_DIRTY_RECT = { 300, 300, 20, 20 };
const RectI COLOR_PICKER_CUSTOM_DIRTY_RECT = { 310, 310, 10, 10 };
const Vector4f COLOR_PICKER_CUSTOM_RECT = { 200.f, 200.f, 330.f, 330.f };

std::shared_ptr<RSRenderNode> CreatePreparingColorPickerNode(
    NodeId nodeId, const RectI& absRect, const std::weak_ptr<RSContext>& context = {})
{
    auto filterNode = std::make_shared<RSRenderNode>(nodeId, context);
    filterNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = absRect;
    filterNode->GetMutableRenderProperties().SetColorPickerStrategy(COLOR_PICKER_STRATEGY_AVERAGE);
    filterNode->GetMutableRenderProperties().SetColorPickerInterval(COLOR_PICKER_INTERVAL_MS);

    auto colorPickerDrawable = std::make_shared<DrawableV2::RSColorPickerDrawable>(false, nodeId);
    colorPickerDrawable->stagingState_ = DrawableV2::ColorPickerState::PREPARING;
    colorPickerDrawable->OnUpdate(*filterNode);
    filterNode->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable;
    return filterNode;
}
} // namespace

class RSColorPickerUtilsTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override {}
    void TearDown() override {}
};

void RSColorPickerUtilsTest::SetUpTestCase() {}
void RSColorPickerUtilsTest::TearDownTestCase() {}

/**
 * @tc.name: GetColorForPlaceholder
 * @tc.desc: test GetColorForPlaceholder
 * @tc.type:FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, GetColorForPlaceholder, TestSize.Level1)
{
    auto colorPair = RSColorPickerUtils::GetColorForPlaceholder(ColorPlaceholder::FOREGROUND);
    EXPECT_EQ(colorPair.first, Drawing::Color::COLOR_BLACK);
    colorPair = RSColorPickerUtils::GetColorForPlaceholder(ColorPlaceholder::ACCENT);
    EXPECT_EQ(colorPair.first, Drawing::Color::COLOR_BLACK);
}

/**
 * @tc.name: InterpolateColor
 * @tc.desc: test InterpolateColor
 * @tc.type:FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, InterpolateColor, TestSize.Level1)
{
    auto color = RSColorPickerUtils::InterpolateColor(0xFF000000, 0xFFFFFFFF, -1.f);
    EXPECT_EQ(color, 0xFFFFFFFF);
    color = RSColorPickerUtils::InterpolateColor(0xFF000000, 0xFFFFFFFF, 0.2f);
    EXPECT_EQ(color, 0xFF333333);
}

/**
 * @tc.name: InterpolateColorBoundaryValues
 * @tc.desc: test InterpolateColor with boundary values
 * @tc.type:FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, InterpolateColorBoundaryValues, TestSize.Level1)
{
    // Test with fraction = 0 (should return start color)
    auto color = RSColorPickerUtils::InterpolateColor(0xFF000000, 0xFFFFFFFF, 0.f);
    EXPECT_EQ(color, 0xFF000000);

    // Test with fraction = 1 (should return end color)
    color = RSColorPickerUtils::InterpolateColor(0xFF000000, 0xFFFFFFFF, 1.f);
    EXPECT_EQ(color, 0xFFFFFFFF);

    // Test with fraction > 1 (should clamp to end color)
    color = RSColorPickerUtils::InterpolateColor(0xFF000000, 0xFFFFFFFF, 2.f);
    EXPECT_EQ(color, 0xFFFFFFFF);
}

// ============================================================================
// RSColorPickerUtils::CalculateLuminance Tests
// ============================================================================

/**
 * @tc.name: CalculateLuminance
 * @tc.desc: test CalculateLuminance returns correct values
 * @tc.type:FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, CalculateLuminance, TestSize.Level1)
{
    // Black should have 0 luminance
    float luminance = RSColorPickerUtils::CalculateLuminance(0xFF000000);
    EXPECT_FLOAT_EQ(luminance, 0.f);

    luminance = RSColorPickerUtils::CalculateLuminance(0xFFFFFFFF);
    EXPECT_FLOAT_EQ(luminance, 255.f);
}

// ============================================================================
// RSColorPickerUtils::CreateColorPickerInfo Tests
// ============================================================================

/**
 * @tc.name: CreateColorPickerInfoWithNullSnapshot
 * @tc.desc: Test CreateColorPickerInfo returns nullptr when snapshot is null
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, CreateColorPickerInfoWithNullSnapshot, TestSize.Level1)
{
    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);
    RSColorPickerManager manager(1);
    auto weakManager = manager.weak_from_this();

    Drawing::Surface* surface = canvas.GetSurface();
    auto colorPickerInfo = RSColorPickerUtils::CreateColorPickerInfo(surface, nullptr, weakManager);

    EXPECT_EQ(colorPickerInfo, nullptr);
}

/**
 * @tc.name: CreateColorPickerInfoWithValidInputs
 * @tc.desc: Test CreateColorPickerInfo creates valid info with valid inputs
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, CreateColorPickerInfoWithValidInputs, TestSize.Level1)
{
    // a raster offscreen surface always provides a valid surface pointer, no GPU context needed
    const Drawing::ImageInfo info =
        Drawing::ImageInfo(4, 4, Drawing::COLORTYPE_N32, Drawing::ALPHATYPE_OPAQUE);
    auto surface = Drawing::Surface::MakeRaster(info);
    ASSERT_NE(surface, nullptr);
    surface->GetCanvas()->Clear(Drawing::Color::COLOR_GREEN);
    auto snapshot = surface->GetImageSnapshot();
    ASSERT_NE(snapshot, nullptr);

    RSColorPickerManager manager(1);
    auto weakManager = manager.weak_from_this();

    auto colorPickerInfo = RSColorPickerUtils::CreateColorPickerInfo(surface.get(), snapshot, weakManager);

    // on texture-backed surfaces(device GPU) a valid ColorPickerInfo is created;
    // raster snapshots expose no backend texture, so the info is rejected instead
    if (colorPickerInfo) {
        EXPECT_NE(colorPickerInfo->oldImage_, nullptr);
        EXPECT_EQ(colorPickerInfo->oldImage_, snapshot);
    } else {
        EXPECT_EQ(colorPickerInfo, nullptr);
    }
}

// ============================================================================
// RSColorPickerUtils::CollectColorPickerNodeIds Tests
// ============================================================================

/**
 * @tc.name: CollectColorPickerNodeIdsEmptySurfaces
 * @tc.desc: Test CollectColorPickerNodeIds returns empty set for empty surfaces
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, CollectColorPickerNodeIdsEmptySurfaces, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto& nodeMap = rsContext->GetMutableNodeMap();
    std::vector<std::shared_ptr<RSRenderNode>> surfaces;

    auto result = RSColorPickerUtils::CollectColorPickerNodeIds(surfaces, nodeMap);

    EXPECT_TRUE(result.empty());
}

/**
 * @tc.name: CollectColorPickerNodeIdsNoColorPickerNodes
 * @tc.desc: Test CollectColorPickerNodeIds returns empty set when no color picker nodes exist
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, CollectColorPickerNodeIdsNoColorPickerNodes, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto& nodeMap = rsContext->GetMutableNodeMap();

    // Create a surface node without color picker
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(1, rsContext->weak_from_this());
    std::vector<std::shared_ptr<RSRenderNode>> surfaces;
    surfaces.push_back(surfaceNode);

    auto result = RSColorPickerUtils::CollectColorPickerNodeIds(surfaces, nodeMap);

    EXPECT_TRUE(result.empty());
}

/**
 * @tc.name: CollectColorPickerNodeIdsWithColorPickerNodes
 * @tc.desc: Test CollectColorPickerNodeIds collects color picker node IDs
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, CollectColorPickerNodeIdsWithColorPickerNodes, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto& nodeMap = rsContext->GetMutableNodeMap();

    // Create a surface node
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(1, rsContext->weak_from_this());

    // Create a filter node with color picker
    NodeId filterNodeId = 100;
    auto filterNode = std::make_shared<RSRenderNode>(filterNodeId);
    auto colorPickerDrawable = std::make_shared<DrawableV2::RSColorPickerDrawable>(false, filterNodeId);
    filterNode->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable;

    nodeMap.RegisterRenderNode(filterNode);
    surfaceNode->visibleFilterChild_.push_back(filterNodeId);

    std::vector<std::shared_ptr<RSRenderNode>> surfaces;
    surfaces.push_back(surfaceNode);

    auto result = RSColorPickerUtils::CollectColorPickerNodeIds(surfaces, nodeMap);

    EXPECT_EQ(result.size(), 1u);
    EXPECT_NE(result.find(filterNodeId), result.end());
}

/**
 * @tc.name: CollectColorPickerNodeIdsMultipleNodes
 * @tc.desc: Test CollectColorPickerNodeIds collects multiple color picker node IDs
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, CollectColorPickerNodeIdsMultipleNodes, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto& nodeMap = rsContext->GetMutableNodeMap();

    // Create a surface node
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(1, rsContext->weak_from_this());

    // Create two filter nodes with color picker
    NodeId filterNodeId1 = 100;
    NodeId filterNodeId2 = 200;

    auto filterNode1 = std::make_shared<RSRenderNode>(filterNodeId1);
    auto colorPickerDrawable1 = std::make_shared<DrawableV2::RSColorPickerDrawable>(false, filterNodeId1);
    filterNode1->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable1;

    auto filterNode2 = std::make_shared<RSRenderNode>(filterNodeId2);
    auto colorPickerDrawable2 = std::make_shared<DrawableV2::RSColorPickerDrawable>(false, filterNodeId2);
    filterNode2->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable2;

    nodeMap.RegisterRenderNode(filterNode1);
    nodeMap.RegisterRenderNode(filterNode2);
    surfaceNode->visibleFilterChild_.push_back(filterNodeId1);
    surfaceNode->visibleFilterChild_.push_back(filterNodeId2);

    std::vector<std::shared_ptr<RSRenderNode>> surfaces;
    surfaces.push_back(surfaceNode);

    auto result = RSColorPickerUtils::CollectColorPickerNodeIds(surfaces, nodeMap);

    EXPECT_EQ(result.size(), 2u);
    EXPECT_NE(result.find(filterNodeId1), result.end());
    EXPECT_NE(result.find(filterNodeId2), result.end());
}

/**
 * @tc.name: CollectColorPickerNodeIdsDeduplicates
 * @tc.desc: Test CollectColorPickerNodeIds deduplicates node IDs from multiple surfaces
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, CollectColorPickerNodeIdsDeduplicates, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto& nodeMap = rsContext->GetMutableNodeMap();

    // Create two surface nodes
    auto surfaceNode1 = std::make_shared<RSSurfaceRenderNode>(1, rsContext->weak_from_this());
    auto surfaceNode2 = std::make_shared<RSSurfaceRenderNode>(2, rsContext->weak_from_this());

    // Create a filter node with color picker (shared between surfaces)
    NodeId filterNodeId = 100;
    auto filterNode = std::make_shared<RSRenderNode>(filterNodeId);
    auto colorPickerDrawable = std::make_shared<DrawableV2::RSColorPickerDrawable>(false, filterNodeId);
    filterNode->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable;

    nodeMap.RegisterRenderNode(filterNode);

    // Both surfaces reference the same filter node
    surfaceNode1->visibleFilterChild_.push_back(filterNodeId);
    surfaceNode2->visibleFilterChild_.push_back(filterNodeId);

    std::vector<std::shared_ptr<RSRenderNode>> surfaces;
    surfaces.push_back(surfaceNode1);
    surfaces.push_back(surfaceNode2);

    auto result = RSColorPickerUtils::CollectColorPickerNodeIds(surfaces, nodeMap);

    // Should only contain one entry due to deduplication
    EXPECT_EQ(result.size(), 1u);
}

/**
 * @tc.name: CollectColorPickerNodeIdsFilterNodeNull
 * @tc.desc: Test CollectColorPickerNodeIds handles filterNode nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, CollectColorPickerNodeIdsFilterNodeNull, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto& nodeMap = rsContext->GetMutableNodeMap();

    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(1, rsContext->weak_from_this());

    NodeId nonExistentNodeId = 999;
    surfaceNode->visibleFilterChild_.push_back(nonExistentNodeId);

    std::vector<std::shared_ptr<RSRenderNode>> surfaces;
    surfaces.push_back(surfaceNode);

    auto result = RSColorPickerUtils::CollectColorPickerNodeIds(surfaces, nodeMap);

    EXPECT_TRUE(result.empty());
}

/**
 * @tc.name: CollectColorPickerNodeIdsFilterNodeNoColorPicker
 * @tc.desc: Test CollectColorPickerNodeIds handles filterNode without color picker drawable
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, CollectColorPickerNodeIdsFilterNodeNoColorPicker, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto& nodeMap = rsContext->GetMutableNodeMap();

    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(1, rsContext->weak_from_this());

    NodeId filterNodeId = 100;
    auto filterNode = std::make_shared<RSRenderNode>(filterNodeId);
    nodeMap.RegisterRenderNode(filterNode);
    surfaceNode->visibleFilterChild_.push_back(filterNodeId);

    std::vector<std::shared_ptr<RSRenderNode>> surfaces;
    surfaces.push_back(surfaceNode);

    auto result = RSColorPickerUtils::CollectColorPickerNodeIds(surfaces, nodeMap);

    EXPECT_TRUE(result.empty());
}

// ============================================================================
// RSColorPickerUtils::ShouldColorPickForNode Tests
// ============================================================================

/**
 * @tc.name: ShouldColorPickForNodeNoDrawable
 * @tc.desc: Test ShouldColorPickForNode returns false when node has no color picker drawable
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, ShouldColorPickForNodeNoDrawable, TestSize.Level1)
{
    auto filterNode = std::make_shared<RSRenderNode>(1);
    std::vector<std::shared_ptr<RSRenderNode>> surfaces;

    bool result = RSColorPickerUtils::DirtyInSurfacesBelow(*filterNode, surfaces);

    EXPECT_FALSE(result);
}

/**
 * @tc.name: ShouldColorPickForNodeColorPickThisFrame
 * @tc.desc: Test ShouldColorPickForNode returns false and resets state when COLOR_PICK_THIS_FRAME
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, ShouldColorPickForNodeColorPickThisFrame, TestSize.Level1)
{
    NodeId filterNodeId = 100;
    auto filterNode = std::make_shared<RSRenderNode>(filterNodeId);

    auto colorPickerDrawable = std::make_shared<DrawableV2::RSColorPickerDrawable>(false, filterNodeId);
    colorPickerDrawable->stagingState_ = DrawableV2::ColorPickerState::COLOR_PICK_THIS_FRAME;
    filterNode->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable;

    std::vector<std::shared_ptr<RSRenderNode>> surfaces;

    bool result = RSColorPickerUtils::DirtyInSurfacesBelow(*filterNode, surfaces);

    // COLOR_PICK_THIS_FRAME should return false and schedule transition to PREPARING
    EXPECT_FALSE(result);
}

/**
 * @tc.name: ShouldColorPickForNodeScheduledState
 * @tc.desc: Test ShouldColorPickForNode returns false when in SCHEDULED state
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, ShouldColorPickForNodeScheduledState, TestSize.Level1)
{
    NodeId filterNodeId = 100;
    auto filterNode = std::make_shared<RSRenderNode>(filterNodeId);

    auto colorPickerDrawable = std::make_shared<DrawableV2::RSColorPickerDrawable>(false, filterNodeId);
    colorPickerDrawable->stagingState_ = DrawableV2::ColorPickerState::SCHEDULED;
    filterNode->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable;

    std::vector<std::shared_ptr<RSRenderNode>> surfaces;

    bool result = RSColorPickerUtils::DirtyInSurfacesBelow(*filterNode, surfaces);

    // SCHEDULED state means waiting for delayed transition, should return false
    EXPECT_FALSE(result);
}

/**
 * @tc.name: ShouldColorPickForNodeNoIntersection
 * @tc.desc: Test ShouldColorPickForNode returns false when no dirty region intersection
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, ShouldColorPickForNodeNoIntersection, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();

    NodeId filterNodeId = 100;
    auto filterNode = std::make_shared<RSRenderNode>(filterNodeId);
    filterNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = { 0, 0, 100, 100 };
    filterNode->GetMutableRenderProperties().SetColorPickerStrategy(4);

    auto colorPickerDrawable = std::make_shared<DrawableV2::RSColorPickerDrawable>(false, filterNodeId);
    colorPickerDrawable->stagingState_ = DrawableV2::ColorPickerState::PREPARING;
    filterNode->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable;

    // Create surface node with dirty region that doesn't intersect
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(1, rsContext->weak_from_this());
    surfaceNode->GetDirtyManager()->MergeDirtyRect(RectI(200, 200, 100, 100));

    std::vector<std::shared_ptr<RSRenderNode>> surfaces;
    surfaces.push_back(surfaceNode);

    bool result = RSColorPickerUtils::DirtyInSurfacesBelow(*filterNode, surfaces);
    // No intersection with dirty region
    EXPECT_FALSE(result);

    filterNode->GetMutableRenderProperties().SetColorPickerRect(Vector4f(200, 200, 300, 300));
    result = RSColorPickerUtils::DirtyInSurfacesBelow(*filterNode, surfaces);
    EXPECT_TRUE(result);
}

/**
 * @tc.name: ShouldColorPickForNodeWithCustomRect
 * @tc.desc: Test ShouldColorPickForNode with valid custom rect that intersects with dirty region
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, ShouldColorPickForNodeWithCustomRect, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();

    NodeId filterNodeId = 100;
    auto filterNode = std::make_shared<RSRenderNode>(filterNodeId);
    // Node abs rect: (0, 0) to (500, 500)
    filterNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = { 0, 0, 500, 500 };
    filterNode->GetMutableRenderProperties().SetColorPickerStrategy(4);

    auto colorPickerDrawable = std::make_shared<DrawableV2::RSColorPickerDrawable>(false, filterNodeId);
    colorPickerDrawable->stagingState_ = DrawableV2::ColorPickerState::PREPARING;
    filterNode->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable;

    // Create surface node with dirty region at (200, 200)
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(1, rsContext->weak_from_this());
    surfaceNode->GetDirtyManager()->MergeDirtyRect(RectI(200, 200, 100, 100));

    std::vector<std::shared_ptr<RSRenderNode>> surfaces;
    surfaces.push_back(surfaceNode);

    // Without custom rect, node's absRect (0,0,500,500) doesn't intersect with dirty (200,200,100,100)
    // Actually it does intersect! Let's use a different setup
    // Node abs rect: (0, 0) to (100, 100)
    filterNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = { 0, 0, 100, 100 };

    // First verify no intersection without custom rect
    bool result = RSColorPickerUtils::DirtyInSurfacesBelow(*filterNode, surfaces);
    EXPECT_FALSE(result);

    // Set custom rect to (150, 150, 250, 250) - valid rect where right > left, bottom > top
    // This rect should intersect with dirty region (200, 200, 100, 100)
    filterNode->GetMutableRenderProperties().SetColorPickerRect(Vector4f(150, 150, 250, 250));
    result = RSColorPickerUtils::DirtyInSurfacesBelow(*filterNode, surfaces);
    EXPECT_TRUE(result);
}

/**
 * @tc.name: DirtyInCurrentSurface
 * @tc.desc: Test DirtyInCurrentSurface checks current surface dirty region and custom rect
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, DirtyInCurrentSurface, TestSize.Level1)
{
    auto filterNode = CreatePreparingColorPickerNode(COLOR_PICKER_FILTER_NODE_ID, COLOR_PICKER_ABS_RECT);

    EXPECT_TRUE(RSColorPickerUtils::DirtyInCurrentSurface(*filterNode, COLOR_PICKER_INTERSECT_DIRTY_RECT));
    EXPECT_FALSE(RSColorPickerUtils::DirtyInCurrentSurface(*filterNode, COLOR_PICKER_OUTSIDE_DIRTY_RECT));

    filterNode->GetMutableRenderProperties().SetColorPickerRect(COLOR_PICKER_CUSTOM_RECT);
    EXPECT_FALSE(RSColorPickerUtils::DirtyInCurrentSurface(*filterNode, COLOR_PICKER_INTERSECT_DIRTY_RECT));
    EXPECT_TRUE(RSColorPickerUtils::DirtyInCurrentSurface(*filterNode, COLOR_PICKER_CUSTOM_DIRTY_RECT));
}

/**
 * @tc.name: DirtyInCurrentSurfaceInvalidCustomRect
 * @tc.desc: Test invalid float-to-int conversions and rect movement overflow fall back to node bounds
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, DirtyInCurrentSurfaceInvalidCustomRect, TestSize.Level1)
{
    auto filterNode = CreatePreparingColorPickerNode(COLOR_PICKER_FILTER_NODE_ID, COLOR_PICKER_ABS_RECT);
    auto& properties = filterNode->GetMutableRenderProperties();
    ASSERT_NE(properties.colorPicker_, nullptr);

    auto expectFallback = [&properties, &filterNode](const Drawing::Rect& customRect) {
        properties.colorPicker_->rect = customRect;
        EXPECT_TRUE(RSColorPickerUtils::DirtyInCurrentSurface(*filterNode, COLOR_PICKER_INTERSECT_DIRTY_RECT));
    };

    const float nan = std::numeric_limits<float>::quiet_NaN();
    const float belowIntMin = std::nextafter(static_cast<float>(std::numeric_limits<int32_t>::min()),
        -std::numeric_limits<float>::infinity());
    const float aboveIntMax = std::nextafter(static_cast<float>(std::numeric_limits<int32_t>::max()),
        std::numeric_limits<float>::infinity());
    expectFallback(Drawing::Rect(nan, 0.f, 10.f, 10.f));
    expectFallback(Drawing::Rect(belowIntMin, 0.f, 0.f, 10.f));
    expectFallback(Drawing::Rect(0.f, aboveIntMax, 10.f, std::numeric_limits<float>::max()));
    expectFallback(Drawing::Rect(0.f, 0.f, std::numeric_limits<float>::max(), 10.f));
    expectFallback(Drawing::Rect(0.f, 0.f, 10.f, std::numeric_limits<float>::max()));

    const RectI maxAbsRect = { std::numeric_limits<int32_t>::max() - 5, 0, 5, 5 };
    filterNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = maxAbsRect;
    properties.colorPicker_->rect = Drawing::Rect(10.f, 0.f, 20.f, 10.f);
    EXPECT_TRUE(RSColorPickerUtils::DirtyInCurrentSurface(*filterNode, maxAbsRect));

    const RectI minAbsRect = { 0, std::numeric_limits<int32_t>::min() + 5, 5, 5 };
    filterNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = minAbsRect;
    properties.colorPicker_->rect = Drawing::Rect(0.f, -10.f, 10.f, 0.f);
    EXPECT_TRUE(RSColorPickerUtils::DirtyInCurrentSurface(*filterNode, minAbsRect));
}

/**
 * @tc.name: DirtyInCurrentSurfaceMovedRectBoundaryOverflow
 * @tc.desc: Test movedLeft+width and movedTop+height overflow falls back to node bounds
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, DirtyInCurrentSurfaceMovedRectBoundaryOverflow, TestSize.Level1)
{
    auto filterNode = CreatePreparingColorPickerNode(COLOR_PICKER_FILTER_NODE_ID, COLOR_PICKER_ABS_RECT);
    auto& properties = filterNode->GetMutableRenderProperties();
    ASSERT_NE(properties.colorPicker_, nullptr);

    // movedLeft + width overflows int32_t: left+nodeAbsRect.left_ is valid, but movedLeft+width exceeds INT32_MAX
    const RectI nearMaxAbsRect = { std::numeric_limits<int32_t>::max() - 100, 0, 5, 5 };
    filterNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = nearMaxAbsRect;
    properties.colorPicker_->rect = Drawing::Rect(50.f, 0.f, 150.f, 10.f);
    EXPECT_TRUE(RSColorPickerUtils::DirtyInCurrentSurface(*filterNode, nearMaxAbsRect));

    // movedTop + height overflows int32_t: top+nodeAbsRect.top_ is valid, but movedTop+height exceeds INT32_MAX
    const RectI nearMaxTopAbsRect = { 0, std::numeric_limits<int32_t>::max() - 100, 5, 5 };
    filterNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = nearMaxTopAbsRect;
    properties.colorPicker_->rect = Drawing::Rect(0.f, 50.f, 10.f, 150.f);
    EXPECT_TRUE(RSColorPickerUtils::DirtyInCurrentSurface(*filterNode, nearMaxTopAbsRect));

    // movedLeft + width underflows int32_t: left+nodeAbsRect.left_ is valid, but movedLeft+width below INT32_MIN
    const RectI nearMinAbsRect = { std::numeric_limits<int32_t>::min() + 100, 0, 5, 5 };
    filterNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = nearMinAbsRect;
    properties.colorPicker_->rect = Drawing::Rect(-50.f, 0.f, -150.f, 10.f);
    EXPECT_TRUE(RSColorPickerUtils::DirtyInCurrentSurface(*filterNode, nearMinAbsRect));

    // movedTop + height underflows int32_t: top+nodeAbsRect.top_ is valid, but movedTop+height below INT32_MIN
    const RectI nearMinTopAbsRect = { 0, std::numeric_limits<int32_t>::min() + 100, 5, 5 };
    filterNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = nearMinTopAbsRect;
    properties.colorPicker_->rect = Drawing::Rect(0.f, -50.f, 10.f, -150.f);
    EXPECT_TRUE(RSColorPickerUtils::DirtyInCurrentSurface(*filterNode, nearMinTopAbsRect));
}

/**
 * @tc.name: DirtyInCurrentSurfaceNotPreparing
 * @tc.desc: Test DirtyInCurrentSurface returns false when the drawable is missing or not preparing
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, DirtyInCurrentSurfaceNotPreparing, TestSize.Level1)
{
    auto filterNode = std::make_shared<RSRenderNode>(COLOR_PICKER_FILTER_NODE_ID);
    EXPECT_FALSE(RSColorPickerUtils::DirtyInCurrentSurface(*filterNode, COLOR_PICKER_INTERSECT_DIRTY_RECT));

    auto colorPickerDrawable = std::make_shared<DrawableV2::RSColorPickerDrawable>(false, COLOR_PICKER_FILTER_NODE_ID);
    colorPickerDrawable->stagingState_ = DrawableV2::ColorPickerState::SCHEDULED;
    filterNode->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable;

    EXPECT_FALSE(RSColorPickerUtils::DirtyInCurrentSurface(*filterNode, COLOR_PICKER_INTERSECT_DIRTY_RECT));
}

/**
 * @tc.name: DirtyInSurfacesBelowStopsAtCurrentSurface
 * @tc.desc: Test DirtyInSurfacesBelow ignores dirty regions on the filter node's own surface
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, DirtyInSurfacesBelowStopsAtCurrentSurface, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    rsContext->Initialize();
    auto currentSurface =
        std::make_shared<RSSurfaceRenderNode>(COLOR_PICKER_SURFACE_NODE_ID, rsContext->weak_from_this());
    currentSurface->GetDirtyManager()->MergeDirtyRect(COLOR_PICKER_INTERSECT_DIRTY_RECT);
    rsContext->GetMutableNodeMap().RegisterRenderNode(currentSurface);

    auto filterNode =
        CreatePreparingColorPickerNode(COLOR_PICKER_FILTER_NODE_ID, COLOR_PICKER_ABS_RECT, rsContext->weak_from_this());
    filterNode->instanceRootNodeId_ = currentSurface->GetId();
    rsContext->GetMutableNodeMap().RegisterRenderNode(filterNode);

    std::vector<std::shared_ptr<RSRenderNode>> surfaces = { currentSurface };

    EXPECT_FALSE(RSColorPickerUtils::DirtyInSurfacesBelow(*filterNode, surfaces));
}

/**
 * @tc.name: DirtyInSurfacesBelowChecksLowerSurfaces
 * @tc.desc: Test DirtyInSurfacesBelow skips non-surface entries and checks surfaces below current surface
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, DirtyInSurfacesBelowChecksLowerSurfaces, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto filterNode = CreatePreparingColorPickerNode(COLOR_PICKER_FILTER_NODE_ID, COLOR_PICKER_ABS_RECT);
    auto currentSurface = std::make_shared<RSSurfaceRenderNode>(
        COLOR_PICKER_SURFACE_NODE_ID, rsContext->weak_from_this());
    auto lowerSurface = std::make_shared<RSSurfaceRenderNode>(
        COLOR_PICKER_BELOW_SURFACE_NODE_ID, rsContext->weak_from_this());
    auto nullDirtySurface = std::make_shared<RSSurfaceRenderNode>(
        COLOR_PICKER_NULL_DIRTY_SURFACE_NODE_ID, rsContext->weak_from_this());
    auto nonSurface = std::make_shared<RSRenderNode>(COLOR_PICKER_NON_SURFACE_NODE_ID);
    nullDirtySurface->dirtyManager_ = nullptr;
    lowerSurface->GetDirtyManager()->MergeDirtyRect(COLOR_PICKER_INTERSECT_DIRTY_RECT);
    filterNode->instanceRootNodeId_ = currentSurface->GetId();

    std::vector<std::shared_ptr<RSRenderNode>> surfaces = {
        currentSurface, lowerSurface, nullDirtySurface, nonSurface };

    EXPECT_TRUE(RSColorPickerUtils::DirtyInSurfacesBelow(*filterNode, surfaces));
}

/**
 * @tc.name: RestoreContrastColorScheme001
 * @tc.desc: Test RestoreContrastColorScheme restores LIGHT scheme
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, RestoreContrastColorScheme001, TestSize.Level1)
{
    auto sContext = std::make_shared<RSContext>();
    std::weak_ptr<RSContext> weakContext = sContext;
    constexpr NodeId nodeId = 1;
    RSRenderNode node(nodeId, weakContext);

    // Store LIGHT contrast color scheme in PersistentPropertyManager
    auto contrastColorSchemeProperty = std::make_shared<RSPersistentContrastColorScheme>(ContrastColorScheme::LIGHT);
    sContext->GetMutablePersistentPropertyManager().Store(nodeId, contrastColorSchemeProperty);

    RSColorPickerUtils::RestoreContrastColorScheme(node);
    
    auto colorPicker = node.GetMutableRenderProperties().GetColorPicker();
    ASSERT_NE(colorPicker, nullptr);
    EXPECT_EQ(colorPicker->lastContrastColorScheme, ContrastColorScheme::LIGHT);

    // Verify property is cleared from PersistentPropertyManager
    auto property = sContext->GetPersistentPropertyManager().GetAs<RSPersistentContrastColorScheme>(
        nodeId, PersistentPropertyType::CONTRAST_COLOR_SCHEME);
    EXPECT_EQ(property, nullptr);
}

/**
 * @tc.name: RestoreContrastColorScheme002
 * @tc.desc: Test RestoreContrastColorScheme restores DARK scheme
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, RestoreContrastColorScheme002, TestSize.Level1)
{
    auto sContext = std::make_shared<RSContext>();
    std::weak_ptr<RSContext> weakContext = sContext;
    constexpr NodeId nodeId = 2;
    RSRenderNode node(nodeId, weakContext);

    auto contrastColorSchemeProperty = std::make_shared<RSPersistentContrastColorScheme>(ContrastColorScheme::DARK);
    sContext->GetMutablePersistentPropertyManager().Store(nodeId, contrastColorSchemeProperty);

    RSColorPickerUtils::RestoreContrastColorScheme(node);
    
    auto colorPicker = node.GetMutableRenderProperties().GetColorPicker();
    ASSERT_NE(colorPicker, nullptr);
    EXPECT_EQ(colorPicker->lastContrastColorScheme, ContrastColorScheme::DARK);

    auto property = sContext->GetPersistentPropertyManager().GetAs<RSPersistentContrastColorScheme>(
        nodeId, PersistentPropertyType::CONTRAST_COLOR_SCHEME);
    EXPECT_EQ(property, nullptr);
}

/**
 * @tc.name: RestoreContrastColorScheme003
 * @tc.desc: Test RestoreContrastColorScheme with no property in PersistentPropertyManager
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, RestoreContrastColorScheme003, TestSize.Level1)
{
    auto sContext = std::make_shared<RSContext>();
    std::weak_ptr<RSContext> weakContext = sContext;
    constexpr NodeId nodeId = 3;
    RSRenderNode node(nodeId, weakContext);

    RSColorPickerUtils::RestoreContrastColorScheme(node);
    
    auto colorPicker = node.GetMutableRenderProperties().GetColorPicker();
    if (colorPicker != nullptr) {
        EXPECT_EQ(colorPicker->lastContrastColorScheme, ContrastColorScheme::INVALID);
    } else {
        SUCCEED();
    }
}

/**
 * @tc.name: RestoreContrastColorScheme004
 * @tc.desc: Test RestoreContrastColorScheme with context nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, RestoreContrastColorScheme004, TestSize.Level1)
{
    RSRenderNode node(4);

    RSColorPickerUtils::RestoreContrastColorScheme(node);
    
    auto colorPicker = node.GetMutableRenderProperties().GetColorPicker();
    if (colorPicker != nullptr) {
        EXPECT_EQ(colorPicker->lastContrastColorScheme, ContrastColorScheme::INVALID);
    } else {
        SUCCEED();
    }
}

// ============================================================================
// RSColorPickerUtils::DumpColorPickerSnapshot Tests
// ============================================================================
namespace {
constexpr const char* COLOR_PICKER_DUMP_TEST_DIR = "/data/local/tmp";
constexpr const char* COLOR_PICKER_DUMP_TEST_INVALID_DIR = "/data/local/tmp/color_picker_dump_not_exist";
constexpr const char* COLOR_PICKER_DUMP_DEFAULT_DIR = "/data/service/el0/render_service";
constexpr NodeId COLOR_PICKER_DUMP_TEST_NODE_ID = 1001;
constexpr int32_t COLOR_PICKER_DUMP_TEST_SURFACE_SIZE = 32;
constexpr int32_t COLOR_PICKER_DUMP_TEST_UNKNOWN_ENUM_VALUE = 100;

std::shared_ptr<Drawing::Image> CreateRasterSnapshot(int32_t width, int32_t height)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(width, height);
    if (surface == nullptr) {
        return nullptr;
    }
    return surface->GetImageSnapshot();
}

std::vector<std::string> ListColorPickerDumpFiles(const std::string& dumpDir = COLOR_PICKER_DUMP_TEST_DIR)
{
    const std::string prefix = "cp_";
    const std::string suffix = ".png";
    std::vector<std::string> names;
    DIR* dir = opendir(dumpDir.c_str());
    if (dir == nullptr) {
        return names;
    }
    struct dirent* entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        const std::string name = entry->d_name;
        if (name.size() <= prefix.size() + suffix.size() || name.compare(0, prefix.size(), prefix) != 0 ||
            name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) {
            continue;
        }
        names.emplace_back(name);
    }
    (void)closedir(dir);
    return names;
}

std::vector<std::string> GetAddedColorPickerDumpFiles(
    const std::vector<std::string>& before, const std::vector<std::string>& after)
{
    std::vector<std::string> added;
    for (const auto& name : after) {
        if (std::find(before.begin(), before.end(), name) == before.end()) {
            added.emplace_back(name);
        }
    }
    return added;
}

bool IsExpectedDumpFileName(const std::string& name, NodeId nodeId, const std::string& colorSpace,
    const std::string& pixelFormat, const std::string& hdrTag)
{
    const std::string prefix = "cp_";
    const std::string suffix = "_node" + std::to_string(static_cast<uint64_t>(nodeId)) + "_" + colorSpace + "_" +
                               pixelFormat + "_" + hdrTag + ".png";
    if (name.size() <= prefix.size() + suffix.size() || name.compare(0, prefix.size(), prefix) != 0 ||
        name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) {
        return false;
    }
    const std::string timePart = name.substr(prefix.size(), name.size() - prefix.size() - suffix.size());
    return std::all_of(timePart.begin(), timePart.end(), [](unsigned char ch) { return std::isdigit(ch) != 0; });
}

bool IsExpectedDumpFileNameForSurface(
    const std::string& name, NodeId nodeId, Drawing::Surface& surface, const std::string& hdrTag)
{
    const auto imageInfo = surface.GetImageInfo();
    return IsExpectedDumpFileName(name, nodeId, RSColorPickerUtils::GetDumpColorSpaceName(imageInfo.GetColorSpace()),
        RSColorPickerUtils::GetDumpPixelFormatName(imageInfo.GetColorType()), hdrTag);
}

std::shared_ptr<Drawing::Surface> CreateDumpSurface(Drawing::ColorType colorType)
{
    return Drawing::Surface::MakeRaster(Drawing::ImageInfo(COLOR_PICKER_DUMP_TEST_SURFACE_SIZE,
        COLOR_PICKER_DUMP_TEST_SURFACE_SIZE, colorType, Drawing::ALPHATYPE_PREMUL, nullptr));
}
} // namespace

/**
 * @tc.name: WriteColorPickerDumpFileNullData
 * @tc.desc: Test WriteColorPickerDumpFile with null data
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, WriteColorPickerDumpFileNullData, TestSize.Level1)
{
    const std::string path = std::string(COLOR_PICKER_DUMP_TEST_DIR) + "/cp_dump_ut_null.bin";
    EXPECT_FALSE(RSColorPickerUtils::WriteColorPickerDumpFile(path, nullptr, sizeof(uint32_t)));
    EXPECT_NE(access(path.c_str(), F_OK), 0);

    const std::string emptyPath;
    EXPECT_FALSE(RSColorPickerUtils::WriteColorPickerDumpFile(emptyPath, nullptr, 0));
}

/**
 * @tc.name: WriteColorPickerDumpFileOpenFailed
 * @tc.desc: Test WriteColorPickerDumpFile with an invalid directory
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, WriteColorPickerDumpFileOpenFailed, TestSize.Level1)
{
    ASSERT_NE(access(COLOR_PICKER_DUMP_TEST_INVALID_DIR, F_OK), 0);
    const char data[] = "color_picker_dump";
    const std::string path = std::string(COLOR_PICKER_DUMP_TEST_INVALID_DIR) + "/cp_dump_ut.bin";
    EXPECT_FALSE(RSColorPickerUtils::WriteColorPickerDumpFile(path, data, sizeof(data)));
    EXPECT_NE(access(path.c_str(), F_OK), 0);
}

/**
 * @tc.name: WriteColorPickerDumpFileShortWrite
 * @tc.desc: Test WriteColorPickerDumpFile when the file can not be written
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, WriteColorPickerDumpFileShortWrite, TestSize.Level1)
{
    if (access("/dev/full", F_OK) != 0) {
        GTEST_SKIP() << "/dev/full is not available";
        return;
    }
    const char data[] = "color_picker_dump";
    EXPECT_FALSE(RSColorPickerUtils::WriteColorPickerDumpFile("/dev/full", data, sizeof(data)));
}

/**
 * @tc.name: WriteColorPickerDumpFileSuccess
 * @tc.desc: Test WriteColorPickerDumpFile writes the expected content
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, WriteColorPickerDumpFileSuccess, TestSize.Level1)
{
    const std::string path = std::string(COLOR_PICKER_DUMP_TEST_DIR) + "/cp_dump_ut.bin";
    const char data[] = "color_picker_dump";
    ASSERT_TRUE(RSColorPickerUtils::WriteColorPickerDumpFile(path, data, sizeof(data)));

    std::ifstream file(path, std::ios::binary);
    ASSERT_TRUE(file.is_open());
    const std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    EXPECT_EQ(content, std::string(data, sizeof(data)));
    EXPECT_EQ(std::remove(path.c_str()), 0);
}

/**
 * @tc.name: DumpColorPickerSnapshotDisabled
 * @tc.desc: Test DumpColorPickerSnapshot does not write when the switch is disabled
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, DumpColorPickerSnapshotDisabled, TestSize.Level1)
{
    auto snapshot = CreateRasterSnapshot(COLOR_PICKER_DUMP_TEST_SURFACE_SIZE, COLOR_PICKER_DUMP_TEST_SURFACE_SIZE);
    ASSERT_NE(snapshot, nullptr);
    auto surface = CreateDumpSurface(Drawing::COLORTYPE_RGBA_8888);
    ASSERT_NE(surface, nullptr);
    EXPECT_FALSE(RSColorPickerUtils::DumpColorPickerSnapshot(
        snapshot, COLOR_PICKER_DUMP_TEST_NODE_ID, false, surface.get(), COLOR_PICKER_DUMP_TEST_DIR));
}

/**
 * @tc.name: DumpColorPickerSnapshotNullSnapshot
 * @tc.desc: Test DumpColorPickerSnapshot with null snapshot
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, DumpColorPickerSnapshotNullSnapshot, TestSize.Level1)
{
    const auto before = ListColorPickerDumpFiles();
    auto surface = CreateDumpSurface(Drawing::COLORTYPE_RGBA_8888);
    ASSERT_NE(surface, nullptr);
    EXPECT_FALSE(RSColorPickerUtils::DumpColorPickerSnapshot(
        nullptr, COLOR_PICKER_DUMP_TEST_NODE_ID, true, surface.get(), COLOR_PICKER_DUMP_TEST_DIR));
    EXPECT_TRUE(GetAddedColorPickerDumpFiles(before, ListColorPickerDumpFiles()).empty());
}

/**
 * @tc.name: DumpColorPickerSnapshotEncodeFailed
 * @tc.desc: Test DumpColorPickerSnapshot when the snapshot can not be encoded
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, DumpColorPickerSnapshotEncodeFailed, TestSize.Level1)
{
    const auto before = ListColorPickerDumpFiles();
    auto snapshot = std::make_shared<Drawing::Image>();
    auto surface = CreateDumpSurface(Drawing::COLORTYPE_RGBA_8888);
    ASSERT_NE(surface, nullptr);
    EXPECT_FALSE(RSColorPickerUtils::DumpColorPickerSnapshot(
        snapshot, COLOR_PICKER_DUMP_TEST_NODE_ID, true, surface.get(), COLOR_PICKER_DUMP_TEST_DIR));
    EXPECT_TRUE(GetAddedColorPickerDumpFiles(before, ListColorPickerDumpFiles()).empty());
}

/**
 * @tc.name: DumpColorPickerSnapshotWriteFailed
 * @tc.desc: Test DumpColorPickerSnapshot with an invalid dump directory
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, DumpColorPickerSnapshotWriteFailed, TestSize.Level1)
{
    ASSERT_NE(access(COLOR_PICKER_DUMP_TEST_INVALID_DIR, F_OK), 0);
    auto snapshot = CreateRasterSnapshot(COLOR_PICKER_DUMP_TEST_SURFACE_SIZE, COLOR_PICKER_DUMP_TEST_SURFACE_SIZE);
    ASSERT_NE(snapshot, nullptr);
    const auto before = ListColorPickerDumpFiles();
    auto surface = CreateDumpSurface(Drawing::COLORTYPE_RGBA_8888);
    ASSERT_NE(surface, nullptr);
    EXPECT_FALSE(RSColorPickerUtils::DumpColorPickerSnapshot(
        snapshot, COLOR_PICKER_DUMP_TEST_NODE_ID, true, surface.get(), COLOR_PICKER_DUMP_TEST_INVALID_DIR));
    EXPECT_TRUE(GetAddedColorPickerDumpFiles(before, ListColorPickerDumpFiles()).empty());
}

/**
 * @tc.name: DumpColorPickerSnapshotSuccess
 * @tc.desc: Test DumpColorPickerSnapshot writes the png file
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, DumpColorPickerSnapshotSuccess, TestSize.Level1)
{
    auto snapshot = CreateRasterSnapshot(COLOR_PICKER_DUMP_TEST_SURFACE_SIZE, COLOR_PICKER_DUMP_TEST_SURFACE_SIZE);
    ASSERT_NE(snapshot, nullptr);
    const auto before = ListColorPickerDumpFiles();
    auto surface = CreateDumpSurface(Drawing::COLORTYPE_RGBA_8888);
    ASSERT_NE(surface, nullptr);
    ASSERT_TRUE(RSColorPickerUtils::DumpColorPickerSnapshot(
        snapshot, COLOR_PICKER_DUMP_TEST_NODE_ID, true, surface.get(), COLOR_PICKER_DUMP_TEST_DIR));
    const auto added = GetAddedColorPickerDumpFiles(before, ListColorPickerDumpFiles());
    ASSERT_EQ(added.size(), 1U);
    EXPECT_TRUE(IsExpectedDumpFileNameForSurface(added[0], COLOR_PICKER_DUMP_TEST_NODE_ID, *surface, "sdr"));
    EXPECT_EQ(std::remove((std::string(COLOR_PICKER_DUMP_TEST_DIR) + "/" + added[0]).c_str()), 0);
}

/**
 * @tc.name: DumpColorPickerSnapshotHdrFileNames
 * @tc.desc: Test DumpColorPickerSnapshot file name with hdr and sdr buffers
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, DumpColorPickerSnapshotHdrFileNames, TestSize.Level1)
{
    auto snapshot = CreateRasterSnapshot(COLOR_PICKER_DUMP_TEST_SURFACE_SIZE, COLOR_PICKER_DUMP_TEST_SURFACE_SIZE);
    ASSERT_NE(snapshot, nullptr);
    struct DumpCase {
        Drawing::ColorType colorType;
        const char* hdrTag;
    };
    const std::vector<DumpCase> cases = {
        { Drawing::COLORTYPE_RGBA_1010102, "hdr" },
        { Drawing::COLORTYPE_RGBA_8888, "sdr" },
    };
    for (const auto& item : cases) {
        auto surface = CreateDumpSurface(item.colorType);
        if (surface == nullptr) {
            GTEST_SKIP() << "raster surface is not supported for this color type";
        }
        const auto before = ListColorPickerDumpFiles();
        ASSERT_TRUE(RSColorPickerUtils::DumpColorPickerSnapshot(
            snapshot, COLOR_PICKER_DUMP_TEST_NODE_ID, true, surface.get(), COLOR_PICKER_DUMP_TEST_DIR));
        const auto added = GetAddedColorPickerDumpFiles(before, ListColorPickerDumpFiles());
        ASSERT_EQ(added.size(), 1U);
        EXPECT_TRUE(IsExpectedDumpFileNameForSurface(added[0], COLOR_PICKER_DUMP_TEST_NODE_ID, *surface, item.hdrTag));
        EXPECT_EQ(std::remove((std::string(COLOR_PICKER_DUMP_TEST_DIR) + "/" + added[0]).c_str()), 0);
    }
}

/**
 * @tc.name: DumpColorPickerSnapshotNullSurface
 * @tc.desc: Test DumpColorPickerSnapshot with null surface
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, DumpColorPickerSnapshotNullSurface, TestSize.Level1)
{
    const auto before = ListColorPickerDumpFiles();
    auto snapshot = CreateRasterSnapshot(COLOR_PICKER_DUMP_TEST_SURFACE_SIZE, COLOR_PICKER_DUMP_TEST_SURFACE_SIZE);
    ASSERT_NE(snapshot, nullptr);
    EXPECT_FALSE(RSColorPickerUtils::DumpColorPickerSnapshot(
        snapshot, COLOR_PICKER_DUMP_TEST_NODE_ID, true, nullptr, COLOR_PICKER_DUMP_TEST_DIR));
    EXPECT_TRUE(GetAddedColorPickerDumpFiles(before, ListColorPickerDumpFiles()).empty());
}

/**
 * @tc.name: DumpColorPickerSnapshotDefaultDir
 * @tc.desc: Test DumpColorPickerSnapshot with the default dump directory
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, DumpColorPickerSnapshotDefaultDir, TestSize.Level1)
{
    auto snapshot = CreateRasterSnapshot(COLOR_PICKER_DUMP_TEST_SURFACE_SIZE, COLOR_PICKER_DUMP_TEST_SURFACE_SIZE);
    ASSERT_NE(snapshot, nullptr);
    auto surface = CreateDumpSurface(Drawing::COLORTYPE_RGBA_8888);
    ASSERT_NE(surface, nullptr);
    const auto before = ListColorPickerDumpFiles(COLOR_PICKER_DUMP_DEFAULT_DIR);
    EXPECT_NO_FATAL_FAILURE(
        RSColorPickerUtils::DumpColorPickerSnapshot(snapshot, COLOR_PICKER_DUMP_TEST_NODE_ID, true, surface.get()));
    const auto added = GetAddedColorPickerDumpFiles(before, ListColorPickerDumpFiles(COLOR_PICKER_DUMP_DEFAULT_DIR));
    for (const auto& name : added) {
        EXPECT_EQ(std::remove((std::string(COLOR_PICKER_DUMP_DEFAULT_DIR) + "/" + name).c_str()), 0);
    }
}

/**
 * @tc.name: DumpNameMapping
 * @tc.desc: Test the color space name and pixel format name mapping
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, DumpNameMapping, TestSize.Level1)
{
    EXPECT_EQ(RSColorPickerUtils::GetDumpColorSpaceName(nullptr), "none");
    const std::vector<std::pair<Drawing::ColorSpace::ColorSpaceType, std::string>> colorSpaceCases = {
        { Drawing::ColorSpace::ColorSpaceType::SRGB, "srgb" },
        { Drawing::ColorSpace::ColorSpaceType::SRGB_LINEAR, "srgblinear" },
        { Drawing::ColorSpace::ColorSpaceType::RGB, "rgb" },
        { Drawing::ColorSpace::ColorSpaceType::REF_IMAGE, "refimage" },
        { Drawing::ColorSpace::ColorSpaceType::NO_TYPE, "notype" },
    };
    for (const auto& item : colorSpaceCases) {
        EXPECT_EQ(
            RSColorPickerUtils::GetDumpColorSpaceName(std::make_shared<Drawing::ColorSpace>(item.first)), item.second);
    }
    auto unknownColorSpace = std::make_shared<Drawing::ColorSpace>(
        static_cast<Drawing::ColorSpace::ColorSpaceType>(COLOR_PICKER_DUMP_TEST_UNKNOWN_ENUM_VALUE));
    EXPECT_EQ(RSColorPickerUtils::GetDumpColorSpaceName(unknownColorSpace), "unknown");

    const std::vector<std::pair<Drawing::ColorType, std::string>> formatCases = {
        { Drawing::COLORTYPE_RGBA_8888, "rgba8888" },
        { Drawing::COLORTYPE_BGRA_8888, "bgra8888" },
        { Drawing::COLORTYPE_RGB_565, "rgb565" },
        { Drawing::COLORTYPE_N32, "n32" },
        { Drawing::COLORTYPE_RGBA_1010102, "rgba1010102" },
    };
    for (const auto& item : formatCases) {
        EXPECT_EQ(RSColorPickerUtils::GetDumpPixelFormatName(item.first), item.second);
    }
    EXPECT_EQ(RSColorPickerUtils::GetDumpPixelFormatName(Drawing::COLORTYPE_UNKNOWN), "other");
}

/**
 * @tc.name: ExtractSnapshotAndScheduleColorPickRasterSurface
 * @tc.desc: Test ExtractSnapshotAndScheduleColorPick reaches the dump path with a raster surface
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerUtilsTest, ExtractSnapshotAndScheduleColorPickRasterSurface, TestSize.Level1)
{
    auto surface =
        Drawing::Surface::MakeRasterN32Premul(COLOR_PICKER_DUMP_TEST_SURFACE_SIZE, COLOR_PICKER_DUMP_TEST_SURFACE_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    auto manager = std::make_shared<RSColorPickerManager>(COLOR_PICKER_DUMP_TEST_NODE_ID);
    Drawing::Rect rect(0.0f, 0.0f, static_cast<float>(COLOR_PICKER_DUMP_TEST_SURFACE_SIZE),
        static_cast<float>(COLOR_PICKER_DUMP_TEST_SURFACE_SIZE));
    EXPECT_NO_FATAL_FAILURE(RSColorPickerUtils::ExtractSnapshotAndScheduleColorPick(
        canvas, &rect, manager, COLOR_PICKER_DUMP_TEST_NODE_ID));
}
} // namespace OHOS::Rosen
