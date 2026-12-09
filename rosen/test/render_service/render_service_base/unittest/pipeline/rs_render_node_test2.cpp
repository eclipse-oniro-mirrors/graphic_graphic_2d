/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include <gtest/gtest.h>
#include <parameters.h>

#include "animation/rs_render_curve_animation.h"
#include "modifier_ng/appearance/rs_alpha_render_modifier.h"
#include "modifier_ng/geometry/rs_transform_render_modifier.h"
#include "common/rs_obj_abs_geometry.h"
#include "drawable/rs_color_picker_drawable.h"
#include "drawable/rs_filter_drawable.h"
#include "drawable/rs_property_drawable_foreground.h"
#include "drawable/rs_property_drawable_background.h"
#include "effect/rs_render_filter_base.h"
#include "effect/rs_render_shape_base.h"
#include "offscreen_render/rs_offscreen_render_thread.h"
#include "params/rs_render_params.h"
#include "feature/filter_cache_manager/rs_filter_cache_manager.h"
#include "feature/filter_cache_manager/rs_filter_cache_planner.h"
#include "pipeline/rs_canvas_drawing_render_node.h"
#include "pipeline/rs_context.h"
#include "pipeline/rs_canvas_render_node.h"
#include "pipeline/rs_dirty_region_manager.h"
#include "pipeline/rs_logical_display_render_node.h"
#include "pipeline/rs_screen_render_node.h"
#include "pipeline/rs_render_node.h"
#include "pipeline/rs_union_render_node.h"
#include "property/rs_properties_painter.h"
#include "feature/color_picker/color_pick_alt_manager.h"
#include "feature/color_picker/rs_persistent_contrast_color_scheme.h"
#include "feature/persistent_property/rs_persistent_property_manager.h"
#include "feature/window_keyframe/rs_window_keyframe_render_node.h"
#include "render_thread/rs_render_thread_visitor.h"
#include "pipeline/rs_root_render_node.h"
#include "pipeline/rs_surface_render_node.h"
#include "skia_adapter/skia_canvas.h"
using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
const std::string OUT_STR3 =
    ", Parent [null], Name [SurfaceNode], hasConsumer: 0, Alpha: 1.000000, Visible: 1, VisibleRegion [Empty], "
    "OpaqueRegion [Empty], OcclusionBg: 0, IsContainerTransparent: 0, SpecialLayer: 0, surfaceType: 0, "
    "ContainerConfig: [outR: 0 inR: 0 x: 0 y: 0 w: 0 h: 0], colorSpace: 4, uifirstColorGamut: 4"
    ", isSurfaceBufferOpaque: 0";
const std::string OUT_STR4 = ", Visible: 1, Size: [-inf, -inf], EnableRender: 1";
const std::string OUT_STR5 = ", skipLayer: 0";
const Rect DEFAULT_RECT = { 0, 0, 200, 200 };
const RectF DEFAULT_SELF_DRAW_RECT = { 0, 0, 200, 200 };

const int DEFAULT_NODE_ID = 1;

class RSRenderNodeDrawableAdapterBoy : public DrawableV2::RSRenderNodeDrawableAdapter {
public:
    explicit RSRenderNodeDrawableAdapterBoy(std::shared_ptr<const RSRenderNode> node)
        : RSRenderNodeDrawableAdapter(std::move(node))
    {
        renderParams_ = std::make_unique<RSRenderParams>(renderNode_.lock()->GetId());
    }
    ~RSRenderNodeDrawableAdapterBoy() override = default;

    void Draw(Drawing::Canvas& canvas) override
    {
        printf("Draw:GetRecordingState: %d \n", canvas.GetRecordingState());
    }
};

class RSRenderNodeTest2 : public testing::Test {
public:
    constexpr static float floatData[] = {
        0.0f,
        485.44f,
        -34.4f,
        std::numeric_limits<float>::max(),
        std::numeric_limits<float>::min(),
    };
    static inline BufferRequestConfig requestConfig = {
        .width = 200,
        .height = 200,
        .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA,
        .timeout = 0,
        .colorGamut = GraphicColorGamut::GRAPHIC_COLOR_GAMUT_DCI_P3,
    };

    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static inline NodeId id;
    static inline std::weak_ptr<RSContext> context = {};
    static inline RSPaintFilterCanvas* canvas_;
    static inline Drawing::Canvas drawingCanvas_;
};

void RSRenderNodeTest2::SetUpTestCase()
{
    canvas_ = new RSPaintFilterCanvas(&drawingCanvas_);
}
void RSRenderNodeTest2::TearDownTestCase()
{
    delete canvas_;
    canvas_ = nullptr;
}
void RSRenderNodeTest2::SetUp() {}
void RSRenderNodeTest2::TearDown() {}
/**
 * @tc.name: Process
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, Process, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSNodeVisitor> visitor = nullptr;
    node.Process(visitor);
    visitor = std::make_shared<RSRenderThreadVisitor>();
    node.Process(visitor);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: SendCommandFromRT
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, SendCommandFromRT, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::unique_ptr<RSCommand> command;
    NodeId nodeId = 0;
    node.SendCommandFromRT(command, nodeId);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: InternalRemoveSelfFromDisappearingChildren
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, InternalRemoveSelfFromDisappearingChildren, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.InternalRemoveSelfFromDisappearingChildren();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: DestroyRSRenderNode
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, DestroyRSRenderNode, TestSize.Level1)
{
    RSRenderNode node(id, context);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: FallbackAnimationsToRoot
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, FallbackAnimationsToRoot, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.FallbackAnimationsToRoot();
    node.FallbackAnimationsToRoot();
    node.FallbackAnimationsToRoot();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: ActivateDisplaySync
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, ActivateDisplaySync, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.ActivateDisplaySync();
    node.displaySync_ = std::make_unique<RSRenderDisplaySync>(id);
    node.ActivateDisplaySync();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateDisplaySyncRange
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateDisplaySyncRange, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.UpdateDisplaySyncRange();
    node.displaySync_ = std::make_unique<RSRenderDisplaySync>(1);
    node.UpdateDisplaySyncRange();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: Animate
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, Animate, TestSize.Level1)
{
    RSRenderNode node(id, context);
    int64_t timestamp = 4;
    int64_t period = 2;
    bool isDisplaySyncEnabled = true;
    int64_t leftDelayTime = 0;
    node.Animate(timestamp, leftDelayTime, period, isDisplaySyncEnabled);
    node.displaySync_ = std::make_unique<RSRenderDisplaySync>(1);
    node.Animate(timestamp, leftDelayTime, period, isDisplaySyncEnabled);
    auto context_shared = std::make_shared<RSContext>();
    std::weak_ptr<RSContext> context2 = context_shared;
    RSRenderNode node2(id, context2);
    node2.Animate(timestamp, leftDelayTime, period, isDisplaySyncEnabled);
    RSSurfaceRenderNode node3(id, context2);
    node3.Animate(timestamp, leftDelayTime, period, isDisplaySyncEnabled);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: IsClipBound
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, IsClipBound, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.IsClipBound();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: GetStagingRenderParams
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, GetStagingRenderParams, TestSize.Level1)
{
    RSRenderNode node(id, context);
    ASSERT_EQ(node.GetStagingRenderParams(), nullptr);
}

/**
 * @tc.name: CollectAndUpdateLocalShadowRect
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, CollectAndUpdateLocalShadowRect, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.CollectAndUpdateLocalShadowRect();
    RSDrawableSlot slot = RSDrawableSlot::SHADOW;
    node.dirtySlots_.insert(slot);
    node.CollectAndUpdateLocalShadowRect();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: CollectAndUpdateLocalOutlineRect
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, CollectAndUpdateLocalOutlineRect, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.CollectAndUpdateLocalOutlineRect();
    RSDrawableSlot slot = RSDrawableSlot::OUTLINE;
    node.dirtySlots_.insert(slot);
    node.CollectAndUpdateLocalOutlineRect();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateBufferDirtyRegion
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateBufferDirtyRegion, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.UpdateBufferDirtyRegion();
    RectI dirtyRect{0, 0, 1000, 1000};
    RectI drawRegion{0, 0, 1000, 1000};
    node.UpdateBufferDirtyRegion(dirtyRect, drawRegion);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateBufferDirtyRegion005
 * @tc.desc: test UpdateBufferDirtyRegion when buffer size changed
 * @tc.type: FUNC
 * @tc.require: issue21097
 */
HWTEST_F(RSRenderNodeTest2, UpdateBufferDirtyRegion005, TestSize.Level1)
{
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(0);
    ASSERT_TRUE(surfaceNode->GetRSSurfaceHandler() != nullptr);
    auto buffer = SurfaceBuffer::Create();
    auto ret = buffer->Alloc(requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);

    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = buffer;
    ASSERT_TRUE(surfaceNode->GetRSSurfaceHandler()->GetBuffer() != nullptr);
    surfaceNode->GetRSSurfaceHandler()->bufferSizeChanged_ = true;
    surfaceNode->selfDrawRect_ = DEFAULT_SELF_DRAW_RECT;
    surfaceNode->UpdateBufferDirtyRegion();
}

/**
 * @tc.name: UpdateBufferDirtyRegion006
 * @tc.desc: test UpdateBufferDirtyRegion when bufferDropped is true and bufferSizeChanged is false
 * @tc.type: FUNC
 * @tc.require: issue23825
 */
HWTEST_F(RSRenderNodeTest2, UpdateBufferDirtyRegion006, TestSize.Level1)
{
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(0);
    ASSERT_TRUE(surfaceNode->GetRSSurfaceHandler() != nullptr);
    auto buffer = SurfaceBuffer::Create();
    auto ret = buffer->Alloc(requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);

    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = buffer;
    ASSERT_TRUE(surfaceNode->GetRSSurfaceHandler()->GetBuffer() != nullptr);
    surfaceNode->GetRSSurfaceHandler()->bufferSizeChanged_ = false;
    surfaceNode->GetRSSurfaceHandler()->bufferDropped_ = true;
    surfaceNode->selfDrawRect_ = DEFAULT_SELF_DRAW_RECT;
    surfaceNode->UpdateBufferDirtyRegion();
    ASSERT_TRUE(surfaceNode->GetRSSurfaceHandler()->GetBufferDropped() == false);
}

/**
 * @tc.name: UpdateBufferDirtyRegion007
 * @tc.desc: test UpdateBufferDirtyRegion when both bufferSizeChanged and bufferDropped are true
 * @tc.type: FUNC
 * @tc.require: issue23825
 */
HWTEST_F(RSRenderNodeTest2, UpdateBufferDirtyRegion007, TestSize.Level1)
{
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(0);
    ASSERT_TRUE(surfaceNode->GetRSSurfaceHandler() != nullptr);
    auto buffer = SurfaceBuffer::Create();
    auto ret = buffer->Alloc(requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);

    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = buffer;
    ASSERT_TRUE(surfaceNode->GetRSSurfaceHandler()->GetBuffer() != nullptr);
    surfaceNode->GetRSSurfaceHandler()->bufferSizeChanged_ = true;
    surfaceNode->GetRSSurfaceHandler()->bufferDropped_ = true;
    surfaceNode->selfDrawRect_ = DEFAULT_SELF_DRAW_RECT;
    surfaceNode->UpdateBufferDirtyRegion();
    ASSERT_TRUE(surfaceNode->GetRSSurfaceHandler()->GetBufferDropped() == false);
}

/**
 * @tc.name: UpdateBufferDirtyRegion008
 * @tc.desc: test UpdateBufferDirtyRegion when both bufferSizeChanged and bufferDropped are false
 *           should not reset dirty rect, should fall through to damageRegion logic
 * @tc.type: FUNC
 * @tc.require: issue23825
 */
HWTEST_F(RSRenderNodeTest2, UpdateBufferDirtyRegion008, TestSize.Level1)
{
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(0);
    ASSERT_TRUE(surfaceNode->GetRSSurfaceHandler() != nullptr);
    auto buffer = SurfaceBuffer::Create();
    auto ret = buffer->Alloc(requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);

    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = buffer;
    ASSERT_TRUE(surfaceNode->GetRSSurfaceHandler()->GetBuffer() != nullptr);
    surfaceNode->GetRSSurfaceHandler()->bufferSizeChanged_ = false;
    surfaceNode->GetRSSurfaceHandler()->bufferDropped_ = false;
    surfaceNode->GetRSSurfaceHandler()->buffer_.damageRect = DEFAULT_RECT;
    surfaceNode->selfDrawRect_ = DEFAULT_SELF_DRAW_RECT;
    surfaceNode->UpdateBufferDirtyRegion();
    ASSERT_TRUE(surfaceNode->GetRSSurfaceHandler()->GetBufferDropped() == false);
}

/**
 * @tc.name: UpdateSelfDrawRect
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateSelfDrawRect, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.UpdateSelfDrawRect();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: GetSelfDrawRect
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, GetDrawRect, TestSize.Level1)
{
    RSRenderNode node(id, context);
    ASSERT_EQ(node.GetSelfDrawRect(), node.selfDrawRect_);
    ASSERT_EQ(node.GetAbsDrawRect(), node.absDrawRect_);
}

/**
 * @tc.name: GetHDRBrightness
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, GetHDRBrightness, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.GetHDRBrightness();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateAbsDirtyRegion001
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateAbsDirtyRegion001, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    RectI clipRect{0, 0, 1000, 1000};
    node.UpdateAbsDirtyRegion(*rsDirtyManager, clipRect);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateAbsDirtyRegion002
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateAbsDirtyRegion002, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    RectI clipRect{0, 0, 1000, 1000};
    node.SetHasSurfaceBuffer(true);
    node.absDrawRect_ = {1, 2, 3, 4};
    node.oldAbsDrawRect_ = {2, 2, 3, 4};
    node.UpdateAbsDirtyRegion(*rsDirtyManager, clipRect);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateAbsDirtyRegion003
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateAbsDirtyRegion003, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    RectI clipRect{0, 0, 1000, 1000};
    node.SetHasSurfaceBuffer(true);
    node.absDrawRect_ = {1, 2, 3, 4};
    node.oldAbsDrawRect_ = {2, 2, 3, 4};
    node.shouldPaint_ = false;
    node.isLastVisible_ = true;
    node.UpdateAbsDirtyRegion(*rsDirtyManager, clipRect);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateAbsDirtyRegion004
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateAbsDirtyRegion004, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    RectI clipRect{0, 0, 1000, 1000};
    node.SetHasSurfaceBuffer(true);
    node.absDrawRect_ = {1, 2, 3, 4};
    node.oldAbsDrawRect_ = {2, 2, 3, 4};
    node.shouldPaint_ = true;
    node.isLastVisible_ = true;
    node.UpdateAbsDirtyRegion(*rsDirtyManager, clipRect);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateDrawRectAndDirtyRegion001
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateDrawRectAndDirtyRegion001, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    RectI clipRect{0, 0, 1000, 1000};
    Drawing::Matrix matrix;
    node.SetDirty();
    ASSERT_EQ(node.UpdateDrawRectAndDirtyRegion(*rsDirtyManager, false, clipRect, matrix), true);
}

/**
 * @tc.name: UpdateDrawRectAndDirtyRegion002
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateDrawRectAndDirtyRegion002, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    RectI clipRect{0, 0, 1000, 1000};
    Drawing::Matrix matrix;
    node.SetDirty();
    auto& properties = node.GetMutableRenderProperties();
    properties.clipToBounds_ = true;
    properties.clipToFrame_ = true;
    properties.geoDirty_ = true;
    node.dirtyStatus_ = RSRenderNode::NodeDirty::DIRTY;
    node.SetHasSurfaceBuffer(true);
    node.srcOrClipedAbsDrawRectChangeFlag_ = true;
    node.shouldPaint_ = true;
    node.isLastVisible_ = true;
    ASSERT_EQ(node.UpdateDrawRectAndDirtyRegion(*rsDirtyManager, false, clipRect, matrix), true);
}

/**
 * @tc.name: UpdateDrawRectAndDirtyRegion003
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, UpdateDrawRectAndDirtyRegion003, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    RectI clipRect{0, 0, 1000, 1000};
    Drawing::Matrix matrix;
    auto& properties = node.GetMutableRenderProperties();
    properties.clipToBounds_ = true;
    properties.clipToFrame_ = true;
    properties.geoDirty_ = true;
    node.srcOrClipedAbsDrawRectChangeFlag_ = true;
    node.shouldPaint_ = true;
    node.isLastVisible_ = true;
    ASSERT_EQ(node.UpdateDrawRectAndDirtyRegion(*rsDirtyManager, false, clipRect, matrix), true);
}

/**
 * @tc.name: UpdateDrawRect001
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateDrawRect001, TestSize.Level1)
{
    RSRenderNode node(id, context);
    RectI clipRect{0, 0, 1000, 1000};
    Drawing::Matrix matrix;
    RSRenderNode parentNode(id + 1, context);
    bool accumGeoDirty = true;
    auto parent = node.GetCurCloneNodeParent().lock();
    if (parent == nullptr) {
        parent = node.GetParent().lock();
    }
    node.UpdateDrawRect(accumGeoDirty, clipRect, matrix, parent);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateDrawRect002
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateDrawRect002, TestSize.Level1)
{
    RSRenderNode node(id, context);
    RectI clipRect{0, 0, 1000, 1000};
    Drawing::Matrix matrix;
    auto& properties = node.GetMutableRenderProperties();
    properties.sandbox_ = std::make_unique<Sandbox>();
    bool accumGeoDirty = true;
    auto parent = node.GetCurCloneNodeParent().lock();
    if (parent == nullptr) {
        parent = node.GetParent().lock();
    }
    node.UpdateDrawRect(accumGeoDirty, clipRect, matrix, parent);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateDirtyRegionInfoForDFX001
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateDirtyRegionInfoForDFX001, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    auto& properties = node.GetMutableRenderProperties();
    properties.drawRegion_ = std::make_shared<RectF>();
    node.UpdateDirtyRegionInfoForDFX(*rsDirtyManager);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateDirtyRegionInfoForDFX002
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateDirtyRegionInfoForDFX002, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    node.UpdateDirtyRegionInfoForDFX(*rsDirtyManager);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: Update001
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, Update001, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    std::shared_ptr<RSRenderNode> parentNode;
    RectI clipRect{0, 0, 1000, 1000};
    node.shouldPaint_ = false;
    node.isLastVisible_ = false;
    bool parentDirty = true;
    ASSERT_EQ(node.Update(*rsDirtyManager, parentNode, parentDirty, clipRect), false);
}

/**
 * @tc.name: GetMutableRenderProperties
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, GetMutableRenderProperties, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.GetMutableRenderProperties();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: GetMutableRenderProperties001
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateBufferDirtyRegion001, TestSize.Level1)
{
    RSRenderNode node(id, context);
    RectI dirtyRect{0, 0, 1000, 1000};
    RectI drawRegion{0, 0, 1000, 1000};
    ASSERT_EQ(node.UpdateBufferDirtyRegion(dirtyRect, drawRegion), false);
}

/**
 * @tc.name: IsSelfDrawingNode
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, IsSelfDrawingNodeAndDirty, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.HasSurfaceBuffer();
    node.IsDirty();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: SubTreeDirty
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, SubTreeDirty, TestSize.Level1)
{
    RSRenderNode node(id, context);
    bool val = true;
    node.SetSubTreeDirty(val);
    ASSERT_TRUE(node.isSubTreeDirty_);
    node.IsSubTreeDirty();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: SetParentSubTreeDirty
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, SetParentSubTreeDirty, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.SetParentSubTreeDirty();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: IsContentDirty
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, IsContentDirty, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.IsContentDirty();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: MapAndUpdateChildrenRect001
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, MapAndUpdateChildrenRect001, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.shouldPaint_ = true;
    node.MapAndUpdateChildrenRect();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: MapAndUpdateChildrenRect002
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, MapAndUpdateChildrenRect002, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.shouldPaint_ = false;
    node.selfDrawRect_ = {0, 0, 1000, 1000};
    node.MapAndUpdateChildrenRect();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: MapAndUpdateChildrenRect003
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, MapAndUpdateChildrenRect003, TestSize.Level1)
{
    std::shared_ptr<RSRenderNode> nodeTest = std::make_shared<RSRenderNode>(0);
    std::shared_ptr<RSSurfaceRenderNode> surfaceNode = std::make_shared<RSSurfaceRenderNode>(1);

    surfaceNode->shouldPaint_ = true;
    auto& properties = nodeTest->GetMutableRenderProperties();
    properties.SetClipToFrame(true);
    surfaceNode->selfDrawRect_ = {0, 0, 1000, 1100};
    surfaceNode->childrenRect_ = {0, 0, 1000, 1000};
    nodeTest->selfDrawRect_ = {0, 0, 1000, 800};
    surfaceNode->parent_ = nodeTest;
    surfaceNode->MapAndUpdateChildrenRect();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: MapAndUpdateChildrenRect004
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, MapAndUpdateChildrenRect004, TestSize.Level1)
{
    std::shared_ptr<RSRenderNode> nodeTest = std::make_shared<RSRenderNode>(0);
    std::shared_ptr<RSSurfaceRenderNode> surfaceNode = std::make_shared<RSSurfaceRenderNode>(1);

    surfaceNode->shouldPaint_ = true;
    auto& properties = nodeTest->GetMutableRenderProperties();
    properties.SetClipToFrame(false);
    surfaceNode->selfDrawRect_ = {0, 0, 1000, 1100};
    surfaceNode->childrenRect_ = {0, 0, 1000, 1000};
    nodeTest->selfDrawRect_ = {0, 0, 1000, 800};
    surfaceNode->parent_ = nodeTest;
    surfaceNode->MapAndUpdateChildrenRect();
    ASSERT_TRUE(true);
}
/**
 * @tc.name: MapAndUpdateChildrenRect005
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueIAM93Q
 */
HWTEST_F(RSRenderNodeTest2, MapAndUpdateChildrenRect005, TestSize.Level1)
{
    std::shared_ptr<RSRenderNode> parentNode = std::make_shared<RSBaseRenderNode>(id, context);
    std::shared_ptr<RSRenderNode> inNode = std::make_shared<RSBaseRenderNode>(id + 1, context);
    std::shared_ptr<RSRenderNode> outNode = std::make_shared<RSBaseRenderNode>(id + 2, context);
    auto sharedTransitionParam = std::make_shared<SharedTransitionParam>(inNode, outNode, true);
    parentNode->GetRenderProperties().GetBoundsGeometry()->absMatrix_ = Drawing::Matrix();
    inNode->parent_ = parentNode;
    inNode->shouldPaint_ = true;
    inNode->GetMutableRenderProperties().sandbox_ = std::make_unique<Sandbox>();
    Vector2f vec2f(1.0f, 1.0f);
    inNode->GetMutableRenderProperties().sandbox_->position_ = vec2f;
    inNode->SetSharedTransitionParam(sharedTransitionParam);
    inNode->selfDrawRect_ = {0, 0, 1000, 1000};
    inNode->MapAndUpdateChildrenRect();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: GetFilterCachedRegionAndHasBlurFilter
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, GetFilterCachedRegionAndHasBlurFilter, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.GetFilterCachedRegion();
    node.HasBlurFilter();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateLastFilterCacheRegion
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateLastFilterCacheRegion, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.UpdateLastFilterCacheRegion();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: GetAbsMatrixReverse001
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, GetAbsMatrixReverse001, TestSize.Level1)
{
    RSRenderNode node(id, context);
    RSBaseRenderNode rootNode(id + 1, context);
    Drawing::Matrix absMatrix;
    node.GetAbsMatrixReverse(rootNode, absMatrix);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: GetAbsMatrixReverse002
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, GetAbsMatrixReverse002, TestSize.Level1)
{
    RSRenderNode node(id, context);
    RSBaseRenderNode rootNode(id + 1, context);
    Drawing::Matrix absMatrix;
    node.GetAbsMatrixReverse(rootNode, absMatrix);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateFilterRegionInSkippedSubTree001
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateFilterRegionInSkippedSubTree001, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    RSBaseRenderNode subTreeRoot(id + 1, context);
    RectI filterRect{0, 0, 1000, 1000};
    RectI clipRect{0, 0, 1000, 1000};
    node.UpdateFilterRegionInSkippedSubTree(*rsDirtyManager, subTreeRoot, filterRect, clipRect, clipRect);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateFilterRegionInSkippedSubTree002
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateFilterRegionInSkippedSubTree002, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    RSBaseRenderNode subTreeRoot(id + 1, context);
    RectI filterRect{0, 0, 1000, 1000};
    node.lastFilterRegion_ = filterRect;
    RectI clipRect{0, 0, 1000, 1000};
    node.UpdateFilterRegionInSkippedSubTree(*rsDirtyManager, subTreeRoot, filterRect, clipRect, clipRect);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateFilterRegionInSkippedSubTree003
 * @tc.desc: test UpdateFilterRegionInSkippedSubTree with boundsGeometry not null and GetAbsMatrixReverse success
 * @tc.type: FUNC
 * @tc.require: issue22644
 */
HWTEST_F(RSRenderNodeTest2, UpdateFilterRegionInSkippedSubTree003, TestSize.Level1)
{
    // init tree state.
    auto node = std::make_shared<RSRenderNode>(id, context);
    node->GetMutableRenderProperties().boundsGeo_ = std::make_shared<RSObjAbsGeometry>();
    auto subTreeRoot = std::make_shared<RSRenderNode>(id + 1, context);
    subTreeRoot->GetMutableRenderProperties().boundsGeo_ = std::make_shared<RSObjAbsGeometry>();
    auto parentNode = std::make_shared<RSRenderNode>(id + 2, context);
    parentNode->GetMutableRenderProperties().boundsGeo_ = std::make_shared<RSObjAbsGeometry>();
    parentNode->AddChild(node);
    subTreeRoot->AddChild(parentNode);

    // assign matrix.
    auto& nodeMatrix = node->GetMutableRenderProperties().boundsGeo_->matrix_;
    auto& nodeAbsMatrix = node->GetMutableRenderProperties().boundsGeo_->absMatrix_;
    auto& parentNodeMatrix = parentNode->GetMutableRenderProperties().boundsGeo_->matrix_;
    auto& subTreeRootAbsMatrix = subTreeRoot->GetMutableRenderProperties().boundsGeo_->absMatrix_;

    Drawing::Matrix identityMatrix;
    nodeMatrix = identityMatrix;
    nodeAbsMatrix = identityMatrix;
    parentNodeMatrix = identityMatrix;
    subTreeRootAbsMatrix = identityMatrix;
    subTreeRootAbsMatrix->SetScale(100.0f, 100.0f);

    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    RectI filterRect;
    RectI clipRect;
    node->UpdateFilterRegionInSkippedSubTree(*rsDirtyManager, *subTreeRoot, filterRect, clipRect, clipRect);
    ASSERT_NE(nodeAbsMatrix->Get(0), identityMatrix.Get(0));
}

/**
 * @tc.name: FilterRectMergeDirtyRectInSkippedSubtree001
 * @tc.desc: test FilterRectMergeDirtyRectInSkippedSubtree last filter region is equal to filterRect
 * @tc.type: FUNC
 * @tc.require: issue21301
 */
HWTEST_F(RSRenderNodeTest2, FilterRectMergeDirtyRectInSkippedSubtree001, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    RectI filterRect{0, 0, 1000, 1000};
    node.lastFilterRegion_ = filterRect;
    node.FilterRectMergeDirtyRectInSkippedSubtree(*rsDirtyManager, filterRect);
    EXPECT_FALSE(node.isDirtyRegionUpdated_);
    EXPECT_TRUE(rsDirtyManager->GetCurrentFrameDirtyRegion().IsEmpty());
}

/**
 * @tc.name: FilterRectMergeDirtyRectInSkippedSubtree002
 * @tc.desc: test FilterRectMergeDirtyRectInSkippedSubtree last filter region is not equal to filterRect
 * @tc.type: FUNC
 * @tc.require: issue21301
 */
HWTEST_F(RSRenderNodeTest2, FilterRectMergeDirtyRectInSkippedSubtree002, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    RectI filterRect{1000, 1000, 1500, 1500};
    node.lastFilterRegion_ = RectI(0, 0, 500, 500);
    node.FilterRectMergeDirtyRectInSkippedSubtree(*rsDirtyManager, filterRect);
    EXPECT_TRUE(node.isDirtyRegionUpdated_);
    EXPECT_EQ(rsDirtyManager->GetCurrentFrameDirtyRegion(), filterRect);
}

/**
 * @tc.name: CheckBlurFilterCacheNeedForceClearOrSave
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, CheckBlurFilterCacheNeedForceClearOrSave, TestSize.Level1)
{
    RSRenderNode node(id, context);
    bool rotationChanged = true;
    bool rotationStatusChanged = true;
    auto& properties = node.GetMutableRenderProperties();
    properties.GetEffectProperties().SetBackgroundFilter(std::make_shared<RSFilter>());
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());
    node.CheckBlurFilterCacheNeedForceClearOrSave(rotationChanged, rotationStatusChanged);
    rotationStatusChanged = false;
    node.CheckBlurFilterCacheNeedForceClearOrSave(rotationChanged, rotationStatusChanged);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: IsForceClearOrUseFilterCache
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, IsForceClearOrUseFilterCache, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_EQ(node.IsForceClearOrUseFilterCache(filterDrawable), false);
    // cachePlanner is nullptr: should return false
    filterDrawable->cachePlanner_ = nullptr;
    ASSERT_EQ(node.IsForceClearOrUseFilterCache(filterDrawable), false);
    EXPECT_EQ(filterDrawable->GetCachePlanner(), nullptr);
}

/**
 * @tc.name: MarkFilterStatusChanged
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, MarkFilterStatusChanged, TestSize.Level1)
{
    RSRenderNode node(id, context);
    bool isForeground = true;
    bool isFilterRegionChanged = true;
    std::shared_ptr<DrawableV2::RSFilterDrawable> nullDrawable = nullptr;
    node.MarkFilterStatusChanged(nullDrawable, isForeground, isFilterRegionChanged);
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    node.MarkFilterStatusChanged(filterDrawable, isForeground, isFilterRegionChanged);
    isFilterRegionChanged = false;
    node.MarkFilterStatusChanged(filterDrawable, isForeground, isFilterRegionChanged);
    isForeground = false;
    node.MarkFilterStatusChanged(filterDrawable, isForeground, isFilterRegionChanged);
    isForeground = true;
    filterDrawable = std::make_shared<DrawableV2::RSCompositingFilterDrawable>();
    node.MarkFilterStatusChanged(filterDrawable, isForeground, isFilterRegionChanged);

    // cachePlanner is nullptr: flag should still be set, planner access skipped
    std::shared_ptr<DrawableV2::RSFilterDrawable> nullPlannerDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    nullPlannerDrawable->cachePlanner_ = nullptr;
    node.backgroundFilterRegionChanged_ = false;
    node.MarkFilterStatusChanged(nullPlannerDrawable, false, true);
    EXPECT_TRUE(node.backgroundFilterRegionChanged_);
    EXPECT_EQ(nullPlannerDrawable->GetCachePlanner(), nullptr);
}

/**
 * @tc.name: GetFilterDrawable
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, GetFilterDrawable, TestSize.Level1)
{
    RSRenderNode node(id, context);
    bool isForeground = true;
    node.GetFilterDrawable(isForeground);
    isForeground = false;
    node.GetFilterDrawable(isForeground);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateFilterCacheWithBelowDirty001
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateFilterCacheWithBelowDirty001, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    node.UpdateFilterCacheWithBelowDirty(Occlusion::Rect(rsDirtyManager->GetCurrentFrameDirtyRegion()),
        RSDrawableSlot::COMPOSITING_FILTER);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateFilterCacheWithBelowDirty002
 * @tc.desc: test UpdateFilterCacheWithBelowDirty
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, UpdateFilterCacheWithBelowDirty002, TestSize.Level1)
{
    RSRenderNode node(id, context);
    auto backgroundFilterDrawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    node.GetDrawableVec(__func__)[static_cast<uint32_t>(RSDrawableSlot::BACKGROUND_FILTER)] =
        backgroundFilterDrawable;
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    rsDirtyManager->MergeDirtyRect(RectI(0, 0, 10, 10));
    backgroundFilterDrawable->lastStagingVisibleRectInfo_ =
        std::make_unique<DrawableV2::RSFilterDrawable::FilterVisibleRectInfo>();
    backgroundFilterDrawable->lastStagingVisibleRectInfo_->snapshotRect_ = RectI(20, 20, 100, 100);
    node.UpdateFilterCacheWithBelowDirty(Occlusion::Rect(rsDirtyManager->GetCurrentFrameDirtyRegion()),
        RSDrawableSlot::BACKGROUND_FILTER);
    EXPECT_FALSE(node.backgroundFilterBelowDirty_);
    rsDirtyManager->MergeDirtyRect(RectI(20, 20, 100, 100));
    node.UpdateFilterCacheWithBelowDirty(Occlusion::Rect(rsDirtyManager->GetCurrentFrameDirtyRegion()),
        RSDrawableSlot::BACKGROUND_FILTER);
    EXPECT_TRUE(node.backgroundFilterBelowDirty_);
}

/**
 * @tc.name: UpdateFilterCacheWithBelowDirty003
 * @tc.desc: test UpdateFilterCacheWithBelowDirty
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, UpdateFilterCacheWithBelowDirty003, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(id, context);
    ASSERT_NE(node, nullptr);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    ASSERT_NE(rsDirtyManager, nullptr);

    // disable filter cache
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(false);
    EXPECT_FALSE(RSFilterCacheManager::IsFilterCacheEnabled());
    node->UpdateFilterCacheWithBelowDirty(Occlusion::Rect(rsDirtyManager->GetCurrentFrameDirtyRegion()),
        RSDrawableSlot::COMPOSITING_FILTER);
    // re-enable
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(true);
    EXPECT_TRUE(RSFilterCacheManager::IsFilterCacheEnabled());
    node->UpdateFilterCacheWithBelowDirty(Occlusion::Rect(rsDirtyManager->GetCurrentFrameDirtyRegion()),
        RSDrawableSlot::COMPOSITING_FILTER);
}

/**
 * @tc.name: UpdateFilterCacheWithSelfDirty
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateFilterCacheWithSelfDirty, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    auto& properties = node.GetMutableRenderProperties();
    properties.GetEffectProperties().SetBackgroundFilter(std::make_shared<RSFilter>());
    properties.GetEffectProperties().GetFilterEffect().materialFilter_ = std::make_shared<RSFilter>();
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());
    node.UpdateFilterCacheWithSelfDirty();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateFilterCacheWithSelfDirty002
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueIB0UQV
 */
HWTEST_F(RSRenderNodeTest2, UpdateFilterCacheWithSelfDirty002, TestSize.Level1)
{
    ASSERT_TRUE(RSFilterCacheManager::IsFilterCacheEnabled());
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    auto& properties = node.GetMutableRenderProperties();
    properties.GetEffectProperties().GetNodesEffect().needDrawBehindWindow_ = true;
    RectI inRegion(10, 10, 20, 20);
    RectI outRegion(90, 90, 110, 110);
    RectI lastRegion(0, 0, 100, 100);
    node.GetFilterRegionInfo().filterRegion_ = inRegion;
    node.GetFilterRegionInfo().defaultFilterRegion_ = inRegion;
    node.lastFilterRegion_ = lastRegion;
    node.UpdateFilterCacheWithSelfDirty();
    node.GetFilterRegionInfo().filterRegion_ = outRegion;
    node.GetFilterRegionInfo().defaultFilterRegion_ = outRegion;
    node.UpdateFilterCacheWithSelfDirty();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateFilterCacheWithSelfDirty003
 * @tc.desc: test UpdateFilterCacheWithSelfDirty
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, UpdateFilterCacheWithSelfDirty003, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    node.GetDrawableVec(__func__)[static_cast<uint32_t>(RSDrawableSlot::BACKGROUND_FILTER)] =
        filterDrawable;
    node.GetDrawableVec(__func__)[static_cast<uint32_t>(RSDrawableSlot::COMPOSITING_FILTER)] =
        filterDrawable;

    auto& properties = node.GetMutableRenderProperties();
    properties.GetEffectProperties().SetBackgroundFilter(std::make_shared<RSFilter>());
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());

    RectI snapshotRect(20, 20, 100, 100);
    RectI lastSnapshotRect(20, 20, 30, 30);
    filterDrawable->lastStagingVisibleRectInfo_ =
        std::make_unique<DrawableV2::RSFilterDrawable::FilterVisibleRectInfo>();
    filterDrawable->lastStagingVisibleRectInfo_->snapshotRect_ = snapshotRect;
    filterDrawable->stagingVisibleRectInfo_ = std::make_unique<DrawableV2::RSFilterDrawable::FilterVisibleRectInfo>();
    filterDrawable->stagingVisibleRectInfo_->snapshotRect_ = snapshotRect;

    node.UpdateFilterCacheWithSelfDirty();
}

/**
 * @tc.name: UpdateFilterCacheWithSelfDirty004
 * @tc.desc: test UpdateFilterCacheWithSelfDirty
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, UpdateFilterCacheWithSelfDirty004, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(id, context);
    ASSERT_NE(node, nullptr);
    // disable filter cache
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(false);
    EXPECT_FALSE(RSFilterCacheManager::IsFilterCacheEnabled());
    node->UpdateFilterCacheWithSelfDirty();
    // re-enable
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(true);
    EXPECT_TRUE(RSFilterCacheManager::IsFilterCacheEnabled());
    node->UpdateFilterCacheWithSelfDirty();
}

/**
 * @tc.name: UpdatePendingPurgeFilterDirtyRect001
 * @tc.desc: test pendingPurgeFilterRegion not intersect with node filter rect and not pendingPurge
 * @tc.type: FUNC
 * @tc.require: issue20473
 */
HWTEST_F(RSRenderNodeTest2, UpdatePendingPurgeFilterDirtyRect001, TestSize.Level1)
{
    RSRenderNode node(id, context);
    auto& geoPtr = node.renderProperties_.boundsGeo_;
    geoPtr = std::make_shared<RSObjAbsGeometry>();
    RectI rect(50, 50, 100, 100);
    geoPtr->absRect_ = rect;

    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    rsDirtyManager->GetFilterCollector().AddPendingPurgeFilterRegion(Occlusion::Region(Occlusion::Rect(0, 0, 10, 10)));
    node.UpdatePendingPurgeFilterDirtyRect(*rsDirtyManager, RSDrawableSlot::BACKGROUND_FILTER);

    EXPECT_FALSE(node.backgroundFilterBelowDirty_);
    const auto& pendingPurgeFilterRegion = rsDirtyManager->GetFilterCollector().GetPendingPurgeFilterRegion();
    auto filterRegion = Occlusion::Region(node.GetFilterRect());
    EXPECT_FALSE(filterRegion.Sub(pendingPurgeFilterRegion).IsEmpty());

    // cachePlanner is nullptr: should skip pending purge handling
    auto nullPlannerDrawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    nullPlannerDrawable->cachePlanner_ = nullptr;
    node.GetDrawableVec(__func__)[static_cast<uint32_t>(RSDrawableSlot::BACKGROUND_FILTER)] = nullPlannerDrawable;
    node.UpdatePendingPurgeFilterDirtyRect(*rsDirtyManager, RSDrawableSlot::BACKGROUND_FILTER);
    EXPECT_EQ(nullPlannerDrawable->GetCachePlanner(), nullptr);
    EXPECT_FALSE(node.backgroundFilterBelowDirty_);
}

/**
 * @tc.name: UpdatePendingPurgeFilterDirtyRect002
 * @tc.desc: test pendingPurgeFilterRegion intersect with node filter rect and pendingPurge
 * @tc.type: FUNC
 * @tc.require: issue20473
 */
HWTEST_F(RSRenderNodeTest2, UpdatePendingPurgeFilterDirtyRect002, TestSize.Level1)
{
    RSRenderNode node(id, context);
    auto& geoPtr = node.renderProperties_.boundsGeo_;
    geoPtr = std::make_shared<RSObjAbsGeometry>();
    RectI rect(50, 50, 100, 100);
    geoPtr->absRect_ = rect;
    node.GetFilterRegionInfo().filterRegion_ = node.GetFilterRect();
    node.GetFilterRegionInfo().defaultFilterRegion_ = node.GetFilterRect();
    node.lastFilterRegion_ = node.GetFilterRect();
    RSDrawableSlot slot = RSDrawableSlot::BACKGROUND_FILTER;
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    node.GetDrawableVec(__func__)[static_cast<uint32_t>(slot)] = filterDrawable;
    // Put the planner into pending purge state so that UpdatePendingPurgeFilterDirtyRect adds
    // lastFilterRegion_ into the pending purge region.
    filterDrawable->cachePlanner_->skipFrameController_.pendingPurge_ = true;

    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    rsDirtyManager->GetFilterCollector().AddPendingPurgeFilterRegion(Occlusion::Region(Occlusion::Rect(0, 0, 60, 60)));
    node.UpdatePendingPurgeFilterDirtyRect(*rsDirtyManager, RSDrawableSlot::BACKGROUND_FILTER);

    EXPECT_TRUE(node.backgroundFilterBelowDirty_);
    const auto& pendingPurgeFilterRegion = rsDirtyManager->GetFilterCollector().GetPendingPurgeFilterRegion();
    auto filterRegion = Occlusion::Region(node.GetFilterRect());
    EXPECT_TRUE(filterRegion.Sub(pendingPurgeFilterRegion).IsEmpty());

    // AIBar filter: even if pendingPurge is true, pending purge region must not be extended
    filterDrawable->cachePlanner_->cacheContext_.cachePolicy = FilterCachePolicyType::AIBAR;
    EXPECT_TRUE(filterDrawable->cachePlanner_->IsAIBarFilter());
    EXPECT_TRUE(filterDrawable->cachePlanner_->IsPendingPurge());
    rsDirtyManager->GetFilterCollector().ClearPendingPurgeFilterRegion();
    node.UpdatePendingPurgeFilterDirtyRect(*rsDirtyManager, RSDrawableSlot::BACKGROUND_FILTER);
    const auto& aibarPendingPurgeRegion = rsDirtyManager->GetFilterCollector().GetPendingPurgeFilterRegion();
    EXPECT_TRUE(aibarPendingPurgeRegion.IsEmpty());
}

/**
 * @tc.name: UpdatePendingPurgeFilterDirtyRect003
 * @tc.desc: test pendingPurgeFilterRegion
 * @tc.type: FUNC
 * @tc.require: issue20551
 */
HWTEST_F(RSRenderNodeTest2, UpdatePendingPurgeFilterDirtyRect003, TestSize.Level1)
{
    RSRenderNode node(id, context);
    auto& geoPtr = node.renderProperties_.boundsGeo_;
    geoPtr = std::make_shared<RSObjAbsGeometry>();
    RectI rect(50, 50, 100, 100);
    geoPtr->absRect_ = rect;

    RSDrawableSlot slot = RSDrawableSlot::BACKGROUND_FILTER;
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    node.GetDrawableVec(__func__)[static_cast<uint32_t>(slot)] = filterDrawable;
    slot = RSDrawableSlot::COMPOSITING_FILTER;
    node.GetDrawableVec(__func__)[static_cast<uint32_t>(slot)] = filterDrawable;

    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    rsDirtyManager->GetFilterCollector().AddPendingPurgeFilterRegion(Occlusion::Region(Occlusion::Rect(0, 0, 60, 60)));
    node.UpdatePendingPurgeFilterDirtyRect(*rsDirtyManager, RSDrawableSlot::BACKGROUND_FILTER);
    EXPECT_FALSE(node.backgroundFilterBelowDirty_);

    node.UpdatePendingPurgeFilterDirtyRect(*rsDirtyManager, RSDrawableSlot::COMPOSITING_FILTER);
    EXPECT_FALSE(node.backgroundFilterBelowDirty_);

    rsDirtyManager->GetFilterCollector().ClearPendingPurgeFilterRegion();
    rsDirtyManager->GetFilterCollector().AddPendingPurgeFilterRegion(Occlusion::Region(Occlusion::Rect(0, 0, 10, 10)));
    node.UpdatePendingPurgeFilterDirtyRect(*rsDirtyManager, RSDrawableSlot::BACKGROUND_FILTER);
    EXPECT_FALSE(node.backgroundFilterBelowDirty_);
    const auto& pendingPurgeFilterRegion = rsDirtyManager->GetFilterCollector().GetPendingPurgeFilterRegion();
    auto filterRegion = Occlusion::Region(node.GetFilterRect());
    EXPECT_FALSE(filterRegion.Sub(pendingPurgeFilterRegion).IsEmpty());
}

/**
 * @tc.name: UpdatePendingPurgeFilterDirtyRect005
 * @tc.desc: test pendingPurgeFilterRegion
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, UpdatePendingPurgeFilterDirtyRect005, TestSize.Level1)
{
    RSRenderNode node(id, context);
    RSDrawableSlot slot = RSDrawableSlot::BACKGROUND_FILTER;
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    node.GetDrawableVec(__func__)[static_cast<uint32_t>(slot)] = filterDrawable;
    node.lastFilterRegion_ = RectI(80, 80, 100, 100);

    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    rsDirtyManager->GetFilterCollector().AddPendingPurgeFilterRegion(Occlusion::Region(Occlusion::Rect(0, 0, 60, 60)));
    node.UpdatePendingPurgeFilterDirtyRect(*rsDirtyManager, slot);

    EXPECT_FALSE(node.backgroundFilterBelowDirty_);
}

/**
 * @tc.name: UpdatePendingPurgeFilterDirtyRect006
 * @tc.desc: test pendingPurgeFilterRegion
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, UpdatePendingPurgeFilterDirtyRect006, TestSize.Level1)
{
    RSRenderNode node(id, context);
    auto& geoPtr = node.renderProperties_.boundsGeo_;
    geoPtr = std::make_shared<RSObjAbsGeometry>();
    RectI rect(50, 50, 100, 100);
    geoPtr->absRect_ = rect;

    RSDrawableSlot slot = RSDrawableSlot::BACKGROUND_FILTER;
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    node.GetDrawableVec(__func__)[static_cast<uint32_t>(slot)] = filterDrawable;

    auto filterRegion = Occlusion::Region(node.GetFilterRect());
    node.lastFilterRegion_ = node.GetFilterRect();
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();

    filterDrawable->cachePlanner_->storeFeedback_.lastHpaeClearCache = false;
    node.UpdatePendingPurgeFilterDirtyRect(*rsDirtyManager, RSDrawableSlot::BACKGROUND_FILTER);
    const auto& pendingPurgeFilterRegion = rsDirtyManager->GetFilterCollector().GetPendingPurgeFilterRegion();
    EXPECT_FALSE(filterRegion.Sub(pendingPurgeFilterRegion).IsEmpty());

    filterDrawable->cachePlanner_->storeFeedback_.lastHpaeClearCache = true;
    node.UpdatePendingPurgeFilterDirtyRect(*rsDirtyManager, RSDrawableSlot::BACKGROUND_FILTER);
    const auto& pendingPurgeFilterRegion2 = rsDirtyManager->GetFilterCollector().GetPendingPurgeFilterRegion();
    EXPECT_TRUE(filterRegion.Sub(pendingPurgeFilterRegion2).IsEmpty());

    node.UpdatePendingPurgeFilterDirtyRect(*rsDirtyManager, RSDrawableSlot::BACKGROUND_FILTER);
}

/**
 * @tc.name: IsBackgroundInAppOrNodeSelfDirty
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, IsBackgroundInAppOrNodeSelfDirty, TestSize.Level1)
{
    RSRenderNode node(id, context);
    node.IsBackgroundInAppOrNodeSelfDirty();
    ASSERT_TRUE(true);
}

/**
 * @tc.name: UpdateDirtySlotsAndPendingNodes
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, UpdateDirtySlotsAndPendingNodes, TestSize.Level1)
{
    RSRenderNode node(id, context);
    RSDrawableSlot slot = RSDrawableSlot::SHADOW;
    node.UpdateDirtySlotsAndPendingNodes(slot);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: PostPrepareForBlurFilterNode
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9V3BK
 */
HWTEST_F(RSRenderNodeTest2, PostPrepareForBlurFilterNode, TestSize.Level1)
{
    RSRenderNode node(id, context);
    bool needRequestNextVsync = true;
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    auto& properties = node.GetMutableRenderProperties();
    properties.GetEffectProperties().SetBackgroundFilter(std::make_shared<RSFilter>());
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());
    node.PostPrepareForBlurFilterNode(*rsDirtyManager, needRequestNextVsync);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: PostPrepareForBlurFilterNode002
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueIB0UQV
 */
HWTEST_F(RSRenderNodeTest2, PostPrepareForBlurFilterNode002, TestSize.Level1)
{
    ASSERT_TRUE(RSFilterCacheManager::IsFilterCacheEnabled());
    RSRenderNode node(id, context);
    bool needRequestNextVsync = true;
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    auto& properties = node.GetMutableRenderProperties();
    properties.GetEffectProperties().GetNodesEffect().needDrawBehindWindow_ = true;
    node.PostPrepareForBlurFilterNode(*rsDirtyManager, needRequestNextVsync);
    RSDrawableSlot slot = RSDrawableSlot::BACKGROUND_FILTER;
    node.GetDrawableVec(__func__)[static_cast<uint32_t>(slot)] =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    node.PostPrepareForBlurFilterNode(*rsDirtyManager, needRequestNextVsync);
    ASSERT_NE(node.GetFilterDrawable(false), nullptr);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: PostPrepareForBlurFilterNode003
 * @tc.desc: test
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, PostPrepareForBlurFilterNode003, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(id, context);
    ASSERT_NE(node, nullptr);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    ASSERT_NE(rsDirtyManager, nullptr);

    // disable filter cache
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(false);
    EXPECT_FALSE(RSFilterCacheManager::IsFilterCacheEnabled());
    node->PostPrepareForBlurFilterNode(*rsDirtyManager, false);
    // re-enable
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(true);
    EXPECT_TRUE(RSFilterCacheManager::IsFilterCacheEnabled());
    node->PostPrepareForBlurFilterNode(*rsDirtyManager, false);
}

/**
 * @tc.name: DumpSubClassNodeTest032
 * @tc.desc: DumpSubClassNode and DumpDrawCmdModifiers test
 * @tc.type: FUNC
 * @tc.require: issueIA61E9
 */
HWTEST_F(RSRenderNodeTest2, DumpSubClassNodeTest032, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> nodeTest1 = std::make_shared<RSSurfaceRenderNode>(0);
    EXPECT_NE(nodeTest1, nullptr);
    std::string outTest3 = "";
    nodeTest1->DumpSubClassNode(outTest3);
    EXPECT_EQ(outTest3, OUT_STR3);

    std::shared_ptr<RSRootRenderNode> nodeTest2 = std::make_shared<RSRootRenderNode>(0);
    EXPECT_NE(nodeTest2, nullptr);
    std::string outTest4 = "";
    nodeTest2->DumpSubClassNode(outTest4);
    EXPECT_EQ(outTest4, OUT_STR4);

    ScreenId screenId = 1;
    auto rsContext = std::make_shared<RSContext>();
    std::shared_ptr<RSScreenRenderNode> nodeTest3 = std::make_shared<RSScreenRenderNode>(0, screenId, rsContext);
    EXPECT_NE(nodeTest3, nullptr);
    std::string outTest5 = "";
    nodeTest3->DumpSubClassNode(outTest5);
    EXPECT_NE(outTest5, OUT_STR5);

    std::shared_ptr<RSRenderNode> nodeTest = std::make_shared<RSRenderNode>(0);
    EXPECT_NE(nodeTest, nullptr);
    std::string outTest6 = "";
    nodeTest->DumpDrawCmdModifiers(outTest6);
    EXPECT_EQ(outTest6, "");
    std::shared_ptr<RSRenderProperty<Drawing::DrawCmdListPtr>> propertyTest =
        std::make_shared<RSRenderProperty<Drawing::DrawCmdListPtr>>();
    EXPECT_NE(propertyTest, nullptr);
    auto modifier = std::make_shared<ModifierNG::RSCustomRenderModifier<ModifierNG::RSModifierType::CONTENT_STYLE>>();
    auto property = std::make_shared<RSRenderProperty<Drawing::DrawCmdListPtr>>();
    modifier->AttachProperty(ModifierNG::RSPropertyType::CONTENT_STYLE, property);
    nodeTest->modifiersNG_[ModifierNG::RSModifierType::CONTENT_STYLE].emplace_back(modifier);
    auto modifier2 = std::make_shared<ModifierNG::RSAlphaRenderModifier>();
    auto property2 = std::make_shared<RSRenderProperty<float>>();
    modifier2->AttachProperty(ModifierNG::RSPropertyType::ALPHA, property2);
    nodeTest->modifiersNG_[ModifierNG::RSModifierType::ALPHA].emplace_back(modifier2);
    nodeTest->DumpDrawCmdModifiers(outTest6);
    EXPECT_NE(outTest6, "");

    std::string outTest7;
    auto canvasDrawingNode = std::make_shared<RSCanvasDrawingRenderNode>(1);
    canvasDrawingNode->DumpSubClassNode(outTest7);
    EXPECT_EQ(outTest7, ", lastResetSurfaceTime: 0, opCountAfterReset: 0");
}

/**
 * @tc.name: RSWindowkeyFrameRenderNodeDumpTest
 * @tc.desc: test DumpSubClassNode for RSWindowkeyFrameRenderNode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, RSWindowkeyFrameRenderNodeDumpTest, TestSize.Level1)
{
    std::string outTest = "";
    auto node = std::make_shared<RSWindowKeyFrameRenderNode>(0);
    node->SetLinkedNodeId(1);
    node->DumpSubClassNode(outTest);
    EXPECT_EQ(outTest, ", linkedNodeId: 1");
}

/**
 * @tc.name: ForceMergeSubTreeDirtyRegionTest033
 * @tc.desc: ForceMergeSubTreeDirtyRegion SubTreeSkipPrepare test
 * @tc.type: FUNC
 * @tc.require: issueIA61E9
 */
HWTEST_F(RSRenderNodeTest2, ForceMergeSubTreeDirtyRegionTest033, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> nodeTest = std::make_shared<RSSurfaceRenderNode>(0);
    EXPECT_NE(nodeTest, nullptr);
    nodeTest->InitRenderParams();

    RSDirtyRegionManager dirtyManagerTest1;
    RectI clipRectTest1 = RectI { 0, 0, 1, 1 };
    nodeTest->lastFrameSubTreeSkipped_ = true;
    nodeTest->geoUpdateDelay_ = true;
    nodeTest->ForceMergeSubTreeDirtyRegion(dirtyManagerTest1, clipRectTest1);
    EXPECT_FALSE(nodeTest->lastFrameSubTreeSkipped_);

    RSDirtyRegionManager dirtyManagerTest2;
    RectI clipRectTest2 = RectI { 0, 0, 1, 1 };
    nodeTest->lastFrameHasChildrenOutOfRect_ = false;
    EXPECT_NE(nodeTest->renderProperties_.boundsGeo_, nullptr);
    nodeTest->hasChildrenOutOfRect_ = true;
    nodeTest->SubTreeSkipPrepare(dirtyManagerTest2, true, true, clipRectTest2);

    RSDirtyRegionManager dirtyManagerTest3;
    RectI clipRectTest3 = RectI { 0, 0, 1, 1 };
    nodeTest->srcOrClipedAbsDrawRectChangeFlag_ = true;
    nodeTest->hasChildrenOutOfRect_ = false;
    nodeTest->lastFrameHasChildrenOutOfRect_ = true;
    nodeTest->renderProperties_.boundsGeo_ = nullptr;
    nodeTest->SubTreeSkipPrepare(dirtyManagerTest3, false, true, clipRectTest3);
}

/**
 * @tc.name: SetDrawRegionTest
 * @tc.desc: SetDrawRegionTest
 * @tc.type: FUNC
 * @tc.require: issueIA5Y41
 */
HWTEST_F(RSRenderNodeTest2, SetDrawRegionTest, TestSize.Level1)
{
    std::shared_ptr<RSRenderNode> nodeTest = std::make_shared<RSRenderNode>(0);
    std::shared_ptr<RectF> rect = std::make_shared<RectF>();
    rect->SetAll(0, 0, (std::numeric_limits<uint16_t>::max() + 1),
        (std::numeric_limits<uint16_t>::max() + 1));
    nodeTest->SetDrawRegion(rect);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: CollectAndUpdateLocalDistortionEffectRecttest
 * @tc.desc: CollectAndUpdateLocalDistortionEffectRect
 * @tc.type: FUNC
 * @tc.require: issueIAS8IM
 */
HWTEST_F(RSRenderNodeTest2, CollectAndUpdateLocalDistortionEffectRecttest, TestSize.Level1)
{
    RSRenderNode node(id, context);
    float width = 100.0f; // 100: set width of bounds
    float height = 100.0f; // 100: set height of bounds
    Vector4f bounds(0.0, 0.0, width, height);
    node.renderProperties_.SetBounds(bounds);
    node.CollectAndUpdateLocalDistortionEffectRect();

    node.renderProperties_.SetDistortionK(0.5f); // 0.5 is k of value in distortion
    EXPECT_TRUE(node.renderProperties_.GetDistortionDirty());
    node.CollectAndUpdateLocalDistortionEffectRect();
    EXPECT_FALSE(node.renderProperties_.GetDistortionDirty());
}


/**
 * @tc.name: ChildrenBlurBehindWindowTest
 * @tc.desc: ChildrenBlurBehindWindowTest
 * @tc.type: FUNC
 * @tc.require: issueIB0UQV
 */
HWTEST_F(RSRenderNodeTest2, ChildrenBlurBehindWindowTest, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    NodeId idOne = 1;
    NodeId idTwo = 2;
    node->AddChildBlurBehindWindow(idOne);
    ASSERT_FALSE(node->NeedDrawBehindWindow());
    node->RemoveChildBlurBehindWindow(idTwo);
    ASSERT_FALSE(node->NeedDrawBehindWindow());
    node->RemoveChildBlurBehindWindow(idOne);
    ASSERT_FALSE(node->NeedDrawBehindWindow());
}

/**
 * @tc.name: ProcessBehindWindowOnTreeStateChangedTest
 * @tc.desc: ProcessBehindWindowOnTreeStateChangedTest
 * @tc.type: FUNC
 * @tc.require: issueIB0UQV
 */
HWTEST_F(RSRenderNodeTest2, ProcessBehindWindowOnTreeStateChangedTest, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    node->ProcessBehindWindowOnTreeStateChanged();
    auto rootNode = std::make_shared<RSRenderNode>(1);
    rsContext->nodeMap.renderNodeMap_[ExtractPid(1)][1] = rootNode;
    node->renderProperties_.SetUseEffect(true);
    ASSERT_TRUE(node->renderProperties_.GetUseEffect());
    node->renderProperties_.SetUseEffectType(1);
    node->isOnTheTree_ = true;
    node->ProcessBehindWindowOnTreeStateChanged();
    node->isOnTheTree_ = false;
    node->ProcessBehindWindowOnTreeStateChanged();
}

/**
 * @tc.name: ProcessBehindWindowAfterApplyModifiersTest
 * @tc.desc: ProcessBehindWindowAfterApplyModifiersTest
 * @tc.type: FUNC
 * @tc.require: issueIB0UQV
 */
HWTEST_F(RSRenderNodeTest2, ProcessBehindWindowAfterApplyModifiersTest, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    node->ProcessBehindWindowAfterApplyModifiers();
    auto rootNode = std::make_shared<RSRenderNode>(1);
    rsContext->nodeMap.renderNodeMap_[ExtractPid(1)][1] = rootNode;
    node->renderProperties_.SetUseEffect(false);
    ASSERT_FALSE(node->renderProperties_.GetUseEffect());
    node->ProcessBehindWindowAfterApplyModifiers();
    node->renderProperties_.SetUseEffect(true);
    ASSERT_TRUE(node->renderProperties_.GetUseEffect());
    node->renderProperties_.SetUseEffectType(1);
    node->ProcessBehindWindowAfterApplyModifiers();
}

/**
 * @tc.name: SetIsOnTheTree
 * @tc.desc: SetIsOnTheTree ResetChildRelevantFlags and UpdateChildrenRect test
 * @tc.type: FUNC
 * @tc.require: issueI9US6V
 */
HWTEST_F(RSRenderNodeTest2, SetIsOnTheTree, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasRenderNode>(0);
    node->isOnTheTree_ = false;
    node->hasHdrPresent_ = true;
    node->renderProperties_.hdrUIBrightness_ = 2.0f; // hdr brightness
    node->SetIsOnTheTree(true, 0, 1, 1, 1);
    EXPECT_EQ(node->isOnTheTree_, true);

    node->hasHdrPresent_ = false;
    node->SetIsOnTheTree(false, 0, 1, 1, 1);
    EXPECT_EQ(node->isOnTheTree_, false);
}

/**
 * @tc.name: SetIsOnTheTreeTest
 * @tc.desc: SetIsOnTheTree ResetChildRelevantFlags and UpdateChildrenRect test
 * @tc.type: FUNC
 * @tc.require: issueI9US6V
 */
HWTEST_F(RSRenderNodeTest2, SetIsOnTheTreeTest, TestSize.Level1)
{
    // SetIsOnTheTree test
    auto canvasNode = std::make_shared<RSCanvasRenderNode>(DEFAULT_NODE_ID, context);
    canvasNode->InitRenderParams();
    EXPECT_NE(canvasNode, nullptr);

    canvasNode->SetHDRPresent(true);
    canvasNode->isOnTheTree_ = false;
    canvasNode->SetIsOnTheTree(false, 0, 1, 1, 1);

    canvasNode->isOnTheTree_ = true;
    canvasNode->SetIsOnTheTree(false, 0, 1, 1, 1);
    EXPECT_FALSE(canvasNode->isOnTheTree_);

    canvasNode->children_.emplace_back(std::make_shared<RSRenderNode>(0));
    canvasNode->children_.emplace_back(std::make_shared<RSRenderNode>(0));
    std::shared_ptr<RSRenderNode> renderNodeTest = nullptr;
    canvasNode->children_.emplace_back(renderNodeTest);

    canvasNode->disappearingChildren_.emplace_back(std::make_shared<RSRenderNode>(0), 0);
    canvasNode->SetIsOnTheTree(true, 0, 1, 1, 1);
    EXPECT_TRUE(canvasNode->isOnTheTree_);

    // ResetChildRelevantFlags test
    canvasNode->ResetChildRelevantFlags();
    EXPECT_FALSE(canvasNode->hasChildrenOutOfRect_);

    // UpdateChildrenRect test
    RectI subRect = RectI { 0, 0, 1, 1 };
    canvasNode->childrenRect_.Clear();
    canvasNode->UpdateChildrenRect(subRect);
    canvasNode->UpdateChildrenRect(subRect);
}

/**
 * @tc.name: SetIsOnTheTreeTest02
 * @tc.desc: SetIsOnTheTree ResetChildRelevantFlags and UpdateChildrenRect test
 * @tc.type: FUNC
 * @tc.require: issueI9US6V
 */
HWTEST_F(RSRenderNodeTest2, SetIsOnTheTreeTest02, TestSize.Level1)
{
    // SetIsOnTheTree test
    auto canvasNode = std::make_shared<RSCanvasRenderNode>(DEFAULT_NODE_ID, context);
    canvasNode->InitRenderParams();
    EXPECT_NE(canvasNode, nullptr);

    canvasNode->SetHDRPresent(true);

    std::shared_ptr<RSContext> contextTest = std::make_shared<RSContext>();
    EXPECT_NE(contextTest, nullptr);

    canvasNode->context_ = contextTest;
    canvasNode->isOnTheTree_ = false;
    canvasNode->SetIsOnTheTree(false, 0, 1, 1, 1);

    canvasNode->isOnTheTree_ = true;
    canvasNode->SetIsOnTheTree(false, 0, 1, 1, 1);
    EXPECT_FALSE(canvasNode->isOnTheTree_);
}

/**
 * @tc.name: HDRStatusTest
 * @tc.desc: Test function GetHDRStatus UpdateHDRStatus ClearHDRVideoStatus
 * @tc.type: FUNC
 * @tc.require: issueI9US6V
 */
HWTEST_F(RSRenderNodeTest2, HDRStatusTest, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    EXPECT_NE(rsContext, nullptr);
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    std::unique_ptr<RSRenderParams> stagingRenderParams = std::make_unique<RSRenderParams>(0);
    EXPECT_NE(stagingRenderParams, nullptr);
    node->stagingRenderParams_ = std::move(stagingRenderParams);
    EXPECT_EQ(node->GetHDRStatus(), HdrStatus::NO_HDR);
    node->UpdateHDRStatus(HdrStatus::HDR_PHOTO, true);
    EXPECT_EQ(node->GetHDRStatus(), HdrStatus::HDR_PHOTO);
    node->UpdateHDRStatus(HdrStatus::HDR_PHOTO, false);
    EXPECT_EQ(node->GetHDRStatus(), HdrStatus::NO_HDR);
    node->UpdateHDRStatus(HdrStatus::HDR_VIDEO, true);
    node->ClearHDRVideoStatus();
    EXPECT_EQ(node->GetHDRStatus(), HdrStatus::NO_HDR);
}

/**
 * @tc.name: SetHdrNum
 * @tc.desc: SetHdrNum test
 * @tc.type: FUNC
 * @tc.require: issueI9US6V
 */
HWTEST_F(RSRenderNodeTest2, SetHdrNum, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    EXPECT_NE(rsContext, nullptr);
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(1);
    EXPECT_NE(surfaceNode, nullptr);
    rsContext->nodeMap.renderNodeMap_[ExtractPid(1)][1] = surfaceNode;
    node->SetHdrNum(true, 1, HDRComponentType::IMAGE);
    EXPECT_EQ(surfaceNode->hdrPhotoNum_, 1);
    node->SetHdrNum(true, 1, HDRComponentType::UICOMPONENT);
    EXPECT_EQ(surfaceNode->hdrUIComponentNum_, 1);
    node->SetHdrNum(false, 1, HDRComponentType::IMAGE);
    EXPECT_EQ(surfaceNode->hdrPhotoNum_, 0);
    node->SetHdrNum(false, 1, HDRComponentType::UICOMPONENT);
    EXPECT_EQ(surfaceNode->hdrUIComponentNum_, 0);
}

/**
 * @tc.name: SetEnableHdrEffect
 * @tc.desc: SetEnableHdrEffect test
 * @tc.type: FUNC
 * @tc.require: issueI9US6V
 */
HWTEST_F(RSRenderNodeTest2, SetEnableHdrEffect, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    EXPECT_NE(rsContext, nullptr);
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    node->InitRenderParams();
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(1);
    EXPECT_NE(surfaceNode, nullptr);
    surfaceNode->InitRenderParams();
    rsContext->nodeMap.renderNodeMap_[ExtractPid(1)][1] = surfaceNode;
    node->SetEnableHdrEffect(false);
    EXPECT_EQ(surfaceNode->hdrEffectNum_, 0);
    node->SetEnableHdrEffect(true);
    EXPECT_EQ(surfaceNode->hdrEffectNum_, 0);
    node->SetIsOnTheTree(true, 0, 1, 1, 1);
    EXPECT_EQ(surfaceNode->hdrEffectNum_, 0);
    node->SetEnableHdrEffect(false);
    EXPECT_EQ(surfaceNode->hdrEffectNum_, 0);
}

/**
 * @tc.name: RSRenderNodeDumpTest
 * @tc.desc: DumpNodeType DumpTree and DumpSubClassNode test
 * @tc.type: FUNC
 * @tc.require: issueI9US6V
 */
HWTEST_F(RSRenderNodeTest2, RSRenderNodeDumpTest, TestSize.Level1)
{
    std::shared_ptr<RSRenderNode> nodeTest = std::make_shared<RSRenderNode>(0);
    EXPECT_NE(nodeTest, nullptr);

    std::string outTest1 = "";
    nodeTest->DumpNodeType(RSRenderNodeType::SCREEN_NODE, outTest1);
    nodeTest->DumpNodeType(RSRenderNodeType::RS_NODE, outTest1);
    nodeTest->DumpNodeType(RSRenderNodeType::SURFACE_NODE, outTest1);
    nodeTest->DumpNodeType(RSRenderNodeType::CANVAS_NODE, outTest1);
    nodeTest->DumpNodeType(RSRenderNodeType::ROOT_NODE, outTest1);
    nodeTest->DumpNodeType(RSRenderNodeType::PROXY_NODE, outTest1);
    nodeTest->DumpNodeType(RSRenderNodeType::CANVAS_DRAWING_NODE, outTest1);
    nodeTest->DumpNodeType(RSRenderNodeType::EFFECT_NODE, outTest1);
    nodeTest->DumpNodeType(RSRenderNodeType::UNKNOW, outTest1);

    std::string outTest2 = "";
    std::shared_ptr<RSRenderNode> inNode = std::make_shared<RSRenderNode>(0);
    EXPECT_NE(inNode, nullptr);
    std::shared_ptr<RSRenderNode> outNode = std::make_shared<RSRenderNode>(0);
    EXPECT_NE(outNode, nullptr);
    nodeTest->sharedTransitionParam_ = std::make_shared<SharedTransitionParam>(inNode, outNode, true);
    EXPECT_NE(nodeTest->sharedTransitionParam_, nullptr);
    nodeTest->nodeGroupType_ = RSRenderNode::GROUPED_BY_ANIM;
    nodeTest->uifirstRootNodeId_ = 1;
    nodeTest->SetBootAnimation(true);
    nodeTest->SetContainBootAnimation(true);
    nodeTest->dirtyStatus_ = RSRenderNode::NodeDirty::DIRTY;
    nodeTest->renderProperties_.isDirty_ = true;
    nodeTest->isSubTreeDirty_ = true;
    nodeTest->renderProperties_.isDrawn_ = false;
    nodeTest->renderProperties_.alphaNeedApply_ = false;
    nodeTest->isFullChildrenListValid_ = false;
    nodeTest->disappearingChildren_.emplace_back(std::make_shared<RSRenderNode>(0), 0);
    nodeTest->DumpTree(257, outTest2);
    EXPECT_EQ(outTest2, "===== WARNING: exceed max depth for dumping render node tree =====\n");
}

/**
 * @tc.name: ForceMergeSubTreeDirtyRegionTest02
 * @tc.desc: ForceMergeSubTreeDirtyRegion SubTreeSkipPrepare test
 * @tc.type: FUNC
 * @tc.require: issueIA61E9
 */
HWTEST_F(RSRenderNodeTest2, ForceMergeSubTreeDirtyRegionTest02, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> nodeTest = std::make_shared<RSSurfaceRenderNode>(0);
    EXPECT_NE(nodeTest, nullptr);

    RSDirtyRegionManager dirtyManagerTest1;
    RectI clipRectTest1 = RectI { 0, 0, 1, 1 };
    nodeTest->lastFrameSubTreeSkipped_ = true;
    nodeTest->geoUpdateDelay_ = false;
    nodeTest->ForceMergeSubTreeDirtyRegion(dirtyManagerTest1, clipRectTest1);
    EXPECT_FALSE(nodeTest->lastFrameSubTreeSkipped_);

    RSDirtyRegionManager dirtyManagerTest2;
    RectI clipRectTest2 = RectI { 0, 0, 1, 1 };
    nodeTest->lastFrameHasChildrenOutOfRect_ = false;
    EXPECT_NE(nodeTest->renderProperties_.boundsGeo_, nullptr);
    nodeTest->hasChildrenOutOfRect_ = true;
    nodeTest->SubTreeSkipPrepare(dirtyManagerTest2, false, false, clipRectTest2);

    RSDirtyRegionManager dirtyManagerTest3;
    RectI clipRectTest3 = RectI { 0, 0, 1, 1 };
    nodeTest->srcOrClipedAbsDrawRectChangeFlag_ = true;
    nodeTest->hasChildrenOutOfRect_ = false;
    nodeTest->lastFrameHasChildrenOutOfRect_ = false;
    nodeTest->renderProperties_.boundsGeo_ = nullptr;
    nodeTest->SubTreeSkipPrepare(dirtyManagerTest3, false, true, clipRectTest3);
}

/**
 * @tc.name: UpdateRenderStatus02
 * @tc.desc: test
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, UpdateRenderStatus02, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> nodeTest = std::make_shared<RSSurfaceRenderNode>(0);
    ASSERT_TRUE(nodeTest->IsNodeDirty());
    RectI dirtyRegion;
    bool isPartialRenderEnabled = false;
    nodeTest->hasChildrenOutOfRect_ = true;
    nodeTest->UpdateRenderStatus(dirtyRegion, isPartialRenderEnabled);
}

/**
 * @tc.name: RSRenderNodeDumpTest02
 * @tc.desc: DumpNodeType DumpTree and DumpSubClassNode test
 * @tc.type: FUNC
 * @tc.require: issueI9US6V
 */
HWTEST_F(RSRenderNodeTest2, RSRenderNodeDumpTest02, TestSize.Level1)
{
    std::shared_ptr<RSRenderNode> nodeTest = std::make_shared<RSRenderNode>(0);
    EXPECT_NE(nodeTest, nullptr);

    std::string outTest = "";
    std::shared_ptr<RSRenderNode> inNode = std::make_shared<RSRenderNode>(0);
    EXPECT_NE(inNode, nullptr);
    std::shared_ptr<RSRenderNode> outNode = std::make_shared<RSRenderNode>(0);
    EXPECT_NE(outNode, nullptr);
    nodeTest->sharedTransitionParam_ = std::make_shared<SharedTransitionParam>(inNode, outNode, true);
    EXPECT_NE(nodeTest->sharedTransitionParam_, nullptr);
    nodeTest->nodeGroupType_ = RSRenderNode::GROUPED_BY_ANIM;
    nodeTest->uifirstRootNodeId_ = 1;
    nodeTest->SetBootAnimation(false);
    nodeTest->SetContainBootAnimation(false);
    nodeTest->dirtyStatus_ = RSRenderNode::NodeDirty::DIRTY;
    nodeTest->renderProperties_.isDirty_ = false;
    nodeTest->isSubTreeDirty_ = false;
    nodeTest->renderProperties_.isDrawn_ = false;
    nodeTest->renderProperties_.alphaNeedApply_ = false;
    nodeTest->isFullChildrenListValid_ = false;
    nodeTest->disappearingChildren_.emplace_back(std::make_shared<RSRenderNode>(0), 0);
    nodeTest->DumpTree(257, outTest);
}

/**
 * @tc.name: ForceMergeSubTreeDirtyRegionTest03
 * @tc.desc: ForceMergeSubTreeDirtyRegion SubTreeSkipPrepare test
 * @tc.type: FUNC
 * @tc.require: issueIA61E9
 */
HWTEST_F(RSRenderNodeTest2, ForceMergeSubTreeDirtyRegionTest03, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> nodeTest = std::make_shared<RSSurfaceRenderNode>(0);
    EXPECT_NE(nodeTest, nullptr);

    RSDirtyRegionManager dirtyManagerTest1;
    RectI clipRectTest1 = RectI { 0, 0, 1, 1 };
    nodeTest->lastFrameSubTreeSkipped_ = true;
    nodeTest->geoUpdateDelay_ = false;
    nodeTest->ForceMergeSubTreeDirtyRegion(dirtyManagerTest1, clipRectTest1);
    EXPECT_FALSE(nodeTest->lastFrameSubTreeSkipped_);

    RSDirtyRegionManager dirtyManagerTest2;
    RectI clipRectTest2 = RectI { 0, 0, 1, 1 };
    nodeTest->lastFrameHasChildrenOutOfRect_ = true;
    EXPECT_NE(nodeTest->renderProperties_.boundsGeo_, nullptr);
    nodeTest->hasChildrenOutOfRect_ = true;
    std::unique_ptr<RSRenderParams> stagingRenderParams = std::make_unique<RSRenderParams>(0);
    EXPECT_NE(stagingRenderParams, nullptr);
    nodeTest->stagingRenderParams_ = std::move(stagingRenderParams);
    nodeTest->SubTreeSkipPrepare(dirtyManagerTest2, true, true, clipRectTest2);

    RSDirtyRegionManager dirtyManagerTest3;
    RectI clipRectTest3 = RectI { 0, 0, 1, 1 };
    nodeTest->srcOrClipedAbsDrawRectChangeFlag_ = true;
    nodeTest->hasChildrenOutOfRect_ = false;
    nodeTest->lastFrameHasChildrenOutOfRect_ = false;
    nodeTest->renderProperties_.boundsGeo_ = nullptr;
    nodeTest->SubTreeSkipPrepare(dirtyManagerTest3, false, true, clipRectTest3);
}

/**
 * @tc.name: ForceMergeSubTreeDirtyRegionTest04
 * @tc.desc: ForceMergeSubTreeDirtyRegion SubTreeSkipPrepare test
 * @tc.type: FUNC
 * @tc.require: issueIA61E9
 */
HWTEST_F(RSRenderNodeTest2, ForceMergeSubTreeDirtyRegionTest04, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> nodeTest4 = std::make_shared<RSSurfaceRenderNode>(0);
    EXPECT_NE(nodeTest4, nullptr);

    RSDirtyRegionManager dirtyManagerTest1;
    RectI clipRectTest1 = RectI { 0, 0, 1, 1 };
    nodeTest4->lastFrameSubTreeSkipped_ = true;
    nodeTest4->geoUpdateDelay_ = false;
    nodeTest4->ForceMergeSubTreeDirtyRegion(dirtyManagerTest1, clipRectTest1);
    EXPECT_FALSE(nodeTest4->lastFrameSubTreeSkipped_);

    RSDirtyRegionManager dirtyManagerTest2;
    RectI clipRectTest2 = RectI { 0, 0, 1, 1 };
    nodeTest4->lastFrameHasChildrenOutOfRect_ = false;
    EXPECT_NE(nodeTest4->renderProperties_.boundsGeo_, nullptr);
    nodeTest4->hasChildrenOutOfRect_ = true;
    nodeTest4->SubTreeSkipPrepare(dirtyManagerTest2, false, false, clipRectTest2);

    RSDirtyRegionManager dirtyManagerTest3;
    RectI clipRectTest3 = RectI { 0, 0, 1, 1 };
    nodeTest4->srcOrClipedAbsDrawRectChangeFlag_ = true;
    nodeTest4->hasChildrenOutOfRect_ = true;
    nodeTest4->lastFrameHasChildrenOutOfRect_ = true;
    nodeTest4->renderProperties_.boundsGeo_ = nullptr;
    nodeTest4->SubTreeSkipPrepare(dirtyManagerTest3, false, true, clipRectTest3);
}

/**
 * @tc.name: PostPrepareForBlurFilterNode03
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueIB0UQV
 */
HWTEST_F(RSRenderNodeTest2, PostPrepareForBlurFilterNode03, TestSize.Level1)
{
    ASSERT_TRUE(RSFilterCacheManager::IsFilterCacheEnabled());
    RSRenderNode node(id, context);
    bool needRequestNextVsync = true;
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    auto& properties = node.GetMutableRenderProperties();
    properties.GetEffectProperties().GetNodesEffect().needDrawBehindWindow_ = false;
    node.PostPrepareForBlurFilterNode(*rsDirtyManager, needRequestNextVsync);
    RSDrawableSlot slot = RSDrawableSlot::BACKGROUND_FILTER;
    node.GetDrawableVec(__func__)[static_cast<uint32_t>(slot)] =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    node.PostPrepareForBlurFilterNode(*rsDirtyManager, needRequestNextVsync);
    ASSERT_NE(node.GetFilterDrawable(false), nullptr);
}

/**
 * @tc.name: ManageDrawingCacheTest02
 * @tc.desc: SetDrawingCacheChanged and test
 * @tc.type: FUNC
 * @tc.require: issueI9US6V
 */
HWTEST_F(RSRenderNodeTest2, ManageDrawingCacheTest02, TestSize.Level2)
{
    // SetDrawingCacheChanged test
    std::shared_ptr<RSRenderNode> nodeTest = std::make_shared<RSRenderNode>(0);
    EXPECT_NE(nodeTest, nullptr);
    std::unique_ptr<RSRenderParams> stagingRenderParams = std::make_unique<RSRenderParams>(0);
    EXPECT_NE(stagingRenderParams, nullptr);
    nodeTest->stagingRenderParams_ = std::move(stagingRenderParams);

    nodeTest->lastFrameSynced_ = false;
    nodeTest->stagingRenderParams_->needSync_ = true;
    nodeTest->stagingRenderParams_->isDrawingCacheChanged_ = true;
    nodeTest->SetDrawingCacheChanged(true);
    EXPECT_TRUE(nodeTest->stagingRenderParams_->needSync_);

    nodeTest->SetDrawingCacheChanged(false);
    EXPECT_TRUE(nodeTest->stagingRenderParams_->isDrawingCacheChanged_);

    nodeTest->lastFrameSynced_ = false;
    nodeTest->stagingRenderParams_->needSync_ = false;
    nodeTest->SetDrawingCacheChanged(true);
    EXPECT_TRUE(nodeTest->stagingRenderParams_->needSync_);
    EXPECT_TRUE(nodeTest->stagingRenderParams_->isDrawingCacheChanged_);

    // GetDrawingCacheChanged test
    EXPECT_TRUE(nodeTest->GetDrawingCacheChanged());
}

/**
 * @tc.name: ManageDrawingCacheTest03
 * @tc.desc: SetDrawingCacheChanged test
 * @tc.type: FUNC
 * @tc.require: issueI9US6V
 */
HWTEST_F(RSRenderNodeTest2, ManageDrawingCacheTest03, TestSize.Level2)
{
    // SetDrawingCacheChanged test
    std::shared_ptr<RSRenderNode> nodeTest = std::make_shared<RSRenderNode>(0);
    EXPECT_NE(nodeTest, nullptr);
    std::unique_ptr<RSRenderParams> stagingRenderParams = std::make_unique<RSRenderParams>(0);
    EXPECT_NE(stagingRenderParams, nullptr);
    nodeTest->stagingRenderParams_ = std::move(stagingRenderParams);

    nodeTest->lastFrameSynced_ = true;
    nodeTest->stagingRenderParams_->needSync_ = false;
    nodeTest->stagingRenderParams_->isDrawingCacheChanged_ = true;
    nodeTest->SetDrawingCacheChanged(true);
    EXPECT_TRUE(nodeTest->stagingRenderParams_->needSync_);

    nodeTest->SetDrawingCacheChanged(false);
    EXPECT_FALSE(nodeTest->stagingRenderParams_->isDrawingCacheChanged_);

    nodeTest->lastFrameSynced_ = false;
    nodeTest->stagingRenderParams_->needSync_ = true;
    nodeTest->SetDrawingCacheChanged(true);
    EXPECT_TRUE(nodeTest->stagingRenderParams_->needSync_);
    EXPECT_TRUE(nodeTest->stagingRenderParams_->isDrawingCacheChanged_);

    // GetDrawingCacheChanged test
    EXPECT_TRUE(nodeTest->GetDrawingCacheChanged());
}

/**
 * @tc.name: ManageDrawingCacheTest04
 * @tc.desc: SetDrawingCacheChanged test
 * @tc.type: FUNC
 * @tc.require: issueI9US6V
 */
HWTEST_F(RSRenderNodeTest2, ManageDrawingCacheTest04, TestSize.Level2)
{
    // SetDrawingCacheChanged test
    std::shared_ptr<RSRenderNode> nodeTest = std::make_shared<RSRenderNode>(0);
    EXPECT_NE(nodeTest, nullptr);
    std::unique_ptr<RSRenderParams> stagingRenderParams = std::make_unique<RSRenderParams>(0);
    EXPECT_NE(stagingRenderParams, nullptr);
    nodeTest->stagingRenderParams_ = std::move(stagingRenderParams);

    nodeTest->lastFrameSynced_ = false;
    nodeTest->stagingRenderParams_->needSync_ = false;
    nodeTest->stagingRenderParams_->isDrawingCacheChanged_ = false;
    nodeTest->SetDrawingCacheChanged(true);
    EXPECT_TRUE(nodeTest->stagingRenderParams_->needSync_);

    nodeTest->SetDrawingCacheChanged(false);
    EXPECT_TRUE(nodeTest->stagingRenderParams_->isDrawingCacheChanged_);

    nodeTest->lastFrameSynced_ = false;
    nodeTest->stagingRenderParams_->needSync_ = false;
    nodeTest->SetDrawingCacheChanged(true);
    EXPECT_TRUE(nodeTest->stagingRenderParams_->needSync_);
    EXPECT_TRUE(nodeTest->stagingRenderParams_->isDrawingCacheChanged_);

    // GetDrawingCacheChanged test
    EXPECT_TRUE(nodeTest->GetDrawingCacheChanged());
}

/**
 * @tc.name: ManageDrawingCacheTest05
 * @tc.desc: SetDrawingCacheChanged test
 * @tc.type: FUNC
 * @tc.require: issueI9US6V
 */
HWTEST_F(RSRenderNodeTest2, ManageDrawingCacheTest05, TestSize.Level2)
{
    // SetDrawingCacheChanged test
    std::shared_ptr<RSRenderNode> nodeTest = std::make_shared<RSRenderNode>(0);
    EXPECT_NE(nodeTest, nullptr);
    std::unique_ptr<RSRenderParams> stagingRenderParams = std::make_unique<RSRenderParams>(0);
    EXPECT_NE(stagingRenderParams, nullptr);
    nodeTest->stagingRenderParams_ = std::move(stagingRenderParams);

    nodeTest->lastFrameSynced_ = true;
    nodeTest->stagingRenderParams_->needSync_ = true;
    nodeTest->stagingRenderParams_->isDrawingCacheChanged_ = true;
    nodeTest->SetDrawingCacheChanged(true);
    EXPECT_TRUE(nodeTest->stagingRenderParams_->needSync_);

    nodeTest->SetDrawingCacheChanged(true);
    EXPECT_TRUE(nodeTest->stagingRenderParams_->isDrawingCacheChanged_);

    nodeTest->lastFrameSynced_ = false;
    nodeTest->stagingRenderParams_->needSync_ = true;
    nodeTest->SetDrawingCacheChanged(true);
    EXPECT_TRUE(nodeTest->stagingRenderParams_->needSync_);
    EXPECT_TRUE(nodeTest->stagingRenderParams_->isDrawingCacheChanged_);

    // GetDrawingCacheChanged test
    EXPECT_TRUE(nodeTest->GetDrawingCacheChanged());
}

/**
 * @tc.name: SetGeoUpdateDelay
 * @tc.desc: test SetGeoUpdateDelay once
 * @tc.type: FUNC
 * @tc.require: issueI8JMN8
 */
HWTEST_F(RSRenderNodeTest2,  SetGeoUpdateDelay, TestSize.Level2)
{
    RSRenderNode node(id, context);
    // test default value
    ASSERT_EQ(node.GetGeoUpdateDelay(), false);

    node.SetGeoUpdateDelay(true);
    ASSERT_EQ(node.GetGeoUpdateDelay(), true);
    node.SetGeoUpdateDelay(false);
    ASSERT_EQ(node.GetGeoUpdateDelay(), true);
    node.ResetGeoUpdateDelay();
    ASSERT_EQ(node.GetGeoUpdateDelay(), false);
}

/**
 * @tc.name: UpdateDirtyRegionTest02
 * @tc.desc: check dirty region add successfully
 * @tc.type: FUNC
 * @tc.require: issueI97LXT
 */
HWTEST_F(RSRenderNodeTest2, UpdateDirtyRegionTest02, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    rsDirtyManager->SetSurfaceSize(1000, 1000);
    RectI clipRect{0, 0, 1000, 1000};
    node.SetDirty();
    node.shouldPaint_ = false;
    RectI absRect = RectI{0, 0, 100, 100};
    auto& properties = node.GetMutableRenderProperties();
    properties.boundsGeo_->absRect_ = absRect;
    properties.clipToBounds_ = true;
    bool geoDirty = false;
    node.UpdateDirtyRegion(*rsDirtyManager, geoDirty, clipRect);
    bool isDirtyRectCorrect = (rsDirtyManager->GetCurrentFrameDirtyRegion() == absRect);
    ASSERT_EQ(isDirtyRectCorrect, false);
}

/**
 * @tc.name: GenerateFullChildrenListTest02
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require: issueI9T3XY
 */
HWTEST_F(RSRenderNodeTest2, GenerateFullChildrenListTest02, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(id, context);
    node->GenerateFullChildrenList();

    // children_ isn't empty
    std::weak_ptr<RSRenderNode> wNode1;
    node->children_.emplace_back(wNode1); // wNode1 is nullptr
    node->GenerateFullChildrenList();
    EXPECT_TRUE(node->children_.empty());
    std::shared_ptr<RSRenderNode> sNode1 = std::make_shared<RSRenderNode>(id, context);
    wNode1 = sNode1;
    node->children_.emplace_back(wNode1); // wNode1 isn't nullptr

    node->SetContainBootAnimation(false);
    node->GenerateFullChildrenList();

    node->SetContainBootAnimation(true);
    node->GenerateFullChildrenList();

    // disappearingChildren_ isn't empty
    node->disappearingChildren_.emplace_back(sNode1, id);
    node->GenerateFullChildrenList();

    node->SetContainBootAnimation(false);
    node->GenerateFullChildrenList();
}

/**
 * @tc.name: ResetParentHardCursorSkipRemovedRect001
 * @tc.desc: hard cursor surface node must not join its rect into parent removedChildrenRect_ on ResetParent,
 *           but its off-tree HWC region is recorded
 * @tc.type: FUNC
 * @tc.require: issue26333
 */
HWTEST_F(RSRenderNodeTest2, ResetParentHardCursorSkipRemovedRect001, TestSize.Level1)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 0);
    auto parent = std::make_shared<RSRenderNode>(2);
    auto child = std::make_shared<RSSurfaceRenderNode>(3);
    ASSERT_NE(child, nullptr);
    child->GetMutableRenderProperties().boundsGeo_ = std::make_shared<RSObjAbsGeometry>();
    child->selfDrawRect_ = {0, 0, 100, 100};
    child->childrenRect_.Clear();
    child->isHardCursor_ = true;
    child->SetSurfaceNodeType(RSSurfaceNodeType::CURSOR_NODE);
    child->SetAncestorScreenNode(screenNode);
    child->oldDirty_ = {10, 10, 50, 50};
    child->parent_ = parent;
    ASSERT_NE(child->GetRenderProperties().GetBoundsGeometry(), nullptr);
    ASSERT_TRUE(parent->removedChildrenRect_.IsEmpty());

    child->ResetParent();

    EXPECT_TRUE(parent->removedChildrenRect_.IsEmpty());
    EXPECT_TRUE(parent->hasRemovedChild_);
    EXPECT_EQ(child->parent_.lock(), nullptr);
    auto offTreeHwcRegions = screenNode->TakeOffTreeHwcRegions();
    ASSERT_EQ(offTreeHwcRegions.size(), 1);
    EXPECT_EQ(offTreeHwcRegions[0].first, RSSurfaceNodeType::CURSOR_NODE);
    EXPECT_EQ(offTreeHwcRegions[0].second, RectI(10, 10, 50, 50));
}

/**
 * @tc.name: ResetParentSurfaceNotHardCursorJoinRemovedRect002
 * @tc.desc: non-hard-cursor surface node still joins its rect into parent removedChildrenRect_ on ResetParent
 * @tc.type: FUNC
 * @tc.require: issue26333
 */
HWTEST_F(RSRenderNodeTest2, ResetParentSurfaceNotHardCursorJoinRemovedRect002, TestSize.Level1)
{
    auto parent = std::make_shared<RSRenderNode>(1);
    auto child = std::make_shared<RSSurfaceRenderNode>(2);
    ASSERT_NE(child, nullptr);
    child->GetMutableRenderProperties().boundsGeo_ = std::make_shared<RSObjAbsGeometry>();
    child->selfDrawRect_ = {0, 0, 100, 100};
    child->childrenRect_.Clear();
    child->isHardCursor_ = false;
    child->parent_ = parent;
    ASSERT_NE(child->GetRenderProperties().GetBoundsGeometry(), nullptr);
    ASSERT_TRUE(parent->removedChildrenRect_.IsEmpty());

    child->ResetParent();

    EXPECT_FALSE(parent->removedChildrenRect_.IsEmpty());
    EXPECT_TRUE(parent->removedChildrenRect_ == RectI(0, 0, 100, 100));
    EXPECT_TRUE(parent->hasRemovedChild_);
    EXPECT_EQ(child->parent_.lock(), nullptr);
}

/**
 * @tc.name: ResetParentNonSurfaceJoinRemovedRect003
 * @tc.desc: non-surface node joins its rect into parent removedChildrenRect_ on ResetParent
 * @tc.type: FUNC
 * @tc.require: issue26333
 */
HWTEST_F(RSRenderNodeTest2, ResetParentNonSurfaceJoinRemovedRect003, TestSize.Level1)
{
    auto parent = std::make_shared<RSRenderNode>(1);
    auto child = std::make_shared<RSRenderNode>(2);
    ASSERT_NE(child, nullptr);
    child->GetMutableRenderProperties().boundsGeo_ = std::make_shared<RSObjAbsGeometry>();
    child->selfDrawRect_ = {0, 0, 100, 100};
    child->childrenRect_.Clear();
    child->parent_ = parent;
    ASSERT_NE(child->GetRenderProperties().GetBoundsGeometry(), nullptr);
    ASSERT_TRUE(parent->removedChildrenRect_.IsEmpty());

    child->ResetParent();

    EXPECT_FALSE(parent->removedChildrenRect_.IsEmpty());
    EXPECT_TRUE(parent->removedChildrenRect_ == RectI(0, 0, 100, 100));
    EXPECT_TRUE(parent->hasRemovedChild_);
    EXPECT_EQ(child->parent_.lock(), nullptr);
}

/**
 * @tc.name: ResetParentHardCursorNoScreenAncestorJoinRemovedRect004
 * @tc.desc: hard cursor surface node without screen ancestor falls back to joining parent removedChildrenRect_
 * @tc.type: FUNC
 * @tc.require: issue26333
 */
HWTEST_F(RSRenderNodeTest2, ResetParentHardCursorNoScreenAncestorJoinRemovedRect004, TestSize.Level1)
{
    auto parent = std::make_shared<RSRenderNode>(1);
    auto child = std::make_shared<RSSurfaceRenderNode>(2);
    ASSERT_NE(child, nullptr);
    child->GetMutableRenderProperties().boundsGeo_ = std::make_shared<RSObjAbsGeometry>();
    child->selfDrawRect_ = {0, 0, 100, 100};
    child->childrenRect_.Clear();
    child->isHardCursor_ = true;
    child->SetSurfaceNodeType(RSSurfaceNodeType::CURSOR_NODE);
    child->parent_ = parent;
    ASSERT_EQ(child->GetAncestorScreenNode().lock(), nullptr);
    ASSERT_NE(child->GetRenderProperties().GetBoundsGeometry(), nullptr);
    ASSERT_TRUE(parent->removedChildrenRect_.IsEmpty());

    child->ResetParent();

    EXPECT_FALSE(parent->removedChildrenRect_.IsEmpty());
    EXPECT_TRUE(parent->removedChildrenRect_ == RectI(0, 0, 100, 100));
    EXPECT_TRUE(parent->hasRemovedChild_);
    EXPECT_EQ(child->parent_.lock(), nullptr);
}

/**
 * @tc.name: ResetParentHardCursorAncestorNotScreenJoinRemovedRect005
 * @tc.desc: hard cursor surface node with non-screen ancestor falls back to joining parent removedChildrenRect_
 * @tc.type: FUNC
 * @tc.require: issue26333
 */
HWTEST_F(RSRenderNodeTest2, ResetParentHardCursorAncestorNotScreenJoinRemovedRect005, TestSize.Level1)
{
    auto ancestor = std::make_shared<RSRenderNode>(1);
    auto parent = std::make_shared<RSRenderNode>(2);
    auto child = std::make_shared<RSSurfaceRenderNode>(3);
    ASSERT_NE(child, nullptr);
    child->GetMutableRenderProperties().boundsGeo_ = std::make_shared<RSObjAbsGeometry>();
    child->selfDrawRect_ = {0, 0, 100, 100};
    child->childrenRect_.Clear();
    child->isHardCursor_ = true;
    child->SetSurfaceNodeType(RSSurfaceNodeType::CURSOR_NODE);
    child->SetAncestorScreenNode(ancestor);
    child->parent_ = parent;
    ASSERT_NE(child->GetAncestorScreenNode().lock(), nullptr);
    ASSERT_NE(child->GetRenderProperties().GetBoundsGeometry(), nullptr);
    ASSERT_TRUE(parent->removedChildrenRect_.IsEmpty());

    child->ResetParent();

    EXPECT_FALSE(parent->removedChildrenRect_.IsEmpty());
    EXPECT_TRUE(parent->removedChildrenRect_ == RectI(0, 0, 100, 100));
    EXPECT_TRUE(parent->hasRemovedChild_);
    EXPECT_EQ(child->parent_.lock(), nullptr);
}

/**
 * @tc.name: ResetParentNullBoundsGeometrySkipRemovedRect006
 * @tc.desc: node without bounds geometry skips joining parent removedChildrenRect_ on ResetParent
 * @tc.type: FUNC
 * @tc.require: issue26333
 */
HWTEST_F(RSRenderNodeTest2, ResetParentNullBoundsGeometrySkipRemovedRect006, TestSize.Level1)
{
    auto parent = std::make_shared<RSRenderNode>(1);
    auto child = std::make_shared<RSRenderNode>(2);
    ASSERT_NE(child, nullptr);
    child->GetMutableRenderProperties().boundsGeo_ = nullptr;
    child->selfDrawRect_ = {0, 0, 100, 100};
    child->childrenRect_.Clear();
    child->parent_ = parent;
    ASSERT_EQ(child->GetRenderProperties().GetBoundsGeometry(), nullptr);
    ASSERT_TRUE(parent->removedChildrenRect_.IsEmpty());

    child->ResetParent();

    EXPECT_TRUE(parent->removedChildrenRect_.IsEmpty());
    EXPECT_TRUE(parent->hasRemovedChild_);
    EXPECT_EQ(child->parent_.lock(), nullptr);
}

/**
 * @tc.name: ResetParentHardCursorEmptyOldDirtySkipRemovedRect007
 * @tc.desc: hard cursor surface node with empty old dirty still skips parent removedChildrenRect_
 *           and records no off-tree HWC region
 * @tc.type: FUNC
 * @tc.require: issue26333
 */
HWTEST_F(RSRenderNodeTest2, ResetParentHardCursorEmptyOldDirtySkipRemovedRect007, TestSize.Level1)
{
    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 0);
    auto parent = std::make_shared<RSRenderNode>(2);
    auto child = std::make_shared<RSSurfaceRenderNode>(3);
    ASSERT_NE(child, nullptr);
    child->GetMutableRenderProperties().boundsGeo_ = std::make_shared<RSObjAbsGeometry>();
    child->selfDrawRect_ = {0, 0, 100, 100};
    child->childrenRect_.Clear();
    child->isHardCursor_ = true;
    child->SetSurfaceNodeType(RSSurfaceNodeType::CURSOR_NODE);
    child->SetAncestorScreenNode(screenNode);
    child->oldDirty_ = RectI();
    child->parent_ = parent;
    ASSERT_TRUE(child->GetOldDirty().IsEmpty());
    ASSERT_NE(child->GetRenderProperties().GetBoundsGeometry(), nullptr);
    ASSERT_TRUE(parent->removedChildrenRect_.IsEmpty());

    child->ResetParent();

    EXPECT_TRUE(parent->removedChildrenRect_.IsEmpty());
    EXPECT_TRUE(parent->hasRemovedChild_);
    EXPECT_EQ(child->parent_.lock(), nullptr);
    EXPECT_TRUE(screenNode->TakeOffTreeHwcRegions().empty());
}

/**
 * @tc.name: UpdatePointLightDirtySlotTest02
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require: issueI9T3XY
 */
HWTEST_F(RSRenderNodeTest2, UpdatePointLightDirtySlotTest02, TestSize.Level1)
{
    RSRenderNode node(id, context);
    EXPECT_TRUE(node.dirtySlots_.empty());
    node.UpdateDirtySlotsAndPendingNodes(RSDrawableSlot::TRANSITION);
    EXPECT_FALSE(node.dirtySlots_.empty());

    node.UpdateDirtySlotsAndPendingNodes(RSDrawableSlot::ENV_FOREGROUND_COLOR);
    EXPECT_FALSE(node.dirtySlots_.empty());

    node.UpdateDirtySlotsAndPendingNodes(RSDrawableSlot::SHADOW);
    EXPECT_FALSE(node.dirtySlots_.empty());

    node.UpdateDirtySlotsAndPendingNodes(RSDrawableSlot::BACKGROUND_COLOR);
    EXPECT_FALSE(node.dirtySlots_.empty());

    node.UpdateDirtySlotsAndPendingNodes(RSDrawableSlot::BACKGROUND_SHADER);
    EXPECT_FALSE(node.dirtySlots_.empty());

    node.UpdateDirtySlotsAndPendingNodes(RSDrawableSlot::BACKGROUND_IMAGE);
    EXPECT_FALSE(node.dirtySlots_.empty());

    node.UpdateDirtySlotsAndPendingNodes(RSDrawableSlot::BACKGROUND_FILTER);
    EXPECT_FALSE(node.dirtySlots_.empty());
}

/**
 * @tc.name: UpdatePointLightDirtySlotTest03
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require: issueI9T3XY
 */
HWTEST_F(RSRenderNodeTest2, UpdatePointLightDirtySlotTest03, TestSize.Level1)
{
    RSRenderNode node(id, context);
    EXPECT_TRUE(node.dirtySlots_.empty());
    node.UpdateDirtySlotsAndPendingNodes(RSDrawableSlot::TRANSITION);
    EXPECT_FALSE(node.dirtySlots_.empty());

    node.UpdateDirtySlotsAndPendingNodes(RSDrawableSlot::ENV_FOREGROUND_COLOR);
    EXPECT_FALSE(node.dirtySlots_.empty());

    node.UpdateDirtySlotsAndPendingNodes(RSDrawableSlot::SHADOW);
    EXPECT_FALSE(node.dirtySlots_.empty());

    node.UpdateDirtySlotsAndPendingNodes(RSDrawableSlot::BACKGROUND_COLOR);
    EXPECT_FALSE(node.dirtySlots_.empty());

    node.UpdateDirtySlotsAndPendingNodes(RSDrawableSlot::BACKGROUND_SHADER);
    EXPECT_FALSE(node.dirtySlots_.empty());

    node.UpdateDirtySlotsAndPendingNodes(RSDrawableSlot::BACKGROUND_IMAGE);
    EXPECT_FALSE(node.dirtySlots_.empty());

    node.UpdateDirtySlotsAndPendingNodes(RSDrawableSlot::BACKGROUND_FILTER);
    EXPECT_FALSE(node.dirtySlots_.empty());
}


/**
 * @tc.name: MarkFilterCacheFlags01
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9T3XY
 */
HWTEST_F(RSRenderNodeTest2, MarkFilterCacheFlags01, TestSize.Level1)
{
    RSRenderNode node(id, context);
    bool needRequestNextVsync = true;
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    filterDrawable->GetCachePlanner()->MarkFilterForceUseCache(true);
    filterDrawable->GetCachePlanner()->MarkFilterForceClearCache();
    filterDrawable->cachePlanner_->skipFrameController_.pendingPurge_ = true;
    auto& properties = node.GetMutableRenderProperties();
    properties.GetEffectProperties().SetBackgroundFilter(std::make_shared<RSFilter>());
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());
    node.MarkFilterCacheFlags(filterDrawable, *rsDirtyManager, needRequestNextVsync);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: MarkFilterCacheFlags02
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9T3XY
 */
HWTEST_F(RSRenderNodeTest2, MarkFilterCacheFlags02, TestSize.Level1)
{
    RSRenderNode node(id, context);
    bool needRequestNextVsync = false;
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    filterDrawable->cachePlanner_->stagingParams_.forceClearCache = true;
    filterDrawable->cachePlanner_->cacheContext_.forceUseCache = true;
    filterDrawable->cachePlanner_->cacheContext_.filterBelowDirty = true;
    filterDrawable->cachePlanner_->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 1);
    auto& properties = node.GetMutableRenderProperties();
    properties.GetEffectProperties().SetBackgroundFilter(std::make_shared<RSFilter>());
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());
    node.MarkFilterCacheFlags(filterDrawable, *rsDirtyManager, needRequestNextVsync);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: MarkFilterCacheFlags03
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9T3XY
 */
HWTEST_F(RSRenderNodeTest2, MarkFilterCacheFlags03, TestSize.Level1)
{
    RSRenderNode node(id, context);
    bool needRequestNextVsync = true;
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    filterDrawable->cachePlanner_->stagingParams_.forceClearCache = false;
    filterDrawable->cachePlanner_->cacheContext_.forceUseCache = true;
    filterDrawable->cachePlanner_->skipFrameController_.pendingPurge_ = true;
    auto& properties = node.GetMutableRenderProperties();
    properties.GetEffectProperties().SetBackgroundFilter(std::make_shared<RSFilter>());
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());
    node.MarkFilterCacheFlags(filterDrawable, *rsDirtyManager, needRequestNextVsync);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: MarkFilterCacheFlags04
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9T3XY
 */
HWTEST_F(RSRenderNodeTest2, MarkFilterCacheFlags04, TestSize.Level1)
{
    RSRenderNode node(id, context);
    bool needRequestNextVsync = false;
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    filterDrawable->cachePlanner_->stagingParams_.forceClearCache = true;
    filterDrawable->cachePlanner_->cacheContext_.forceUseCache = false;
    filterDrawable->cachePlanner_->cacheContext_.filterBelowDirty = true;
    filterDrawable->cachePlanner_->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 1);
    auto& properties = node.GetMutableRenderProperties();
    properties.GetEffectProperties().SetBackgroundFilter(std::make_shared<RSFilter>());
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());
    node.MarkFilterCacheFlags(filterDrawable, *rsDirtyManager, needRequestNextVsync);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: MarkFilterCacheFlags05
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9T3XY
 */
HWTEST_F(RSRenderNodeTest2, MarkFilterCacheFlags05, TestSize.Level1)
{
    RSRenderNode node(id, context);
    bool needRequestNextVsync = false;
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    filterDrawable->cachePlanner_->stagingParams_.forceClearCache = true;
    filterDrawable->cachePlanner_->cacheContext_.forceUseCache = true;
    filterDrawable->cachePlanner_->cacheContext_.filterBelowDirty = false;
    filterDrawable->cachePlanner_->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 1);
    auto& properties = node.GetMutableRenderProperties();
    properties.GetEffectProperties().SetBackgroundFilter(std::make_shared<RSFilter>());
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());
    node.MarkFilterCacheFlags(filterDrawable, *rsDirtyManager, needRequestNextVsync);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: MarkFilterCacheFlags06
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9T3XY
 */
HWTEST_F(RSRenderNodeTest2, MarkFilterCacheFlags06, TestSize.Level1)
{
    RSRenderNode node(id, context);
    bool needRequestNextVsync = false;
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    filterDrawable->cachePlanner_->stagingParams_.forceClearCache = true;
    filterDrawable->cachePlanner_->cacheContext_.forceUseCache = false;
    filterDrawable->cachePlanner_->cacheContext_.filterBelowDirty = false;
    filterDrawable->cachePlanner_->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 1);
    auto& properties = node.GetMutableRenderProperties();
    properties.GetEffectProperties().SetBackgroundFilter(std::make_shared<RSFilter>());
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());
    node.MarkFilterCacheFlags(filterDrawable, *rsDirtyManager, needRequestNextVsync);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: MarkFilterCacheFlags07
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9T3XY
 */
HWTEST_F(RSRenderNodeTest2, MarkFilterCacheFlags07, TestSize.Level1)
{
    RSRenderNode node(id, context);
    bool needRequestNextVsync = true;
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    filterDrawable->cachePlanner_->stagingParams_.forceClearCache = true;
    filterDrawable->cachePlanner_->cacheContext_.forceUseCache = true;
    filterDrawable->cachePlanner_->cacheContext_.filterBelowDirty = false;
    filterDrawable->cachePlanner_->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 1);
    auto& properties = node.GetMutableRenderProperties();
    properties.GetEffectProperties().SetBackgroundFilter(std::make_shared<RSFilter>());
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());
    node.MarkFilterCacheFlags(filterDrawable, *rsDirtyManager, needRequestNextVsync);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: MarkFilterCacheFlags08
 * @tc.desc: test
 * @tc.type: FUNC
 * @tc.require: issueI9T3XY
 */
HWTEST_F(RSRenderNodeTest2, MarkFilterCacheFlags08, TestSize.Level1)
{
    RSRenderNode node(id, context);
    bool needRequestNextVsync = true;
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    filterDrawable->cachePlanner_->stagingParams_.forceClearCache = true;
    filterDrawable->cachePlanner_->cacheContext_.forceUseCache = false;
    filterDrawable->cachePlanner_->cacheContext_.filterBelowDirty = false;
    filterDrawable->cachePlanner_->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 1);
    auto& properties = node.GetMutableRenderProperties();
    properties.GetEffectProperties().SetBackgroundFilter(std::make_shared<RSFilter>());
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());
    node.MarkFilterCacheFlags(filterDrawable, *rsDirtyManager, needRequestNextVsync);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: MarkFilterCacheFlags009
 * @tc.desc: test
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, MarkFilterCacheFlags009, TestSize.Level1)
{
    RSRenderNode node(id, context);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    node.MarkFilterCacheFlags(filterDrawable, *rsDirtyManager, true);
}

/**
 * @tc.name: ResortChildrenTest02
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require: issueI9T3XY
 */
HWTEST_F(RSRenderNodeTest2, ResortChildrenTest02, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(id, context);
    auto node1 = std::make_shared<RSRenderNode>(id + 1, context);
    auto node2 = std::make_shared<RSRenderNode>(id + 2, context);
    auto node3 = std::make_shared<RSRenderNode>(id + 3, context);
    auto node4 = std::make_shared<RSRenderNode>(id + 4, context);
    auto node5 = std::make_shared<RSRenderNode>(id + 5, context);
    auto node6 = std::make_shared<RSRenderNode>(id + 6, context);
    auto node7 = std::make_shared<RSRenderNode>(id + 7, context);
    auto node8 = std::make_shared<RSRenderNode>(id + 8, context);
    auto node9 = std::make_shared<RSRenderNode>(id + 9, context);
    auto node0 = std::make_shared<RSRenderNode>(id + 10, context);
    auto fullChildrenList = std::make_shared<std::vector<std::shared_ptr<RSRenderNode>>>();
    fullChildrenList->emplace_back(std::move(node1));
    fullChildrenList->emplace_back(std::move(node2));
    fullChildrenList->emplace_back(std::move(node3));
    fullChildrenList->emplace_back(std::move(node4));
    fullChildrenList->emplace_back(std::move(node5));
    fullChildrenList->emplace_back(std::move(node6));
    fullChildrenList->emplace_back(std::move(node7));
    fullChildrenList->emplace_back(std::move(node8));
    fullChildrenList->emplace_back(std::move(node9));
    fullChildrenList->emplace_back(std::move(node0));
    node->fullChildrenList_ = fullChildrenList;
    node->isChildrenSorted_ = false;
    EXPECT_TRUE(!node->fullChildrenList_->empty());
    node->ResortChildren();
    EXPECT_TRUE(node->isChildrenSorted_);
}

/**
 * @tc.name: UpdateDrawableAfterPostPrepareTest
 * @tc.desc: UpdateDrawableAfterPostPrepareTest
 * @tc.type: FUNC
 * @tc.require: issueIBDI0L
 */
HWTEST_F(RSRenderNodeTest2, UpdateDrawableAfterPostPrepareTest, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    node->UpdateDrawableAfterPostPrepare(ModifierNG::RSModifierType::BACKGROUND_FILTER);
    EXPECT_TRUE(node->dirtySlots_.count(RSDrawableSlot::BACKGROUND_FILTER) != 0);
}

/**
 * @tc.name: DumpModifiersTest
 * @tc.desc: DumpModifiersTest test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, DumpModifiersTest, TestSize.Level1)
{
    std::shared_ptr<RSRenderNode> nodeTest = std::make_shared<RSRenderNode>(0);
    EXPECT_NE(nodeTest, nullptr);
    std::string outTest = "";
    nodeTest->DumpModifiers(outTest);
    EXPECT_EQ(outTest, "");
    auto modifier = std::make_shared<ModifierNG::RSAlphaRenderModifier>();
    auto property = std::make_shared<RSRenderProperty<float>>();
    modifier->AttachProperty(ModifierNG::RSPropertyType::ALPHA, property);
    nodeTest->modifiersNG_[ModifierNG::RSModifierType::ALPHA].emplace_back(modifier);
    nodeTest->DumpModifiers(outTest);
    EXPECT_NE(outTest, "");
}

/**
 * @tc.name: ApplyPositionZModifierTest
 * @tc.desc: ApplyPositionZModifier test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, ApplyPositionZModifierTest, TestSize.Level1)
{
    constexpr auto transformModifierType = static_cast<uint16_t>(ModifierNG::RSModifierType::TRANSFORM);
    auto node = std::make_shared<RSRenderNode>(1);
    EXPECT_NE(node, nullptr);
    node->ApplyPositionZModifier();
    EXPECT_FALSE(node->dirtyTypesNG_.test(transformModifierType));
    node->dirtyTypesNG_.set(transformModifierType, true);
    node->ApplyPositionZModifier();
    EXPECT_TRUE(node->dirtyTypesNG_.test(transformModifierType));

    auto transformModifier = std::make_shared<ModifierNG::RSTransformRenderModifier>();
    node->AddModifier(transformModifier);
    node->ApplyPositionZModifier();
    EXPECT_FALSE(node->dirtyTypesNG_.test(transformModifierType));

    RSDisplayNodeConfig config;
    NodeId nodeId = 2;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(nodeId, config);
    displayNode->AddModifier(transformModifier);
    displayNode->ApplyPositionZModifier();
    EXPECT_FALSE(displayNode->dirtyTypesNG_.test(transformModifierType));
    displayNode->dirtyTypesNG_.set(transformModifierType, true);
    displayNode->ApplyPositionZModifier();
    EXPECT_FALSE(displayNode->dirtyTypesNG_.test(transformModifierType));
}

/**
 * @tc.name: FilterModifiersByPidTest
 * @tc.desc: FilterModifiersByPid test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, FilterModifiersByPidTest, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(1);
    EXPECT_NE(node, nullptr);
    auto transformModifier = std::make_shared<ModifierNG::RSTransformRenderModifier>();
    node->AddModifier(transformModifier);
    node->FilterModifiersByPid(1);
    EXPECT_FALSE(node->GetModifiersNG(ModifierNG::RSModifierType::TRANSFORM).empty());
    node->FilterModifiersByPid(0);
    EXPECT_TRUE(node->GetModifiersNG(ModifierNG::RSModifierType::TRANSFORM).empty());
}

/**
 * @tc.name: GetDrawableVecTest001
 * @tc.desc: GetDrawableVec test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, GetDrawableVecTest001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    EXPECT_NE(node, nullptr);
    node->drawableVec_ = nullptr;
    node->GetDrawableVec(__func__);
    EXPECT_NE(node->drawableVec_, nullptr);
}

/**
 * @tc.name: SetIsOnTheTreeTest002
 * @tc.desc: SetIsOnTheTree test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, SetIsOnTheTreeTest002, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(0);
    EXPECT_NE(node, nullptr);
    node->isTextureExportNode_ = true;
    node->isOnTheTree_ = false;
    node->SetIsOnTheTree(true, 0, 1, 1, 1);
    node->isOnTheTree_ = true;
    node->SetIsOnTheTree(false, 0, 1, 1, 1);
}

/**
 * @tc.name: ClearDrawableVec2Test001
 * @tc.desc: ClearDrawableVec2 test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, ClearDrawableVec2Test001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    EXPECT_NE(node, nullptr);
    node->SetDrawableVecNeedClear(true);
    node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::CONTENT_STYLE)] =
        std::make_shared<DrawableV2::RSBackgroundColorDrawable>();
    node->ClearDrawableVec2();
    EXPECT_EQ(node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::CONTENT_STYLE)], nullptr);

    auto backgroundColorDrawable =
        std::make_shared<DrawableV2::RSBackgroundColorDrawable>();
    node->SetDrawableVecNeedClear(true);
    node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::TRANSITION)] =
        std::make_shared<DrawableV2::RSBackgroundColorDrawable>();
    node->ClearDrawableVec2();
    EXPECT_EQ(node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::TRANSITION)], nullptr);
    node->SetDrawableVecNeedClear(true);
    node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_STYLE)] =
        std::make_shared<DrawableV2::RSBackgroundColorDrawable>();
    node->ClearDrawableVec2();
    EXPECT_EQ(node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_STYLE)], nullptr);

    node->SetDrawableVecNeedClear(true);
    node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::FOREGROUND_STYLE)] =
        std::make_shared<DrawableV2::RSBackgroundColorDrawable>();
    node->ClearDrawableVec2();
    EXPECT_EQ(node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::FOREGROUND_STYLE)], nullptr);

    node->SetDrawableVecNeedClear(true);
    node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::OVERLAY)] =
        std::make_shared<DrawableV2::RSBackgroundColorDrawable>();
    node->ClearDrawableVec2();
    EXPECT_EQ(node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::OVERLAY)], nullptr);
}

/**
 * @tc.name: InitRenderDrawableAndDrawableVec001
 * @tc.desc: InitRenderDrawableAndDrawableVec test if not reset node on the tree
 * @tc.type: FUNC
 * @tc.require: issues20621
 */
HWTEST_F(RSRenderNodeTest2, InitRenderDrawableAndDrawableVec001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    EXPECT_NE(node, nullptr);
    node->released_ = false;

    std::shared_ptr<RSRenderNode> child = std::make_shared<RSRenderNode>(1);
    EXPECT_NE(child, nullptr);

    // renderDrawable_ not null, drawableVec_ not null
    node->renderDrawable_ = std::make_shared<RSRenderNodeDrawableAdapterBoy>(child);
    EXPECT_NE(node->renderDrawable_, nullptr);
    node->drawableVec_ = std::make_unique<RSDrawable::Vec>();
    node->InitRenderDrawableAndDrawableVec();
    EXPECT_NE(static_cast<int>(node->dirtyStatus_), 1);
    EXPECT_FALSE(node->released_);

    // renderDrawable_ null, drawableVec_ null
    node->renderDrawable_ = nullptr;
    EXPECT_EQ(node->renderDrawable_, nullptr);
    node->drawableVec_ = nullptr;
    node->InitRenderDrawableAndDrawableVec();
    EXPECT_NE(static_cast<int>(node->dirtyStatus_), 1);
    EXPECT_FALSE(node->released_);
}

/**
 * @tc.name: InitRenderDrawableAndDrawableVec002
 * @tc.desc: InitRenderDrawableAndDrawableVec test if reset on node the tree
 * @tc.type: FUNC
 * @tc.require: issues20621
 */
HWTEST_F(RSRenderNodeTest2, InitRenderDrawableAndDrawableVec002, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    EXPECT_NE(node, nullptr);

    std::shared_ptr<RSRenderNode> parent = std::make_shared<RSRenderNode>(1);
    EXPECT_NE(parent, nullptr);
    std::shared_ptr<RSRenderNode> child = std::make_shared<RSRenderNode>(2);
    EXPECT_NE(child, nullptr);

    node->renderDrawable_ = std::make_shared<RSRenderNodeDrawableAdapterBoy>(child);
    EXPECT_NE(node->renderDrawable_, nullptr);
    node->drawableVec_ = std::make_unique<RSDrawable::Vec>();

    node->released_ = true;
    EXPECT_TRUE(node->parent_.expired());
    EXPECT_EQ(node->stagingRenderParams_, nullptr);
    node->InitRenderDrawableAndDrawableVec();
    EXPECT_EQ(static_cast<int>(node->dirtyStatus_), 1);
    EXPECT_FALSE(node->released_);

    node->released_ = true;
    std::unique_ptr<RSRenderParams> stagingRenderParams = std::make_unique<RSRenderParams>(0);
    EXPECT_NE(stagingRenderParams, nullptr);
    node->stagingRenderParams_ = std::move(stagingRenderParams);
    node->SetParent(parent);
    EXPECT_FALSE(node->parent_.expired());
    EXPECT_NE(node->stagingRenderParams_, nullptr);
    node->InitRenderDrawableAndDrawableVec();
    EXPECT_TRUE(node->stagingRenderParams_->dirtyType_.test(RSRenderParamsDirtyType::MATRIX_DIRTY));
    EXPECT_TRUE(node->stagingRenderParams_->dirtyType_.test(RSRenderParamsDirtyType::DRAWING_CACHE_TYPE_DIRTY));
    EXPECT_EQ(static_cast<int>(node->dirtyStatus_), 1);
    EXPECT_TRUE(node->parent_.lock()->dirtyTypesNG_.test(static_cast<size_t>(ModifierNG::RSModifierType::CHILDREN)));
    EXPECT_FALSE(node->released_);
}

/**
 * @tc.name: MarkBlurIntersectWithDRM
 * @tc.desc: MarkBlurIntersectWithDRM test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, MarkBlurIntersectWithDRM, TestSize.Level1)
{
    // material filter
    RSRenderNode backgroundNode(id, context);
    auto& bgProperties = backgroundNode.GetMutableRenderProperties();
    bgProperties.GetEffectProperties().GetFilterEffect().materialFilter_ = std::make_shared<RSFilter>();
    backgroundNode.MarkBlurIntersectWithDRM(true, true);
    auto filterDrawable = std::make_shared<DrawableV2::RSMaterialFilterDrawable>();
    backgroundNode.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::MATERIAL_FILTER)] = filterDrawable;
    backgroundNode.MarkBlurIntersectWithDRM(true, true);
    EXPECT_EQ(filterDrawable->stagingIntersectWithDRM_, true);
}

/**
 * @tc.name: NodeDrawLargeAreaBlur
 * @tc.desc: NodeDrawLargeAreaBlur test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, NodeDrawLargeAreaBlur, TestSize.Level1)
{
    // material filter
    RSRenderNode backgroundNode(id, context);
    auto& bgProperties = backgroundNode.GetMutableRenderProperties();
    bgProperties.GetEffectProperties().GetFilterEffect().materialFilter_ = std::make_shared<RSFilter>();
    auto filterDrawable = std::make_shared<DrawableV2::RSMaterialFilterDrawable>();
    backgroundNode.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::MATERIAL_FILTER)] = filterDrawable;
    std::pair<bool, bool> nodeBlurState = {true, true};
    backgroundNode.NodeDrawLargeAreaBlur(nodeBlurState);
    EXPECT_EQ(nodeBlurState.first, false);
    EXPECT_EQ(nodeBlurState.second, false);
}

/**
 * @tc.name: InvokeFilterDrawable
 * @tc.desc: InvokeFilterDrawable test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, InvokeFilterDrawable, TestSize.Level1)
{
    // material filter
    RSRenderNode backgroundNode(id, context);
    auto& bgProperties = backgroundNode.GetMutableRenderProperties();
    bgProperties.GetEffectProperties().GetFilterEffect().materialFilter_ = std::make_shared<RSFilter>();
    auto filterDrawable = std::make_shared<DrawableV2::RSMaterialFilterDrawable>();
    backgroundNode.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::MATERIAL_FILTER)] = filterDrawable;
    EXPECT_EQ(backgroundNode.InvokeFilterDrawable(RSDrawableSlot::MATERIAL_FILTER, nullptr), false);
    auto invokeFunc = [](std::shared_ptr<DrawableV2::RSFilterDrawable> drawable) {
        auto cachePlanner = drawable ? drawable->GetCachePlanner() : nullptr;
        if (cachePlanner != nullptr) {
            cachePlanner->MarkFilterForceClearCache();
        }
    };
    EXPECT_EQ(backgroundNode.InvokeFilterDrawable(RSDrawableSlot::MATERIAL_FILTER, invokeFunc), true);
    EXPECT_EQ(backgroundNode.InvokeFilterDrawable(RSDrawableSlot::BACKGROUND_FILTER, invokeFunc), false);
}

/**
 * @tc.name: GetFilterDrawable2
 * @tc.desc: GetFilterDrawable2 test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, GetFilterDrawable2, TestSize.Level1)
{
    // material filter
    RSRenderNode backgroundNode(id, context);
    auto& bgProperties = backgroundNode.GetMutableRenderProperties();
    bgProperties.GetEffectProperties().GetFilterEffect().materialFilter_ = std::make_shared<RSFilter>();
    auto filterDrawable = std::make_shared<DrawableV2::RSMaterialFilterDrawable>();
    backgroundNode.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::MATERIAL_FILTER)] = filterDrawable;
    EXPECT_EQ(backgroundNode.GetFilterDrawable(RSDrawableSlot::BACKGROUND_IMAGE) != nullptr, false);
    EXPECT_EQ(backgroundNode.GetFilterDrawable(RSDrawableSlot::MATERIAL_FILTER) != nullptr, true);
    EXPECT_EQ(backgroundNode.GetFilterDrawable(RSDrawableSlot::BACKGROUND_FILTER) != nullptr, false);
}

/**
 * @tc.name: MarkFilterOffscreenNodeAndCheckNeedForceClearCache
 * @tc.desc: MarkFilterOffscreenNodeAndCheckNeedForceClearCache test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, MarkFilterOffscreenNodeAndCheckNeedForceClearCache, TestSize.Level1)
{
    // material filter
    RSRenderNode backgroundNode(id, context);
    auto& bgProperties = backgroundNode.GetMutableRenderProperties();
    bgProperties.GetEffectProperties().GetFilterEffect().materialFilter_ = std::make_shared<RSFilter>();
    bgProperties.GetEffectProperties().SetBackgroundFilter(std::make_shared<RSFilter>());
    bgProperties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());
    auto filterDrawable = std::make_shared<DrawableV2::RSMaterialFilterDrawable>();
    backgroundNode.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::MATERIAL_FILTER)] = filterDrawable;

    // cachePlanner is nullptr: should skip planner invocation and not crash
    filterDrawable->cachePlanner_ = nullptr;
    auto backgroundFilterDrawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    backgroundFilterDrawable->cachePlanner_ = nullptr;
    backgroundNode.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_FILTER)] =
        backgroundFilterDrawable;
    auto compositingFilterDrawable = std::make_shared<DrawableV2::RSCompositingFilterDrawable>();
    compositingFilterDrawable->cachePlanner_ = nullptr;
    backgroundNode.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COMPOSITING_FILTER)] =
        compositingFilterDrawable;
    backgroundNode.MarkFilterOffscreenNodeAndCheckNeedForceClearCache(1);
    EXPECT_EQ(filterDrawable->GetCachePlanner(), nullptr);
    EXPECT_EQ(backgroundFilterDrawable->GetCachePlanner(), nullptr);
    EXPECT_EQ(compositingFilterDrawable->GetCachePlanner(), nullptr);
}

/**
 * @tc.name: CollectAndUpdateLocalEffectRect001
 * @tc.desc: CollectAndUpdateLocalEffectRect test
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, CollectAndUpdateLocalEffectRect001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    node->dirtySlots_.insert(RSDrawableSlot::BACKGROUND_FILTER);
    node->dirtySlots_.insert(RSDrawableSlot::COMPOSITING_FILTER);
    node->dirtySlots_.insert(RSDrawableSlot::MATERIAL_FILTER);
    auto& properties = node->GetMutableRenderProperties();
    properties.GetEffectProperties().SetBackgroundFilter(std::make_shared<RSFilter>());
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());

    node->selfDrawRect_ = RectF();
    node->CollectAndUpdateLocalEffectRect();
    EXPECT_EQ(node->selfDrawRect_, RectF());
}

/**
 * @tc.name: EffectRectWithCoverageFilter
 * @tc.desc: The coverage filter DRAW rect expands the self draw rect.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, EffectRectWithCoverageFilter, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    auto& properties = node->GetMutableRenderProperties();
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 100.f));

    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchLeftRenderTag>(10.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();

    node->dirtySlots_.insert(RSDrawableSlot::COVERAGE_FILTER);
    node->selfDrawRect_ = RectF();
    node->CollectAndUpdateLocalEffectRect();
    // The local draw rect is no longer trimmed; the trailing pixel is dropped in device space.
    EXPECT_FLOAT_EQ(node->GetSelfDrawRect().left_, -10.f);
    EXPECT_FLOAT_EQ(node->GetSelfDrawRect().width_, 110.f);
}

/**
 * @tc.name: EffectRectNegativeCoverage
 * @tc.desc: A negative stretch does not expand, so the self draw rect stays at the bounds.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, EffectRectNegativeCoverage, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    auto& properties = node->GetMutableRenderProperties();
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 100.f));

    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchLeftRenderTag>(-10.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();

    node->dirtySlots_.insert(RSDrawableSlot::COVERAGE_FILTER);
    node->selfDrawRect_ = RectF();
    node->CollectAndUpdateLocalEffectRect();
    EXPECT_FLOAT_EQ(node->GetSelfDrawRect().left_, 0.f);
    EXPECT_FLOAT_EQ(node->GetSelfDrawRect().width_, 100.f);
}

/**
 * @tc.name: CollectAndUpdateLocalPixelStretchRectPersists
 * @tc.desc: Solo pixel stretch keeps its local expansion across clean slots.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, CollectAndUpdateLocalPixelStretchRectPersists, TestSize.Level1)
{
    RSRenderNode node(id, context);
    auto& properties = node.GetMutableRenderProperties();
    const RectF bounds(0.f, 0.f, 100.f, 100.f);
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 100.f));

    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchLeftRenderTag>(10.f);
    psFilter->Setter<PixelStretchTopRenderTag>(10.f);
    psFilter->Setter<PixelStretchRightRenderTag>(10.f);
    psFilter->Setter<PixelStretchBottomRenderTag>(10.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();

    node.dirtySlots_.clear();
    node.selfDrawRect_ = bounds;
    node.CollectAndUpdateLocalPixelStretchRect();
    EXPECT_EQ(node.GetSelfDrawRect(), bounds);

    node.dirtySlots_.emplace(RSDrawableSlot::COVERAGE_FILTER);
    node.selfDrawRect_ = bounds;
    node.CollectAndUpdateLocalPixelStretchRect();
    EXPECT_EQ(node.GetSelfDrawRect(), RectF(-10.f, -10.f, 122.f, 122.f));

    // Geometry-only updates keep the last valid local expansion.
    node.dirtySlots_.clear();
    node.selfDrawRect_ = bounds;
    node.CollectAndUpdateLocalPixelStretchRect();
    EXPECT_EQ(node.GetSelfDrawRect(), RectF(-10.f, -10.f, 122.f, 122.f));
}

/**
 * @tc.name: GetPixelStretchDirtyRectCoordinates
 * @tc.desc: Solo pixel stretch maps the legacy dirty rect only when absolute coordinates are requested.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, GetPixelStretchDirtyRectCoordinates, TestSize.Level1)
{
    RSProperties properties;
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 100.f));
    properties.SetTranslate(Vector2f(20.f, 30.f));
    ASSERT_NE(properties.GetBoundsGeometry(), nullptr);
    properties.GetBoundsGeometry()->UpdateMatrix(nullptr, std::nullopt);

    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchLeftRenderTag>(5.f);
    psFilter->Setter<PixelStretchTopRenderTag>(5.f);
    psFilter->Setter<PixelStretchRightRenderTag>(5.f);
    psFilter->Setter<PixelStretchBottomRenderTag>(5.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();

    RectI localDirtyRect;
    RSPropertiesPainter::GetPixelStretchDirtyRect(localDirtyRect, properties, false);
    EXPECT_EQ(localDirtyRect, RectI(-5, -5, 112, 112));

    RectI absDirtyRect;
    RSPropertiesPainter::GetPixelStretchDirtyRect(absDirtyRect, properties, true);
    EXPECT_EQ(absDirtyRect, RectI(15, 25, 112, 112));
}

/**
 * @tc.name: CalVisibleFilterRect001
 * @tc.desc: CalVisibleFilterRect test
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, CalVisibleFilterRect001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    auto geo = node->GetRenderProperties().boundsGeo_;
    node->CalVisibleFilterRect(std::nullopt, std::nullopt);
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    node->GetDrawableVec(__func__)[static_cast<uint32_t>(RSDrawableSlot::BACKGROUND_FILTER)] =
        filterDrawable;

    auto absRect = RectI(0, 0, 10, 10);
    node->CalVisibleFilterRect(absRect, Drawing::Matrix(), std::nullopt, std::nullopt);
    EXPECT_EQ(node->GetFilterRegionInfo().defaultFilterRegion_, absRect);

    node->GetMutableRenderProperties().boundsGeo_ = nullptr;
    node->CalVisibleFilterRect(std::nullopt, std::nullopt);
}

/**
 * @tc.name: GetRSFilterDrawableWithSlot001
 * @tc.desc: GetRSFilterDrawableWithSlot test
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, GetRSFilterDrawableWithSlot001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    EXPECT_EQ(node->GetRSFilterWithSlot(RSDrawableSlot::SHADOW), nullptr);
}

/**
 * @tc.name: GetFilterDrawableSnapshotRegion001
 * @tc.desc: GetFilterDrawableSnapshotRegion test
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, GetFilterDrawableSnapshotRegion001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    auto& properties = node->GetMutableRenderProperties();
    properties.GetEffectProperties().SetBackgroundFilter(std::make_shared<RSFilter>());
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    node->GetDrawableVec(__func__)[static_cast<uint32_t>(RSDrawableSlot::BACKGROUND_FILTER)] =
        filterDrawable;
    node->UpdateFilterRectInfo();
    EXPECT_EQ(node->GetFilterDrawableSnapshotRegion(), RectI());
}

/**
 * @tc.name: UpdateDrawableEnableEDR
 * @tc.desc: Test function UpdateDrawableEnableEDR
 * @tc.type: FUNC
 * @tc.require: issueICD8D6
 */
HWTEST_F(RSRenderNodeTest2, UpdateDrawableEnableEDR, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(2);
    node->stagingRenderParams_ = std::make_unique<RSRenderParams>(0);
    node->UpdateDrawableEnableEDR();
    EXPECT_FALSE(node->enableHdrEffect_);
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    filterDrawable->enableEDREffect_ = true;
    node->GetDrawableVec(__func__)[static_cast<uint32_t>(RSDrawableSlot::BACKGROUND_FILTER)] =
        filterDrawable;
    node->UpdateDrawableEnableEDR();
    EXPECT_TRUE(node->enableHdrEffect_);
}

/**
 * @tc.name: UpdateFilterCacheWithBackgroundAndAlphaDirtyTest
 * @tc.desc: Test function UpdateFilterCacheWithBackgroundAndAlphaDirtyTest
 * @tc.type: FUNC
 * @tc.require: issueICD8D6
 */
HWTEST_F(RSRenderNodeTest2, UpdateFilterCacheWithBackgroundAndAlphaDirtyTest, TestSize.Level1)
{
    // both false
    {
        auto renderNode = std::make_shared<RSRenderNode>(1);
        ASSERT_NE(renderNode, nullptr);
        renderNode->UpdateFilterCacheWithBackgroundDirty();
    }

    // alphaDirty
    {
        auto renderNode = std::make_shared<RSRenderNode>(1);
        ASSERT_NE(renderNode, nullptr);
        renderNode->dirtyTypesNG_.set(static_cast<size_t>(ModifierNG::RSModifierType::ALPHA), true);
        renderNode->UpdateFilterCacheWithBackgroundDirty();
    }

    // both true
    {
        auto renderNode = std::make_shared<RSRenderNode>(1);
        renderNode->dirtyTypesNG_.set(static_cast<size_t>(ModifierNG::RSModifierType::ALPHA), true);
        auto backgroundColorDrawable = std::make_shared<DrawableV2::RSBackgroundColorDrawable>();
        EXPECT_NE(backgroundColorDrawable, nullptr);
        renderNode->GetDrawableVec(__func__)[static_cast<uint32_t>(RSDrawableSlot::BACKGROUND_COLOR)]
            = backgroundColorDrawable;
        renderNode->UpdateFilterCacheWithBackgroundDirty();
    }
}

/**
 * @tc.name: UpdateFilterCacheWithBackgroundDirtyTest3
 * @tc.desc: Test function UpdateFilterCacheWithBackgroundDirty
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, UpdateFilterCacheWithBackgroundDirtyTest3, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(id, context);
    ASSERT_NE(node, nullptr);
    // disable filter cache
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(false);
    EXPECT_FALSE(RSFilterCacheManager::IsFilterCacheEnabled());
    node->UpdateFilterCacheWithBackgroundDirty();
    // re-enable
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(true);
    EXPECT_TRUE(RSFilterCacheManager::IsFilterCacheEnabled());
    node->UpdateFilterCacheWithBackgroundDirty();
}

/**
 * @tc.name: ApplyModifiersProcessUnionInfoAfterApplyModifiers001
 * @tc.desc: test ApplyModifiersProcessUnionInfoAfterApplyModifiers001
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, ApplyModifiersProcessUnionInfoAfterApplyModifiers001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    node->dirtyStatus_ = RSRenderNode::NodeDirty::DIRTY;
    node->dirtyTypesNG_.set(static_cast<size_t>(ModifierNG::RSModifierType::BOUNDS), true);
    node->stagingRenderParams_ = std::make_unique<RSRenderParams>(0);
    auto logFlag = RSLogManager::GetInstance().logFlag_;
    RSLogManager::GetInstance().logFlag_ = FLAG_DEBUG_NODE;

    node->ApplyModifiers();
    ASSERT_FALSE(node->renderProperties_.GetUseUnion());
    RSLogManager::GetInstance().logFlag_ = logFlag;
}

/**
 * @tc.name: ApplyModifiersProcessUnionInfoAfterApplyModifiers002
 * @tc.desc: test ApplyModifiersProcessUnionInfoAfterApplyModifiers001
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, ApplyModifiersProcessUnionInfoAfterApplyModifiers002, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    node->dirtyStatus_ = RSRenderNode::NodeDirty::DIRTY;
    node->stagingRenderParams_ = std::make_unique<RSRenderParams>(0);

    node->ApplyModifiers();
    ASSERT_FALSE(node->renderProperties_.GetUseUnion());
}

/**
 * @tc.name: ApplyModifiersProcessUnionInfoAfterApplyModifiers003
 * @tc.desc: test ApplyModifiers with USE_UNION dirty type set (true branch coverage)
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, ApplyModifiersProcessUnionInfoAfterApplyModifiers003, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    node->dirtyStatus_ = RSRenderNode::NodeDirty::DIRTY;
    node->dirtyTypesNG_.set(static_cast<size_t>(ModifierNG::RSModifierType::USE_UNION), true);
    node->stagingRenderParams_ = std::make_unique<RSRenderParams>(0);

    node->ApplyModifiers();
    ASSERT_FALSE(node->renderProperties_.GetUseUnion());
}

/**
 * @tc.name: ResetColorPickerAltMemoryOnTreeStateChange
 * @tc.desc: test ResetColorMemory is called when ColorPickAltManager node goes off the tree
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, ResetColorPickerAltMemoryOnTreeStateChange, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    EXPECT_NE(node, nullptr);

    // Create a color picker drawable with alt manager (useAlt = true)
    auto colorPickerDrawable = std::make_shared<DrawableV2::RSColorPickerDrawable>(true, node->GetId());
    EXPECT_NE(colorPickerDrawable, nullptr);
    EXPECT_NE(colorPickerDrawable->colorPickerManager_, nullptr);

    // Add the color picker drawable to the node
    node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable;

    // Cast to ColorPickAltManager to access pickedLuminance_
    auto altManager = std::static_pointer_cast<ColorPickAltManager>(colorPickerDrawable->colorPickerManager_);
    ASSERT_NE(altManager, nullptr);

    // Set a valid luminance value
    altManager->pickedLuminance_.store(200, std::memory_order_relaxed);
    EXPECT_EQ(altManager->pickedLuminance_.load(std::memory_order_relaxed), 200u);

    // Set node on the tree, then remove it - ResetColorMemory should reset luminance to invalid value
    node->SetIsOnTheTree(true, 0, 1, 1, 1);
    node->SetIsOnTheTree(false, 0, 1, 1, 1);

    // Verify that pickedLuminance_ was reset to RGBA_MAX + 1 (invalid initial value)
    EXPECT_EQ(altManager->pickedLuminance_.load(std::memory_order_relaxed),
        static_cast<uint32_t>(RGBA_MAX + 1));
}

/**
 * @tc.name: DirtySlotsPartialSync001
 * @tc.desc: test DirtySlotsPartialSync
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, DirtySlotsPartialSync001, TestSize.Level1)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSRenderNode>(0, rsContext);
    node->dirtySlots_.insert(RSDrawableSlot::CONTENT_STYLE);
    node->dirtySlots_.insert(RSDrawableSlot::CHILDREN);
    node->dirtySlots_.insert(RSDrawableSlot::INVALID);
    node->dirtySlots_.insert(RSDrawableSlot::MATERIAL_FILTER);
    node->DirtySlotsPartialSync();
    EXPECT_EQ(node->dirtySlots_.size(), 2);
}

HWTEST_F(RSRenderNodeTest2, UpdateFilterRectInfo_WithSDFShape_CallsCalcRect, TestSize.Level1)
{
    RSRenderNode node(id, context);

    auto sdfShape = RSNGRenderShapeBase::Create(RSNGEffectType::SDF_UNION_OP_SHAPE);
    ASSERT_NE(sdfShape, nullptr);

    node.GetMutableRenderProperties().SetSDFShape(sdfShape);

    node.UpdateFilterRectInfo();

    const RectF& transformDrawRect = sdfShape->GetTransformDrawRect();
    RectF boundsRect = node.GetRenderProperties().GetBoundsRect();

    EXPECT_FLOAT_EQ(transformDrawRect.GetLeft(), boundsRect.GetLeft());
    EXPECT_FLOAT_EQ(transformDrawRect.GetTop(), boundsRect.GetTop());
    EXPECT_FLOAT_EQ(transformDrawRect.GetWidth(), boundsRect.GetWidth());
    EXPECT_FLOAT_EQ(transformDrawRect.GetHeight(), boundsRect.GetHeight());
}

HWTEST_F(RSRenderNodeTest2, UpdateFilterRectInfo_WithSDFRRectShape_CallsCalcRect, TestSize.Level1)
{
    RSRenderNode node(id, context);

    auto sdfShape = RSNGRenderShapeBase::Create(RSNGEffectType::SDF_RRECT_SHAPE);
    ASSERT_NE(sdfShape, nullptr);

    node.GetMutableRenderProperties().SetSDFShape(sdfShape);

    node.UpdateFilterRectInfo();

    const RectF& transformDrawRect = sdfShape->GetTransformDrawRect();
    RectF boundsRect = node.GetRenderProperties().GetBoundsRect();

    EXPECT_FLOAT_EQ(transformDrawRect.GetLeft(), boundsRect.GetLeft());
    EXPECT_FLOAT_EQ(transformDrawRect.GetTop(), boundsRect.GetTop());
    EXPECT_FLOAT_EQ(transformDrawRect.GetWidth(), boundsRect.GetWidth());
    EXPECT_FLOAT_EQ(transformDrawRect.GetHeight(), boundsRect.GetHeight());
}

HWTEST_F(RSRenderNodeTest2, UpdateFilterRectInfo_WithSDFTriangleShape_CallsCalcRect, TestSize.Level1)
{
    RSRenderNode node(id, context);

    auto sdfShape = RSNGRenderShapeBase::Create(RSNGEffectType::SDF_TRIANGLE_SHAPE);
    ASSERT_NE(sdfShape, nullptr);

    node.GetMutableRenderProperties().SetSDFShape(sdfShape);

    node.UpdateFilterRectInfo();

    const RectF& transformDrawRect = sdfShape->GetTransformDrawRect();
    RectF boundsRect = node.GetRenderProperties().GetBoundsRect();

    EXPECT_FLOAT_EQ(transformDrawRect.GetLeft(), boundsRect.GetLeft());
    EXPECT_FLOAT_EQ(transformDrawRect.GetTop(), boundsRect.GetTop());
    EXPECT_FLOAT_EQ(transformDrawRect.GetWidth(), boundsRect.GetWidth());
    EXPECT_FLOAT_EQ(transformDrawRect.GetHeight(), boundsRect.GetHeight());
}

HWTEST_F(RSRenderNodeTest2, UpdateFilterRectInfo_WithSDFTransformShape_CallsCalcRect, TestSize.Level1)
{
    RSRenderNode node(id, context);

    auto sdfShape = RSNGRenderShapeBase::Create(RSNGEffectType::SDF_TRANSFORM_SHAPE);
    ASSERT_NE(sdfShape, nullptr);

    node.GetMutableRenderProperties().SetSDFShape(sdfShape);

    node.UpdateFilterRectInfo();

    const RectF& transformDrawRect = sdfShape->GetTransformDrawRect();
    RectF boundsRect = node.GetRenderProperties().GetBoundsRect();

    EXPECT_FLOAT_EQ(transformDrawRect.GetLeft(), boundsRect.GetLeft());
    EXPECT_FLOAT_EQ(transformDrawRect.GetTop(), boundsRect.GetTop());
    EXPECT_FLOAT_EQ(transformDrawRect.GetWidth(), boundsRect.GetWidth());
    EXPECT_FLOAT_EQ(transformDrawRect.GetHeight(), boundsRect.GetHeight());
}

HWTEST_F(RSRenderNodeTest2, UpdateFilterRectInfo_WithSDFDistortOpShape_CallsCalcRect, TestSize.Level1)
{
    RSRenderNode node(id, context);

    auto sdfShape = RSNGRenderShapeBase::Create(RSNGEffectType::SDF_DISTORT_OP_SHAPE);
    ASSERT_NE(sdfShape, nullptr);

    node.GetMutableRenderProperties().SetSDFShape(sdfShape);

    node.UpdateFilterRectInfo();

    const RectF& transformDrawRect = sdfShape->GetTransformDrawRect();
    RectF boundsRect = node.GetRenderProperties().GetBoundsRect();

    EXPECT_FLOAT_EQ(transformDrawRect.GetLeft(), boundsRect.GetLeft());
    EXPECT_FLOAT_EQ(transformDrawRect.GetTop(), boundsRect.GetTop());
    EXPECT_FLOAT_EQ(transformDrawRect.GetWidth(), boundsRect.GetWidth());
    EXPECT_FLOAT_EQ(transformDrawRect.GetHeight(), boundsRect.GetHeight());
}

HWTEST_F(RSRenderNodeTest2, UpdateFilterRectInfo_WithSDFEmptyShape_CallsCalcRect, TestSize.Level1)
{
    RSRenderNode node(id, context);

    auto sdfShape = RSNGRenderShapeBase::Create(RSNGEffectType::SDF_EMPTY_SHAPE);
    ASSERT_NE(sdfShape, nullptr);

    node.GetMutableRenderProperties().SetSDFShape(sdfShape);

    node.UpdateFilterRectInfo();

    const RectF& transformDrawRect = sdfShape->GetTransformDrawRect();
    RectF bounds = node.GetRenderProperties().GetBoundsRect();

    EXPECT_FLOAT_EQ(transformDrawRect.GetLeft(), bounds.GetLeft());
    EXPECT_FLOAT_EQ(transformDrawRect.GetTop(), bounds.GetTop());
    EXPECT_FLOAT_EQ(transformDrawRect.GetWidth(), bounds.GetWidth());
    EXPECT_FLOAT_EQ(transformDrawRect.GetHeight(), bounds.GetHeight());
}

HWTEST_F(RSRenderNodeTest2, UpdateFilterRectInfo_WithSDFSmoothUnionOpShape_CallsCalcRect, TestSize.Level1)
{
    RSRenderNode node(id, context);

    auto sdfShape = RSNGRenderShapeBase::Create(RSNGEffectType::SDF_SMOOTH_UNION_OP_SHAPE);
    ASSERT_NE(sdfShape, nullptr);

    node.GetMutableRenderProperties().SetSDFShape(sdfShape);

    node.UpdateFilterRectInfo();

    const RectF& transformDrawRect = sdfShape->GetTransformDrawRect();
    RectF boundsRect = node.GetRenderProperties().GetBoundsRect();

    EXPECT_FLOAT_EQ(transformDrawRect.GetLeft(), boundsRect.GetLeft());
    EXPECT_FLOAT_EQ(transformDrawRect.GetTop(), boundsRect.GetTop());
    EXPECT_FLOAT_EQ(transformDrawRect.GetWidth(), boundsRect.GetWidth());
    EXPECT_FLOAT_EQ(transformDrawRect.GetHeight(), boundsRect.GetHeight());
}

HWTEST_F(RSRenderNodeTest2, UpdateFilterRectInfo_WithSDFPixelmapShape_CallsCalcRect, TestSize.Level1)
{
    RSRenderNode node(id, context);

    auto sdfShape = RSNGRenderShapeBase::Create(RSNGEffectType::SDF_PIXELMAP_SHAPE);
    ASSERT_NE(sdfShape, nullptr);

    node.GetMutableRenderProperties().SetSDFShape(sdfShape);

    node.UpdateFilterRectInfo();

    const RectF& transformDrawRect = sdfShape->GetTransformDrawRect();
    RectF boundsRect = node.GetRenderProperties().GetBoundsRect();

    EXPECT_FLOAT_EQ(transformDrawRect.GetLeft(), boundsRect.GetLeft());
    EXPECT_FLOAT_EQ(transformDrawRect.GetTop(), boundsRect.GetTop());
    EXPECT_FLOAT_EQ(transformDrawRect.GetWidth(), boundsRect.GetWidth());
    EXPECT_FLOAT_EQ(transformDrawRect.GetHeight(), boundsRect.GetHeight());
}

/**
 * @tc.name: PrepareColorPicker001
 * @tc.desc: Test PrepareColorPicker with LIGHT contrast color scheme from PersistentPropertyManager
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, PrepareColorPicker001, TestSize.Level1)
{
    auto sContext = std::make_shared<RSContext>();
    std::weak_ptr<RSContext> weakContext = sContext;
    auto node = std::make_shared<RSRenderNode>(1, weakContext);

    // Create a ColorPicker drawable
    auto colorPickerDrawable = std::make_shared<DrawableV2::RSColorPickerDrawable>(false, 0);
    ASSERT_NE(colorPickerDrawable, nullptr);

    // Set it at COLOR_PICKER slot
    node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable;

    // Store LIGHT contrast color scheme property in PersistentPropertyManager
    auto contrastColorSchemeProperty = std::make_shared<RSPersistentContrastColorScheme>(ContrastColorScheme::LIGHT);
    sContext->GetMutablePersistentPropertyManager().Store(node->GetId(), contrastColorSchemeProperty);

    // Set state to COLOR_PICK_THIS_FRAME to trigger color picking
    colorPickerDrawable->stagingState_ = DrawableV2::ColorPickerState::COLOR_PICK_THIS_FRAME;

    // Call PrepareColorPicker with darkMode = true, should be overridden to false (LIGHT scheme)
    bool needSync = node->PrepareColorPicker(true);
    EXPECT_TRUE(needSync);
}

/**
 * @tc.name: PrepareColorPicker002
 * @tc.desc: Test PrepareColorPicker with DARK contrast color scheme from PersistentPropertyManager
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, PrepareColorPicker002, TestSize.Level1)
{
    auto sContext = std::make_shared<RSContext>();
    std::weak_ptr<RSContext> weakContext = sContext;
    auto node = std::make_shared<RSRenderNode>(1, weakContext);

    // Create a ColorPicker drawable
    auto colorPickerDrawable = std::make_shared<DrawableV2::RSColorPickerDrawable>(false, 0);
    ASSERT_NE(colorPickerDrawable, nullptr);

    // Set it at COLOR_PICKER slot
    node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable;

    // Store DARK contrast color scheme property in PersistentPropertyManager
    auto contrastColorSchemeProperty = std::make_shared<RSPersistentContrastColorScheme>(ContrastColorScheme::DARK);
    sContext->GetMutablePersistentPropertyManager().Store(node->GetId(), contrastColorSchemeProperty);

    // Set state to COLOR_PICK_THIS_FRAME to trigger color picking
    colorPickerDrawable->stagingState_ = DrawableV2::ColorPickerState::COLOR_PICK_THIS_FRAME;

    // Call PrepareColorPicker with darkMode = false, should be overridden to true (DARK scheme)
    bool needSync = node->PrepareColorPicker(false);
    EXPECT_TRUE(needSync);
}

/**
 * @tc.name: PrepareColorPicker003
 * @tc.desc: Test PrepareColorPicker with no property in PersistentPropertyManager
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, PrepareColorPicker003, TestSize.Level1)
{
    auto sContext = std::make_shared<RSContext>();
    std::weak_ptr<RSContext> weakContext = sContext;
    auto node = std::make_shared<RSRenderNode>(1, weakContext);

    // Create a ColorPicker drawable
    auto colorPickerDrawable = std::make_shared<DrawableV2::RSColorPickerDrawable>(false, 0);
    ASSERT_NE(colorPickerDrawable, nullptr);

    // Set it at COLOR_PICKER slot
    node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable;

    // No property stored in PersistentPropertyManager for this node
    colorPickerDrawable->stagingState_ = DrawableV2::ColorPickerState::COLOR_PICK_THIS_FRAME;

    // Call PrepareColorPicker, should use original darkMode
    bool needSync = node->PrepareColorPicker(true);
    EXPECT_TRUE(needSync);
}

/**
 * @tc.name: PrepareColorPicker004
 * @tc.desc: Test PrepareColorPicker with context nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, PrepareColorPicker004, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(1);

    // Create a ColorPicker drawable
    auto colorPickerDrawable = std::make_shared<DrawableV2::RSColorPickerDrawable>(false, 0);
    ASSERT_NE(colorPickerDrawable, nullptr);

    // Set it at COLOR_PICKER slot
    node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable;

    // Set state to COLOR_PICK_THIS_FRAME to trigger color picking
    colorPickerDrawable->stagingState_ = DrawableV2::ColorPickerState::COLOR_PICK_THIS_FRAME;

    // node has no context, context_.lock() returns nullptr
    bool needSync = node->PrepareColorPicker(true);
    EXPECT_TRUE(needSync);
}

/**
 * @tc.name: DestroyColorPickerInRender001
 * @tc.desc: Test DestroyColorPickerInRender with colorPickerDrawable nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, DestroyColorPickerInRender001, TestSize.Level1)
{
    auto sContext = std::make_shared<RSContext>();
    std::weak_ptr<RSContext> weakContext = sContext;
    constexpr NodeId nodeId = 1;
    auto node = std::make_shared<RSRenderNode>(nodeId, weakContext);

    // No color picker drawable set
    node->DestroyColorPickerInRender();

    // Verify no property is stored in PersistentPropertyManager (early return due to INVALID)
    auto property = sContext->GetPersistentPropertyManager().GetAs<RSPersistentContrastColorScheme>(
        nodeId, PersistentPropertyType::CONTRAST_COLOR_SCHEME);
    EXPECT_EQ(property, nullptr);
}

/**
 * @tc.name: DestroyColorPickerInRender002
 * @tc.desc: Test DestroyColorPickerInRender with context nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, DestroyColorPickerInRender002, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(1);

    // Create a ColorPicker drawable (default returns LIGHT, not INVALID)
    auto colorPickerDrawable = std::make_shared<DrawableV2::RSColorPickerDrawable>(false, 0);
    ASSERT_NE(colorPickerDrawable, nullptr);

    // Set it at COLOR_PICKER slot
    node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable;

    // node has no context, context_.lock() returns nullptr
    node->DestroyColorPickerInRender();

    // Verify GetLastContrastColorScheme returns LIGHT (non-INVALID)
    auto scheme = colorPickerDrawable->GetLastContrastColorScheme();
    EXPECT_NE(scheme, ContrastColorScheme::INVALID);
}

/**
 * @tc.name: DestroyColorPickerInRender003
 * @tc.desc: Test DestroyColorPickerInRender stores LIGHT scheme in PersistentPropertyManager
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, DestroyColorPickerInRender003, TestSize.Level1)
{
    auto sContext = std::make_shared<RSContext>();
    std::weak_ptr<RSContext> weakContext = sContext;
    constexpr NodeId nodeId = 1;
    auto node = std::make_shared<RSRenderNode>(nodeId, weakContext);

    // Create a ColorPicker drawable (default returns LIGHT)
    auto colorPickerDrawable = std::make_shared<DrawableV2::RSColorPickerDrawable>(false, 0);
    ASSERT_NE(colorPickerDrawable, nullptr);

    // Set it at COLOR_PICKER slot
    node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable;

    // Call DestroyColorPickerInRender
    node->DestroyColorPickerInRender();

    // Verify property is stored in PersistentPropertyManager
    auto property = sContext->GetPersistentPropertyManager().GetAs<RSPersistentContrastColorScheme>(
        nodeId, PersistentPropertyType::CONTRAST_COLOR_SCHEME);
    ASSERT_NE(property, nullptr);
    EXPECT_EQ(property->GetValue(), ContrastColorScheme::LIGHT);
}

/**
 * @tc.name: DestroyColorPickerInRender004
 * @tc.desc: Test DestroyColorPickerInRender stores DARK scheme in PersistentPropertyManager
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, DestroyColorPickerInRender004, TestSize.Level1)
{
    auto sContext = std::make_shared<RSContext>();
    std::weak_ptr<RSContext> weakContext = sContext;
    constexpr NodeId nodeId = 2;
    auto node = std::make_shared<RSRenderNode>(nodeId, weakContext);

    // Create a ColorPicker drawable
    auto colorPickerDrawable = std::make_shared<DrawableV2::RSColorPickerDrawable>(false, 0);
    ASSERT_NE(colorPickerDrawable, nullptr);

    // Set system dark mode to get DARK contrast color scheme
    colorPickerDrawable->colorPickerManager_->SetSystemDarkColorMode(true);

    // Set it at COLOR_PICKER slot
    node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COLOR_PICKER)] = colorPickerDrawable;

    // Call DestroyColorPickerInRender
    node->DestroyColorPickerInRender();

    // Verify property is stored in PersistentPropertyManager
    auto property = sContext->GetPersistentPropertyManager().GetAs<RSPersistentContrastColorScheme>(
        nodeId, PersistentPropertyType::CONTRAST_COLOR_SCHEME);
    ASSERT_NE(property, nullptr);
    EXPECT_EQ(property->GetValue(), ContrastColorScheme::DARK);
}

/**
 * @tc.name: AnimateWithAnimationManager001
 * @tc.desc: Verify Animate with non-null animationManager
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, AnimateWithAnimationManager001, TestSize.Level1)
{
    RSRenderNode node(id, context);
    // Add animation to make animationManager_ non-null
    auto property = std::make_shared<RSRenderAnimatableProperty<float>>(0.0f);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<float>>(0.0f);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<float>>(1.0f);
    auto animation = std::make_shared<RSRenderCurveAnimation>(1, 1, property, property1, property2);
    node.AddAnimation(animation);
    ASSERT_NE(node.GetAnimationManager(), nullptr);

    int64_t minLeftDelayTime = 0;
    int64_t nextFrameTime = 0;
    node.Animate(1, minLeftDelayTime, nextFrameTime, 0, false);
}

/**
 * @tc.name: ReSortChildrenByZIndex001
 * @tc.desc: Test ReSortChildrenByZIndex
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, ReSortChildrenByZIndex001, TestSize.Level1)
{
    RSRenderNode node(1);
    EXPECT_TRUE(node.isFullChildrenListValid_);
    node.ReSortChildrenByZIndex();
    EXPECT_FALSE(node.isFullChildrenListValid_);
}

#ifdef RS_ENABLE_UNI_RENDER
/**
 * @tc.name: PrepareSelfNodeForApplyModifiers001
 * @tc.desc: test PrepareSelfNodeForApplyModifiers on a node without cycle, flag is reset after call
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, PrepareSelfNodeForApplyModifiers001, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(id, context);
    node->SetGlobalAlpha(1.0f); // lazy-init stagingRenderParams_ to avoid null deref in SetAlpha
    EXPECT_FALSE(node->inTraversalPath_);
    node->PrepareSelfNodeForApplyModifiers();
    EXPECT_FALSE(node->inTraversalPath_); // RAII guard must reset the flag on exit
}

/**
 * @tc.name: PrepareSelfNodeForApplyModifiers002
 * @tc.desc: test PrepareSelfNodeForApplyModifiers detects cycle and avoids stack overflow
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, PrepareSelfNodeForApplyModifiers002, TestSize.Level1)
{
    auto nodeA = std::make_shared<RSRenderNode>(id, context);
    auto nodeB = std::make_shared<RSRenderNode>(id + 1, context);
    nodeA->SetGlobalAlpha(1.0f);
    nodeB->SetGlobalAlpha(1.0f);
    // build a detached 2-node cycle A<->B (AddChild reparents, so it is not reachable from root,
    // but a NodeId-based entry like UI capture can still hit it)
    nodeA->AddChild(nodeB);
    nodeB->AddChild(nodeA);
    EXPECT_FALSE(nodeA->inTraversalPath_);
    EXPECT_FALSE(nodeB->inTraversalPath_);
    // must not stack-overflow: re-entry of A is detected and skipped; outer guards reset both flags
    nodeA->PrepareSelfNodeForApplyModifiers();
    EXPECT_FALSE(nodeA->inTraversalPath_);
    EXPECT_FALSE(nodeB->inTraversalPath_);
}

/**
 * @tc.name: PrepareSelfNodeForApplyModifiers003
 * @tc.desc: test re-entry guard does not reset the flag it did not set
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderNodeTest2, PrepareSelfNodeForApplyModifiers003, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(id, context);
    node->SetGlobalAlpha(1.0f);
    // simulate that the node is already on the recursion stack (cycle re-entry)
    node->inTraversalPath_ = true;
    node->PrepareSelfNodeForApplyModifiers(); // must return early without running body or resetting flag
    // the re-entry guard is not the setter, so it must leave the flag untouched
    EXPECT_TRUE(node->inTraversalPath_);
    node->inTraversalPath_ = false; // cleanup
}
#endif

/**
 * @tc.name: SetStaticCached_FreezeFlagDirty001
 * @tc.desc: SetStaticCached dirties the node only when the freeze flag actually changes.
 * @tc.type: FUNC
 * @tc.require: issueIAEDYI
 */
HWTEST_F(RSRenderNodeTest2, SetStaticCached_FreezeFlagDirty001, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(0);
    ASSERT_NE(node, nullptr);
    node->InitRenderParams();

    // first call: freeze flag NONE -> FREEZED_BY_USER, changed -> SetDirty fires
    node->dirtyStatus_ = RSRenderNode::NodeDirty::CLEAN;
    node->SetStaticCached(true, false);  // isStaticCached_ = true, skips the trailing SetContentDirty
    EXPECT_EQ(node->GetDirtyStatus(), RSRenderNode::NodeDirty::DIRTY);

    // second call with the same value: freeze flag unchanged -> SetDirty must NOT fire
    node->dirtyStatus_ = RSRenderNode::NodeDirty::CLEAN;
    node->SetStaticCached(true, false);
    EXPECT_EQ(node->GetDirtyStatus(), RSRenderNode::NodeDirty::CLEAN);
}

/**
 * @tc.name: IsFilterCacheValidTest
 * @tc.desc: test function RSRenderNode::IsFilterCacheValid
 * @tc.type: FUNC
 */
 HWTEST_F(RSRenderNodeTest2, IsFilterCacheValid, TestSize.Level1)
 {
    auto node = std::make_shared<RSRenderNode>(id, context);
    ASSERT_NE(node, nullptr);

    // disable filter cache
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(false);
    EXPECT_FALSE(RSFilterCacheManager::IsFilterCacheEnabled());
    EXPECT_FALSE(node->IsFilterCacheValid());
    // re-enable
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(true);
    EXPECT_TRUE(RSFilterCacheManager::IsFilterCacheEnabled());

    auto& properties = node->GetMutableRenderProperties();
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());
    properties.GetEffectProperties().SetMaterialFilter(std::make_shared<RSFilter>()); 
    EXPECT_FALSE(node->IsFilterCacheValid());
    auto filterDrawable = std::make_shared<DrawableV2::RSMaterialFilterDrawable>();
    node->GetDrawableVec(__func__)[static_cast<uint32_t>(RSDrawableSlot::MATERIAL_FILTER)] = filterDrawable;
    node->IsFilterCacheValid();
}

/**
 * @tc.name: IsAIBarFilterTest
 * @tc.desc: test function RSRenderNode::IsAIBarFilter
 * @tc.type: FUNC
 */
 HWTEST_F(RSRenderNodeTest2, IsAIBarFilterTest, TestSize.Level1)
 {
    auto node = std::make_shared<RSRenderNode>(id, context);
    ASSERT_NE(node, nullptr);

    // disable filter cache
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(false);
    EXPECT_FALSE(RSFilterCacheManager::IsFilterCacheEnabled());
    EXPECT_FALSE(node->IsAIBarFilter());
    // re-enable
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(true);
    EXPECT_TRUE(RSFilterCacheManager::IsFilterCacheEnabled());

    auto& properties = node->GetMutableRenderProperties();
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());
    auto filterDrawable = std::make_shared<DrawableV2::RSCompositingFilterDrawable>();
    node->GetDrawableVec(__func__)[static_cast<uint32_t>(RSDrawableSlot::COMPOSITING_FILTER)] = filterDrawable;
    EXPECT_FALSE(node->IsAIBarFilter());
}

/**
 * @tc.name: CheckAndUpdateAIBarCacheStatusTest
 * @tc.desc: test function RSRenderNode::CheckAndUpdateAIBarCacheStatus
 * @tc.type: FUNC
 */
 HWTEST_F(RSRenderNodeTest2, CheckAndUpdateAIBarCacheStatusTest, TestSize.Level1)
 {
    auto node = std::make_shared<RSRenderNode>(id, context);
    ASSERT_NE(node, nullptr);

    // disable filter cache
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(false);
    EXPECT_FALSE(RSFilterCacheManager::IsFilterCacheEnabled());
    EXPECT_FALSE(node->CheckAndUpdateAIBarCacheStatus(false));
    EXPECT_FALSE(node->CheckAndUpdateAIBarCacheStatus(true));
    // re-enable
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(true);
    EXPECT_TRUE(RSFilterCacheManager::IsFilterCacheEnabled());

    auto& properties = node->GetMutableRenderProperties();
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());
    auto filterDrawable = std::make_shared<DrawableV2::RSCompositingFilterDrawable>();
    node->GetDrawableVec(__func__)[static_cast<uint32_t>(RSDrawableSlot::COMPOSITING_FILTER)] = filterDrawable;
    EXPECT_FALSE(node->CheckAndUpdateAIBarCacheStatus(false));
    EXPECT_FALSE(node->CheckAndUpdateAIBarCacheStatus(true));
}

/**
 * @tc.name: ForceReduceAIBarCacheIntervalTest
 * @tc.desc: test function RSRenderNode::ForceReduceAIBarCacheInterval
 * @tc.type: FUNC
 */
 HWTEST_F(RSRenderNodeTest2, ForceReduceAIBarCacheIntervalTest, TestSize.Level1)
 {
    auto node = std::make_shared<RSRenderNode>(id, context);
    ASSERT_NE(node, nullptr);

    // disable filter cache
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(false);
    EXPECT_FALSE(RSFilterCacheManager::IsFilterCacheEnabled());
    EXPECT_FALSE(node->ForceReduceAIBarCacheInterval(false));
    EXPECT_FALSE(node->ForceReduceAIBarCacheInterval(true));
    // re-enable
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(true);
    EXPECT_TRUE(RSFilterCacheManager::IsFilterCacheEnabled());

    auto& properties = node->GetMutableRenderProperties();
    properties.GetEffectProperties().SetCompositingFilter(std::make_shared<RSFilter>());
    auto filterDrawable = std::make_shared<DrawableV2::RSCompositingFilterDrawable>();
    node->GetDrawableVec(__func__)[static_cast<uint32_t>(RSDrawableSlot::COMPOSITING_FILTER)] = filterDrawable;
    EXPECT_FALSE(node->ForceReduceAIBarCacheInterval(false));
    EXPECT_FALSE(node->ForceReduceAIBarCacheInterval(true));
}

/**
 * @tc.name: CoverageNonStretchUsesGenericEffectRect
 * @tc.desc: Non-pixelStretch coverage filter updates selfDrawRect_ through generic effect rect.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, CoverageNonStretchUsesGenericEffectRect, TestSize.Level1)
{
    RSRenderNode node(id, context);
    auto& properties = node.GetMutableRenderProperties();
    const RectF bounds(0.f, 0.f, 100.f, 100.f);
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 100.f));

    auto blur = std::static_pointer_cast<RSNGRenderBlurFilter>(RSNGRenderFilterBase::Create(RSNGEffectType::BLUR));
    ASSERT_NE(blur, nullptr);
    constexpr float radius = 4.f;
    blur->Setter<BlurRadiusXRenderTag>(radius);
    blur->Setter<BlurExpandDrawRegionRenderTag>(true);
    properties.SetCoverageNGFilter(blur);
    properties.GetEffectProperties().GenerateCoverageFilter();

    node.dirtySlots_.emplace(RSDrawableSlot::COVERAGE_FILTER);
    node.UpdateSelfDrawRect();
    constexpr float extension = 12.f;
    EXPECT_EQ(node.GetSelfDrawRect(), bounds.MakeOutset(extension));
}

/**
 * @tc.name: UpdateSelfDrawRectCoverageFilterBranches
 * @tc.desc: Exercise clean slot, positive/negative/percent stretch, and null coverage filter branches.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, UpdateSelfDrawRectCoverageFilterBranches, TestSize.Level1)
{
    RSRenderNode node(id, context);
    auto& properties = node.GetMutableRenderProperties();
    const RectF bounds(0.f, 0.f, 100.f, 100.f);
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 100.f));

    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchLeftRenderTag>(5.f);
    psFilter->Setter<PixelStretchTopRenderTag>(5.f);
    psFilter->Setter<PixelStretchRightRenderTag>(5.f);
    psFilter->Setter<PixelStretchBottomRenderTag>(5.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();

    // Clean COVERAGE_FILTER slot skips effect rect collection.
    node.dirtySlots_.clear();
    node.UpdateSelfDrawRect();
    EXPECT_EQ(node.GetSelfDrawRect(), bounds);

    // Solo positive pixel stretch keeps the legacy local expansion in addition to the generic effect rect.
    node.dirtySlots_.emplace(RSDrawableSlot::COVERAGE_FILTER);
    node.UpdateSelfDrawRect();
    EXPECT_EQ(node.GetSelfDrawRect(), RectF(-5.f, -5.f, 112.f, 112.f));

    // Geometry-only updates keep the cached local expansion without a dirty coverage slot.
    node.dirtySlots_.clear();
    node.UpdateSelfDrawRect();
    EXPECT_EQ(node.GetSelfDrawRect(), RectF(-5.f, -5.f, 112.f, 112.f));
    node.dirtySlots_.emplace(RSDrawableSlot::COVERAGE_FILTER);

    // Mixed-sign pixel stretch is invalid and leaves selfDrawRect_ at node bounds.
    node.localPixelStretchRect_ = RectI();
    psFilter->Setter<PixelStretchRightRenderTag>(-5.f);
    properties.GetEffectProperties().GenerateCoverageFilter();
    ASSERT_EQ(properties.GetCoverageFilter(), nullptr);
    node.UpdateSelfDrawRect();
    EXPECT_EQ(node.GetSelfDrawRect(), bounds);

    // Solo negative pixel stretch keeps a valid coverage filter without expanding selfDrawRect_.
    psFilter->Setter<PixelStretchLeftRenderTag>(-5.f);
    psFilter->Setter<PixelStretchTopRenderTag>(-5.f);
    psFilter->Setter<PixelStretchBottomRenderTag>(-5.f);
    properties.GetEffectProperties().GenerateCoverageFilter();
    ASSERT_NE(properties.GetCoverageFilter(), nullptr);
    node.UpdateSelfDrawRect();
    EXPECT_EQ(node.GetSelfDrawRect(), bounds);

    // Solo positive percent pixel stretch resolves against node bounds.
    const RectF percentBounds(0.f, 0.f, 100.f, 50.f);
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 50.f));
    auto percentFilter = std::static_pointer_cast<RSNGRenderPixelStretchPercentFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH_PERCENT));
    ASSERT_NE(percentFilter, nullptr);
    percentFilter->Setter<PixelStretchPercentLeftRenderTag>(0.1f);
    percentFilter->Setter<PixelStretchPercentTopRenderTag>(0.2f);
    percentFilter->Setter<PixelStretchPercentRightRenderTag>(0.1f);
    percentFilter->Setter<PixelStretchPercentBottomRenderTag>(0.2f);
    properties.SetCoverageNGFilter(percentFilter);
    properties.GenerateCoverageFilter();
    node.UpdateSelfDrawRect();
    EXPECT_EQ(node.GetSelfDrawRect(), RectF(-10.f, -10.f, 122.f, 72.f));

    // Null coverage filter keeps selfDrawRect_ at node bounds.
    node.localPixelStretchRect_ = RectI();
    properties.SetCoverageNGFilter(nullptr);
    properties.GetEffectProperties().GenerateCoverageFilter();
    node.UpdateSelfDrawRect();
    EXPECT_EQ(node.GetSelfDrawRect(), percentBounds);
}

/**
 * @tc.name: CoverageChainedStretchUsesGenericEffectRect
 * @tc.desc: Chained pixel stretch accumulates through generic effect rect in UpdateSelfDrawRect.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, CoverageChainedStretchUsesGenericEffectRect, TestSize.Level1)
{
    RSRenderNode node(id, context);
    auto& properties = node.GetMutableRenderProperties();
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 100.f));

    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    auto blur = std::static_pointer_cast<RSNGRenderBlurFilter>(RSNGRenderFilterBase::Create(RSNGEffectType::BLUR));
    ASSERT_NE(psFilter, nullptr);
    ASSERT_NE(blur, nullptr);
    psFilter->Setter<PixelStretchLeftRenderTag>(5.f);
    constexpr float radius = 4.f;
    blur->Setter<BlurRadiusXRenderTag>(radius);
    blur->Setter<BlurExpandDrawRegionRenderTag>(true);
    psFilter->nextEffect_ = blur;
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();

    node.dirtySlots_.emplace(RSDrawableSlot::COVERAGE_FILTER);
    node.UpdateSelfDrawRect();
    EXPECT_EQ(node.GetSelfDrawRect(), RectF(-17.f, -12.f, 129.f, 124.f));
}

/**
 * @tc.name: UpdateDrawRectAndDirtyRegionPixelStretchFractional
 * @tc.desc: Fractional and scaled pixel stretch inflates absDrawRect_ without truncating right/bottom edges.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, UpdateDrawRectAndDirtyRegionPixelStretchFractional, TestSize.Level1)
{
    RSRenderNode node(id, context);
    auto& properties = node.GetMutableRenderProperties();
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 100.f));
    properties.SetTranslate(Vector2f(0.25f, 0.25f));

    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchLeftRenderTag>(5.5f);
    psFilter->Setter<PixelStretchTopRenderTag>(5.5f);
    psFilter->Setter<PixelStretchRightRenderTag>(5.5f);
    psFilter->Setter<PixelStretchBottomRenderTag>(5.5f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();

    RSDirtyRegionManager dirtyManager;
    const RectI clipRect(-100, -100, 1000, 1000);
    node.shouldPaint_ = true;
    node.dirtySlots_.emplace(RSDrawableSlot::COVERAGE_FILTER);
    node.SetDirty();
    node.UpdateDrawRectAndDirtyRegion(dirtyManager, false, clipRect, Drawing::Matrix());
    EXPECT_EQ(node.GetSelfDrawRect(), RectF(-6.f, -6.f, 113.f, 113.f));
    EXPECT_EQ(node.GetAbsDrawRect(), RectI(-6, -6, 114, 114));
    EXPECT_EQ(node.GetOldDirty(), RectI(-6, -6, 114, 114));
    EXPECT_EQ(dirtyManager.GetCurrentFrameDirtyRegion(), RectI(-6, -6, 114, 114));

    properties.SetTranslate(Vector2f(0.f, 0.f));
    properties.SetPivot(Vector2f(0.f, 0.f));
    properties.SetScale(Vector2f(2.f, 2.f));
    psFilter->Setter<PixelStretchLeftRenderTag>(0.25f);
    psFilter->Setter<PixelStretchTopRenderTag>(0.f);
    psFilter->Setter<PixelStretchRightRenderTag>(0.25f);
    psFilter->Setter<PixelStretchBottomRenderTag>(0.f);
    properties.GetEffectProperties().GenerateCoverageFilter();

    dirtyManager.Clear();
    node.dirtySlots_.emplace(RSDrawableSlot::COVERAGE_FILTER);
    node.SetDirty();
    node.UpdateDrawRectAndDirtyRegion(dirtyManager, false, clipRect, Drawing::Matrix());
    EXPECT_EQ(node.GetSelfDrawRect(), RectF(-1.f, 0.f, 103.f, 102.f));
    EXPECT_EQ(node.GetAbsDrawRect(), RectI(-2, 0, 206, 204));
    EXPECT_EQ(node.GetOldDirty(), RectI(-2, 0, 206, 204));
    EXPECT_EQ(dirtyManager.GetCurrentFrameDirtyRegion(), RectI(-6, -6, 210, 210));
}

/**
 * @tc.name: UpdateDirtyRegionSurfaceSmallDamageWithCoverageFilter
 * @tc.desc: Non-stretch and chained coverage filters must not expand narrowed surface buffer damage back to node rect.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, UpdateDirtyRegionSurfaceSmallDamageWithCoverageFilter, TestSize.Level1)
{
#ifndef ROSEN_CROSS_PLATFORM
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(DEFAULT_NODE_ID);
    ASSERT_NE(surfaceNode->GetRSSurfaceHandler(), nullptr);
    auto buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    ASSERT_EQ(buffer->Alloc(requestConfig), GSERROR_OK);
    surfaceNode->GetRSSurfaceHandler()->buffer_.buffer = buffer;
    surfaceNode->SetHasSurfaceBuffer(true);
    surfaceNode->shouldPaint_ = true;

    auto& properties = surfaceNode->GetMutableRenderProperties();
    properties.SetBounds(Vector4f(10.f, 10.f, 100.f, 100.f));
    ASSERT_NE(properties.GetBoundsGeometry(), nullptr);
    properties.GetBoundsGeometry()->UpdateMatrix(nullptr, std::nullopt);
    properties.clipToBounds_ = true;

    auto blur = RSNGRenderFilterBase::Create(RSNGEffectType::BLUR);
    ASSERT_NE(blur, nullptr);
    properties.SetCoverageNGFilter(blur);
    properties.GetEffectProperties().GenerateCoverageFilter();
    ASSERT_NE(properties.GetCoverageFilter(), nullptr);

    RSDirtyRegionManager dirtyManager;
    dirtyManager.SetSurfaceSize(1000, 1000);
    const RectI clipRect(0, 0, 1000, 1000);

    // Warm-up frame establishes oldRectFromRenderProperties_ for the stable node bounds.
    surfaceNode->GetRSSurfaceHandler()->buffer_.damageRect = { 5, 5, 10, 10 };
    surfaceNode->SetDirty();
    surfaceNode->UpdateDirtyRegion(dirtyManager, false, clipRect);
    EXPECT_EQ(surfaceNode->GetOldDirty(), RectI(10, 10, 100, 100));

    // Frame 1 (stable bounds, non-stretch BLUR): oldDirty_ narrows to the mapped damage rect.
    dirtyManager.Clear();
    surfaceNode->GetRSSurfaceHandler()->buffer_.damageRect = { 5, 5, 10, 10 };
    surfaceNode->SetDirty();
    surfaceNode->UpdateDirtyRegion(dirtyManager, false, clipRect);
    EXPECT_EQ(surfaceNode->GetOldDirty(), RectI(15, 15, 10, 10));

    // Frame 2 (stable bounds, non-stretch BLUR): consecutive small damage stays narrowed in dirtyManager.
    dirtyManager.Clear();
    surfaceNode->GetRSSurfaceHandler()->buffer_.damageRect = { 20, 20, 10, 10 };
    surfaceNode->SetDirty();
    surfaceNode->UpdateDirtyRegion(dirtyManager, false, clipRect);
    EXPECT_EQ(surfaceNode->GetOldDirty(), RectI(30, 30, 10, 10));
    EXPECT_EQ(dirtyManager.GetCurrentFrameDirtyRegion(), RectI(15, 15, 25, 25));

    // Chained coverage filter (PIXEL_STRETCH -> BLUR) must also keep narrowed buffer damage.
    auto chained = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(chained, nullptr);
    chained->Setter<PixelStretchLeftRenderTag>(5.f);
    chained->nextEffect_ = blur;
    properties.SetCoverageNGFilter(chained);
    properties.GetEffectProperties().GenerateCoverageFilter();
    ASSERT_NE(properties.GetCoverageFilter(), nullptr);
    dirtyManager.Clear();
    surfaceNode->GetRSSurfaceHandler()->buffer_.damageRect = { 25, 25, 10, 10 };
    surfaceNode->SetDirty();
    surfaceNode->UpdateDirtyRegion(dirtyManager, false, clipRect);
    EXPECT_EQ(surfaceNode->GetOldDirty(), RectI(35, 35, 10, 10));
    EXPECT_EQ(dirtyManager.GetCurrentFrameDirtyRegion(), RectI(30, 30, 15, 15));

    // Positive control: solo valid pixel stretch still expands dirtyRect via GetPixelStretchDirtyRect().
    chained->nextEffect_ = nullptr;
    properties.GetEffectProperties().GenerateCoverageFilter();
    ASSERT_NE(properties.GetCoverageFilter(), nullptr);
    dirtyManager.Clear();
    surfaceNode->GetRSSurfaceHandler()->buffer_.damageRect = { 25, 25, 10, 10 };
    surfaceNode->SetDirty();
    surfaceNode->UpdateDirtyRegion(dirtyManager, false, clipRect);
    EXPECT_EQ(surfaceNode->GetOldDirty(), RectI(5, 10, 106, 101));
    EXPECT_EQ(dirtyManager.GetCurrentFrameDirtyRegion(), RectI(5, 10, 106, 101));
#else
    GTEST_SKIP() << "ROSEN_CROSS_PLATFORM enabled";
#endif
}

/**
 * @tc.name: CoverageFilterCacheClearsForOwnSlot
 * @tc.desc: A dirty coverage slot alone must force clear the cache.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, CoverageFilterCacheClearsForOwnSlot, TestSize.Level1)
{
#ifdef RS_ENABLE_GPU
    if (!RSFilterCacheManager::IsFilterCacheEnabled()) {
        GTEST_SKIP() << "filter cache disabled at runtime";
    }
    RSRenderNode node(id, context);
    auto& properties = node.GetMutableRenderProperties();
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchLeftRenderTag>(5.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
    ASSERT_NE(properties.GetCoverageFilter(), nullptr);
    node.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] =
        std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    auto drawable = node.GetFilterDrawable(RSDrawableSlot::COVERAGE_FILTER);
    ASSERT_NE(drawable, nullptr);
    auto cachePlanner = drawable->GetCachePlanner();
    ASSERT_NE(cachePlanner, nullptr);

    node.dirtySlots_.clear();
    node.CheckBlurFilterCacheNeedForceClearOrSave(false, false);
    EXPECT_FALSE(cachePlanner->IsForceClearFilterCache());

    node.dirtySlots_.insert(RSDrawableSlot::COVERAGE_FILTER);
    node.CheckBlurFilterCacheNeedForceClearOrSave(false, false);
    EXPECT_TRUE(cachePlanner->IsForceClearFilterCache());
#else
    GTEST_SKIP() << "RS_ENABLE_GPU disabled";
#endif
}

/**
 * @tc.name: CoveragePixelStretchCacheMarksOutputChange
 * @tc.desc: A changed draw region invalidates coverage even with an unchanged snapshot region.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, CoveragePixelStretchCacheMarksOutputChange, TestSize.Level1)
{
#if defined(RS_ENABLE_GL) || defined(RS_ENABLE_VK)
    if (!RSFilterCacheManager::IsFilterCacheEnabled()) {
        GTEST_SKIP() << "filter cache disabled at runtime";
    }
    RSRenderNode node(id, context);
    auto& properties = node.GetMutableRenderProperties();
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchLeftRenderTag>(5.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
    ASSERT_NE(properties.GetCoverageFilter(), nullptr);
    node.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] =
        std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    auto drawable = node.GetFilterDrawable(RSDrawableSlot::COVERAGE_FILTER);
    ASSERT_NE(drawable, nullptr);
    drawable->stagingVisibleRectInfo_ = std::make_unique<DrawableV2::RSFilterDrawable::FilterVisibleRectInfo>();
    drawable->lastStagingVisibleRectInfo_ = std::make_unique<DrawableV2::RSFilterDrawable::FilterVisibleRectInfo>();
    drawable->stagingVisibleRectInfo_->snapshotRect_ = RectI(0, 0, 100, 100);
    drawable->lastStagingVisibleRectInfo_->snapshotRect_ = RectI(0, 0, 100, 100);
    drawable->stagingVisibleRectInfo_->drawRect_ = RectI(0, 0, 110, 100);
    drawable->lastStagingVisibleRectInfo_->drawRect_ = RectI(0, 0, 110, 100);
    node.dirtySlots_.insert(RSDrawableSlot::COVERAGE_FILTER);
    node.backgroundFilterRegionChanged_ = false;
    auto* planner = drawable->GetCachePlanner();
    ASSERT_NE(planner, nullptr);
    node.UpdateFilterCacheWithSelfDirty();
    EXPECT_FALSE(planner->BuildCacheContext().filterRegionChanged);
    EXPECT_FALSE(node.backgroundFilterRegionChanged_);

    drawable->stagingVisibleRectInfo_->drawRect_ = RectI(0, 0, 120, 100);
    node.UpdateFilterCacheWithSelfDirty();
    EXPECT_TRUE(planner->BuildCacheContext().filterRegionChanged);
    EXPECT_FALSE(node.backgroundFilterRegionChanged_);
#else
    GTEST_SKIP() << "GPU backend disabled";
#endif
}

/**
 * @tc.name: CoverageNonStretchCacheMarksSnapshotChange
 * @tc.desc: Other coverage effects mark a contained but changed snapshot region.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, CoverageNonStretchCacheMarksSnapshotChange, TestSize.Level1)
{
#if defined(RS_ENABLE_GL) || defined(RS_ENABLE_VK)
    if (!RSFilterCacheManager::IsFilterCacheEnabled()) {
        GTEST_SKIP() << "filter cache disabled at runtime";
    }
    RSRenderNode node(id, context);
    auto blur = std::static_pointer_cast<RSNGRenderBlurFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::BLUR));
    ASSERT_NE(blur, nullptr);
    constexpr float radius = 5.f;
    blur->Setter<BlurRadiusXRenderTag>(radius);
    blur->Setter<BlurRadiusYRenderTag>(radius);
    auto& properties = node.GetMutableRenderProperties();
    properties.SetCoverageNGFilter(blur);
    properties.GetEffectProperties().GenerateCoverageFilter();
    ASSERT_NE(properties.GetCoverageFilter(), nullptr);
    node.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] =
        std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    auto drawable = node.GetFilterDrawable(RSDrawableSlot::COVERAGE_FILTER);
    ASSERT_NE(drawable, nullptr);
    auto* planner = drawable->GetCachePlanner();
    ASSERT_NE(planner, nullptr);
    node.GetFilterRegionInfo().defaultFilterRegion_ = RectI(0, 0, 50, 100);
    node.lastFilterRegion_ = RectI(0, 0, 100, 100);
    node.backgroundFilterRegionChanged_ = false;
    node.UpdateFilterCacheWithSelfDirty();
    EXPECT_TRUE(planner->BuildCacheContext().filterRegionChanged);
    EXPECT_FALSE(node.backgroundFilterRegionChanged_);
#else
    GTEST_SKIP() << "GPU backend disabled";
#endif
}

/**
 * @tc.name: CoverageFilterBelowDirtyDoesNotPolluteBackgroundFlag
 * @tc.desc: Coverage and compositing below-dirty updates mark only their own planner without setting background flag.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, CoverageFilterBelowDirtyDoesNotPolluteBackgroundFlag, TestSize.Level1)
{
#if defined(RS_ENABLE_GL) || defined(RS_ENABLE_VK)
    if (!RSFilterCacheManager::IsFilterCacheEnabled()) {
        GTEST_SKIP() << "filter cache disabled at runtime";
    }
    RSRenderNode node(id, context);
    auto coverageDrawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    auto compositingDrawable = std::make_shared<DrawableV2::RSCompositingFilterDrawable>();
    auto backgroundDrawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_NE(coverageDrawable->GetCachePlanner(), nullptr);
    ASSERT_NE(compositingDrawable->GetCachePlanner(), nullptr);
    ASSERT_NE(backgroundDrawable->GetCachePlanner(), nullptr);
    node.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] = coverageDrawable;
    node.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COMPOSITING_FILTER)] = compositingDrawable;
    node.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_FILTER)] = backgroundDrawable;
    node.lastFilterRegion_ = RectI(0, 0, 100, 100);
    const Occlusion::Region belowDirty(Occlusion::Rect(0, 0, 50, 50));

    node.backgroundFilterBelowDirty_ = false;
    EXPECT_TRUE(node.UpdateFilterCacheWithBelowDirty(belowDirty, RSDrawableSlot::COVERAGE_FILTER));
    EXPECT_TRUE(coverageDrawable->GetCachePlanner()->BuildCacheContext().filterBelowDirty);
    EXPECT_FALSE(node.backgroundFilterBelowDirty_);

    EXPECT_TRUE(node.UpdateFilterCacheWithBelowDirty(belowDirty, RSDrawableSlot::COMPOSITING_FILTER));
    EXPECT_TRUE(compositingDrawable->GetCachePlanner()->BuildCacheContext().filterBelowDirty);
    EXPECT_FALSE(node.backgroundFilterBelowDirty_);

    EXPECT_TRUE(node.UpdateFilterCacheWithBelowDirty(belowDirty, RSDrawableSlot::BACKGROUND_FILTER));
    EXPECT_TRUE(backgroundDrawable->GetCachePlanner()->BuildCacheContext().filterBelowDirty);
    EXPECT_TRUE(node.backgroundFilterBelowDirty_);
#else
    GTEST_SKIP() << "GPU backend disabled";
#endif
}

/**
 * @tc.name: CoverageFilterPendingPurgeDoesNotPolluteBackgroundFlag
 * @tc.desc: Pending purge intersection sets backgroundFilterBelowDirty_ only for non-foreground filter slots.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, CoverageFilterPendingPurgeDoesNotPolluteBackgroundFlag, TestSize.Level1)
{
#if defined(RS_ENABLE_GL) || defined(RS_ENABLE_VK)
    if (!RSFilterCacheManager::IsFilterCacheEnabled()) {
        GTEST_SKIP() << "filter cache disabled at runtime";
    }
    RSRenderNode node(id, context);
    auto coverageDrawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    auto compositingDrawable = std::make_shared<DrawableV2::RSCompositingFilterDrawable>();
    auto backgroundDrawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_NE(coverageDrawable->GetCachePlanner(), nullptr);
    ASSERT_NE(compositingDrawable->GetCachePlanner(), nullptr);
    ASSERT_NE(backgroundDrawable->GetCachePlanner(), nullptr);
    node.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] = coverageDrawable;
    node.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COMPOSITING_FILTER)] = compositingDrawable;
    node.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_FILTER)] = backgroundDrawable;
    node.lastFilterRegion_ = RectI(0, 0, 100, 100);

    RSDirtyRegionManager dirtyManager;
    dirtyManager.GetFilterCollector().AddPendingPurgeFilterRegion(Occlusion::Region(Occlusion::Rect(0, 0, 50, 50)));

    node.backgroundFilterBelowDirty_ = false;
    node.UpdatePendingPurgeFilterDirtyRect(dirtyManager, RSDrawableSlot::COMPOSITING_FILTER);
    EXPECT_FALSE(node.backgroundFilterBelowDirty_);

    node.UpdatePendingPurgeFilterDirtyRect(dirtyManager, RSDrawableSlot::COVERAGE_FILTER);
    EXPECT_FALSE(node.backgroundFilterBelowDirty_);

    node.UpdatePendingPurgeFilterDirtyRect(dirtyManager, RSDrawableSlot::BACKGROUND_FILTER);
    EXPECT_TRUE(node.backgroundFilterBelowDirty_);

    // Control: non-intersecting pending purge region does not set backgroundFilterBelowDirty_.
    dirtyManager.GetFilterCollector().ClearPendingPurgeFilterRegion();
    dirtyManager.GetFilterCollector().AddPendingPurgeFilterRegion(
        Occlusion::Region(Occlusion::Rect(200, 200, 250, 250)));
    node.backgroundFilterBelowDirty_ = false;
    node.UpdatePendingPurgeFilterDirtyRect(dirtyManager, RSDrawableSlot::BACKGROUND_FILTER);
    EXPECT_FALSE(node.backgroundFilterBelowDirty_);
#else
    GTEST_SKIP() << "GPU backend disabled";
#endif
}

/**
 * @tc.name: UpdateDrawableEnableEDRWithCoverageFilter
 * @tc.desc: Coverage filter drawable with EDR enabled toggles node HDR effect state.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderNodeTest2, UpdateDrawableEnableEDRWithCoverageFilter, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(2);
    node->stagingRenderParams_ = std::make_unique<RSRenderParams>(0);
    auto coverageDrawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    coverageDrawable->enableEDREffect_ = true;
    node->GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] = coverageDrawable;
    node->UpdateDrawableEnableEDR();
    EXPECT_TRUE(node->enableHdrEffect_);

    coverageDrawable->enableEDREffect_ = false;
    node->UpdateDrawableEnableEDR();
    EXPECT_FALSE(node->enableHdrEffect_);
}
} // namespace Rosen
} // namespace OHOS
