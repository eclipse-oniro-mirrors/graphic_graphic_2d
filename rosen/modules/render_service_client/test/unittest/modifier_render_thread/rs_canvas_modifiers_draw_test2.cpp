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

#include "gtest/gtest.h"

#include "modifier_render_thread/rs_canvas_modifiers_draw.h"
#include "recording/draw_cmd.h"
#include "image/bitmap.h"
#include "image/gpu_context.h"
#include "image/image.h"
#include "platform/drawing/rs_surface.h"
#include "platform/ohos/backend/rs_surface_ohos_vulkan.h"
#include "external_window.h"
#include "ibuffer_consumer_listener.h"
#include "iconsumer_surface.h"
#include "window.h"
#include "render_context/render_context.h"
#include "transaction/rs_render_interface.h"
#include "vulkan_context/rs_vulkan_context.h"
#include <memory>
#include <future>
#include <unistd.h>

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {

// Minimal RSSurface stub for unit tests. All methods are no-ops; SetRenderContext
// records the rebinding count so tests can verify surface rebind across draw threads.
class RSSurfaceStubForTest : public RSSurface {
public:
    RSSurfaceStubForTest() = default;
    ~RSSurfaceStubForTest() override = default;

    bool IsValid() const override
    {
        return true;
    }

    void SetUiTimeStamp(const std::unique_ptr<RSSurfaceFrame>& frame, uint64_t uiTimestamp) override {}

    std::unique_ptr<RSSurfaceFrame> RequestFrame(int32_t width, int32_t height, uint64_t uiTimestamp = 0,
        bool useAFBC = true, bool isProtected = false) override
    {
        return nullptr;
    }

    bool FlushFrame(std::unique_ptr<RSSurfaceFrame>& frame, uint64_t uiTimestamp) override
    {
        return false;
    }

    std::shared_ptr<RenderContext> GetRenderContext() override
    {
        return renderContext_;
    }

    void SetRenderContext(std::shared_ptr<RenderContext> context) override
    {
        renderContext_ = context;
        setRenderContextCount_++;
    }

    GraphicColorGamut GetColorSpace() const override
    {
        return GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB;
    }

    void SetColorSpace(GraphicColorGamut colorSpace) override {}

    uint32_t GetQueueSize() const override
    {
        return 0;
    }

    void ClearBuffer() override {}

    void ClearAllBuffer() override {}

    void ResetBufferAge() override {}

    int setRenderContextCount_ = 0;
};

// Minimal RSSurfaceOhosVulkan subclass: deriving from RSSurfaceOhosVulkan (not RSSurface)
// makes the std::static_pointer_cast<RSSurfaceOhosVulkan> downcast inside DetachDrawable a
// legal derived-to-base conversion instead of undefined behavior on a plain RSSurface stub.
// ClearCachedBuffers runs unconditionally in DetachDrawable and is safe on a never-RequestFrame'd
// instance: mNativeWindow is null, so no buffer is touched. Intentionally a distinct class from
// TestRSSurfaceOhosVulkan in rs_canvas_modifiers_draw_test.cpp so the two TUs hold no diverging
// same-name definitions.
class TestSurfaceOhosVulkanForDetach : public RSSurfaceOhosVulkan {
public:
    explicit TestSurfaceOhosVulkanForDetach(const sptr<Surface>& producer) : RSSurfaceOhosVulkan(producer) {}
};

// Distinct fixture names (suffixed with 2) from rs_canvas_modifiers_draw_test.cpp so
// the two TUs define fully independent test classes with no ODR overlap. All members
// are defined inline here, keeping this TU self-contained.
class RSCanvasModifiersDrawableTest2 : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override {}
};

class RSCanvasModifiersDrawTest2 : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override {}
};

namespace {
constexpr NodeId MIGRATION_TEST_NODE_ID = 1;
constexpr int MIGRATION_TEST_SURFACE_SIZE = 10;

// RSCanvasModifiersDraw independent of the render service, used by migration cases.
std::shared_ptr<RSCanvasModifiersDraw> CreateInertCanvasModifiersDraw()
{
    return std::make_shared<RSCanvasModifiersDraw>(std::weak_ptr<RSRenderInterface>());
}

std::shared_ptr<RSCanvasModifiersContext> CreateInertCanvasModifiersContext()
{
    return std::make_shared<RSCanvasModifiersContext>(std::weak_ptr<RSRenderInterface>());
}

// CPU raster image, safe to build without a GPU context in UT environment.
std::shared_ptr<Drawing::Image> CreateMigrationSnapshotImage()
{
    Drawing::Bitmap bitmap;
    bitmap.Build(MIGRATION_TEST_SURFACE_SIZE, MIGRATION_TEST_SURFACE_SIZE,
        Drawing::BitmapFormat { Drawing::COLORTYPE_RGBA_8888, Drawing::ALPHATYPE_PREMUL });
    auto image = std::make_shared<Drawing::Image>();
    image->BuildFromBitmap(bitmap);
    return image;
}

Drawing::BitmapFormat MigrationBitmapFormat()
{
    return { Drawing::COLORTYPE_RGBA_8888, Drawing::ALPHATYPE_PREMUL };
}

// Real consumer/producer pair so the RSSurfaceOhosVulkan base can be constructed.
std::shared_ptr<TestSurfaceOhosVulkanForDetach> CreateDetachTestProducerSurface()
{
    sptr<IConsumerSurface> cSurface = IConsumerSurface::Create("DetachTestSurface");
    sptr<IBufferProducer> bp = cSurface->GetProducer();
    return std::make_shared<TestSurfaceOhosVulkanForDetach>(Surface::CreateSurfaceAsProducer(bp));
}

constexpr uint32_t SINGLE_BUFFER_QUEUE_SIZE = 1;
constexpr int32_t DETACH_TEST_REQUEST_TIMEOUT_MS = 2;

// Empty consumer listener. Named distinctly from BufferConsumerListener in
// rs_canvas_modifiers_draw_test.cpp, which is linked into the same test binary.
class DetachTestConsumerListener : public IBufferConsumerListener {
public:
    void OnBufferAvailable() override {}
};

// Producer surface whose queue holds a single buffer, so a buffer can only be requested again after the
// earlier one was cancelled. Configured like the consumer the render service creates. The consumer and its
// listener are handed back to the caller, which must keep them alive while buffers are requested.
// Returns the error of SetQueueSize; GSERROR_OK means the producer surface was created.
GSError CreateSingleBufferTestProducerSurface(sptr<IConsumerSurface>& consumer,
    sptr<IBufferConsumerListener>& listener, std::shared_ptr<TestSurfaceOhosVulkanForDetach>& producerSurface)
{
    consumer = IConsumerSurface::Create("DetachClearTestSurface");
    consumer->SetDefaultUsage(BUFFER_USAGE_CPU_READ | BUFFER_USAGE_MEM_DMA | BUFFER_USAGE_MEM_FB);
    listener = new DetachTestConsumerListener();
    consumer->RegisterConsumerListener(listener);
    sptr<IBufferProducer> bp = consumer->GetProducer();
    auto ret = bp->SetQueueSize(SINGLE_BUFFER_QUEUE_SIZE);
    if (ret != GSERROR_OK) {
        return ret;
    }
    producerSurface = std::make_shared<TestSurfaceOhosVulkanForDetach>(Surface::CreateSurfaceAsProducer(bp));
    producerSurface->SetTimeOut(DETACH_TEST_REQUEST_TIMEOUT_MS);
    return GSERROR_OK;
}

// Requests a buffer through the surface's own native window; the fence fd is closed right away.
// ret receives the value returned by RequestNativeWindowBuffer for diagnostics.
bool RequestBufferFromSurface(const std::shared_ptr<TestSurfaceOhosVulkanForDetach>& surface,
    NativeWindowBuffer*& buffer, int32_t& ret)
{
    buffer = nullptr;
    int32_t fenceFd = -1;
    ret = surface->RequestNativeWindowBuffer(&buffer, MIGRATION_TEST_SURFACE_SIZE, MIGRATION_TEST_SURFACE_SIZE,
        fenceFd, false);
    if (fenceFd >= 0) {
        close(fenceFd);
    }
    return ret == GSERROR_OK && buffer != nullptr;
}
} // namespace

/**
 * @tc.name: Draw_SnapshotImageCompositedAndConsumed001
 * @tc.desc: Draw composites snapshotImage_ once and consumes it after buffer is ready
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawableTest2, Draw_SnapshotImageCompositedAndConsumed001, TestSize.Level1)
{
    RSCanvasModifiersDrawable drawable;
    drawable.producerSurface_ = std::make_shared<RSSurfaceStubForTest>();
    drawable.drawingSurface_ = Drawing::Surface::MakeRasterN32Premul(MIGRATION_TEST_SURFACE_SIZE,
        MIGRATION_TEST_SURFACE_SIZE);
    ASSERT_NE(drawable.drawingSurface_, nullptr);
    drawable.drawCmdListCache_ = std::make_unique<std::vector<Drawing::DrawCmdListPtr>>();
    drawable.bufferRequested_ = true;
    drawable.snapshotImage_ = CreateMigrationSnapshotImage();
    ASSERT_NE(drawable.snapshotImage_, nullptr);

    drawable.Draw(true);

    // snapshot image is drawn onto the canvas once and then consumed
    EXPECT_EQ(drawable.snapshotImage_, nullptr);
    EXPECT_TRUE(drawable.bufferDirty_);
    EXPECT_TRUE(drawable.hasDrawn_);
}

/**
 * @tc.name: Draw_SnapshotImageWithoutBufferRequested001
 * @tc.desc: Draw skips snapshot compositing when buffer request fails
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawableTest2, Draw_SnapshotImageWithoutBufferRequested001, TestSize.Level1)
{
    RSCanvasModifiersDrawable drawable;
    drawable.producerSurface_ = std::make_shared<RSSurfaceStubForTest>();
    drawable.drawCmdListCache_ = std::make_unique<std::vector<Drawing::DrawCmdListPtr>>();
    // stub RequestFrame returns nullptr, so RequestBufferAndDrawHistory fails
    drawable.bufferRequested_ = false;
    drawable.snapshotImage_ = CreateMigrationSnapshotImage();
    ASSERT_NE(drawable.snapshotImage_, nullptr);

    drawable.Draw(true);

    // snapshot must NOT be consumed when the buffer is not ready
    EXPECT_NE(drawable.snapshotImage_, nullptr);
    EXPECT_FALSE(drawable.hasDrawn_);
}

/**
 * @tc.name: Reset_ClearsSnapshotImage001
 * @tc.desc: Reset clears snapshotImage_ along with other surface state
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawableTest2, Reset_ClearsSnapshotImage001, TestSize.Level1)
{
    RSCanvasModifiersDrawable drawable;
    drawable.width_ = MIGRATION_TEST_SURFACE_SIZE;
    drawable.height_ = MIGRATION_TEST_SURFACE_SIZE;
    drawable.snapshotImage_ = CreateMigrationSnapshotImage();
    ASSERT_NE(drawable.snapshotImage_, nullptr);

    drawable.Reset();

    EXPECT_EQ(drawable.snapshotImage_, nullptr);
    EXPECT_EQ(drawable.width_, 0);
    EXPECT_EQ(drawable.height_, 0);
}

/**
 * @tc.name: GetImage_ReturnsSnapshotWithoutConsuming001
 * @tc.desc: GetImage returns the snapshot directly when present, without consuming it
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawableTest2, GetImage_ReturnsSnapshotWithoutConsuming001, TestSize.Level1)
{
    auto context = CreateInertCanvasModifiersContext();
    ASSERT_NE(context, nullptr);
    // inert GPUContext object: non-null placeholder only, short-circuit returns before any GPU use
    context->gpuContext_ = std::make_shared<Drawing::GPUContext>();
    RSCanvasModifiersDrawable drawable;
    auto snapshot = CreateMigrationSnapshotImage();
    drawable.snapshotImage_ = snapshot;

    auto result = drawable.GetImage(MigrationBitmapFormat(), context);

    EXPECT_EQ(result, snapshot);
    // snapshot short-circuit must not consume the snapshot
    EXPECT_EQ(drawable.snapshotImage_, snapshot);
}

/**
 * @tc.name: GetImage_NullGpuContextBeforeSnapshot001
 * @tc.desc: GetImage returns null on null gpuContext even when a snapshot exists (check order)
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawableTest2, GetImage_NullGpuContextBeforeSnapshot001, TestSize.Level1)
{
    auto context = CreateInertCanvasModifiersContext();
    ASSERT_NE(context, nullptr);
    // gpuContext_ member is never set on this path, so GetImage hits the gpuContext guard
    RSCanvasModifiersDrawable drawable;
    drawable.snapshotImage_ = CreateMigrationSnapshotImage();

    auto result = drawable.GetImage(MigrationBitmapFormat(), context);

    // gpuContext guard precedes the snapshot short-circuit
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: GetImage_NullDrawingSurfaceWithSnapshotEmpty001
 * @tc.desc: GetImage returns null when no snapshot and drawingSurface_ is null
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawableTest2, GetImage_NullDrawingSurfaceWithSnapshotEmpty001, TestSize.Level1)
{
    auto context = CreateInertCanvasModifiersContext();
    ASSERT_NE(context, nullptr);
    context->gpuContext_ = std::make_shared<Drawing::GPUContext>();
    RSCanvasModifiersDrawable drawable;
    // no snapshot, no drawing surface

    auto result = drawable.GetImage(MigrationBitmapFormat(), context);

    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: DetachDrawable_NodeNotFound001
 * @tc.desc: DetachDrawable returns null when the node is not in drawableMap_
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawTest2, DetachDrawable_NodeNotFound001, TestSize.Level1)
{
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);

    auto detached = canvasModifiersDraw->DetachDrawable(MIGRATION_TEST_NODE_ID);

    EXPECT_EQ(detached, nullptr);
    EXPECT_TRUE(canvasModifiersDraw->drawableMap_.empty());
}

/**
 * @tc.name: DetachDrawable_NotDrawnSkipsSnapshot001
 * @tc.desc: DetachDrawable skips snapshot for a never-drawn drawable and resets thread-bound state
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawTest2, DetachDrawable_NotDrawnSkipsSnapshot001, TestSize.Level1)
{
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);
    auto& drawable = canvasModifiersDraw->drawableMap_[MIGRATION_TEST_NODE_ID];
    drawable.nodeId_ = MIGRATION_TEST_NODE_ID;
    drawable.hasDrawn_ = false;
    drawable.bufferDirty_ = false;
    drawable.bufferRequested_ = true;
    drawable.lastBufferExpiredTime_ = 0;
    drawable.drawingSurface_ = Drawing::Surface::MakeRasterN32Premul(MIGRATION_TEST_SURFACE_SIZE,
        MIGRATION_TEST_SURFACE_SIZE);
    ASSERT_NE(drawable.drawingSurface_, nullptr);

    auto detached = canvasModifiersDraw->DetachDrawable(MIGRATION_TEST_NODE_ID);

    ASSERT_NE(detached, nullptr);
    // the whole drawable was moved out of the map
    EXPECT_TRUE(canvasModifiersDraw->drawableMap_.empty());
    // thread-bound state is released / reset
    EXPECT_EQ(detached->drawingSurface_, nullptr);
    EXPECT_FALSE(detached->bufferRequested_);
    EXPECT_FALSE(detached->bufferDirty_);
    EXPECT_EQ(detached->lastBufferExpiredTime_, 0);
    // no snapshot is taken for a drawable that never drew
    EXPECT_EQ(detached->snapshotImage_, nullptr);
    EXPECT_GT(canvasModifiersDraw->lastGpuContextActiveTime_, 0);
}

/**
 * @tc.name: DetachDrawable_DrawnWithoutGpuContext001
 * @tc.desc: DetachDrawable snapshot path fails gracefully when gpuContext is unavailable
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawTest2, DetachDrawable_DrawnWithoutGpuContext001, TestSize.Level1)
{
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);
    // gpuContext_ member stays null (never lazily created on this path), GetImage returns null
    auto& drawable = canvasModifiersDraw->drawableMap_[MIGRATION_TEST_NODE_ID];
    drawable.nodeId_ = MIGRATION_TEST_NODE_ID;
    drawable.hasDrawn_ = true;
    drawable.bufferDirty_ = false;
    drawable.width_ = MIGRATION_TEST_SURFACE_SIZE;
    drawable.height_ = MIGRATION_TEST_SURFACE_SIZE;
    drawable.producerSurface_ = CreateDetachTestProducerSurface();
    ASSERT_NE(drawable.producerSurface_, nullptr);
    drawable.bufferRequested_ = true;

    auto detached = canvasModifiersDraw->DetachDrawable(MIGRATION_TEST_NODE_ID);

    ASSERT_NE(detached, nullptr);
    EXPECT_TRUE(canvasModifiersDraw->drawableMap_.empty());
    // snapshot failed on null gpuContext
    EXPECT_EQ(detached->snapshotImage_, nullptr);
    EXPECT_EQ(detached->drawingSurface_, nullptr);
    EXPECT_FALSE(detached->bufferRequested_);
}

/**
 * @tc.name: DetachDrawable_DrawnWithoutDrawingSurface001
 * @tc.desc: DetachDrawable snapshot path fails gracefully when drawingSurface_ is null
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawTest2, DetachDrawable_DrawnWithoutDrawingSurface001, TestSize.Level1)
{
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);
    // inert GPUContext placeholder: non-null, so GetImage reaches the null-surface guard
    canvasModifiersDraw->canvasModifiersContext_->gpuContext_ = std::make_shared<Drawing::GPUContext>();
    auto& drawable = canvasModifiersDraw->drawableMap_[MIGRATION_TEST_NODE_ID];
    drawable.nodeId_ = MIGRATION_TEST_NODE_ID;
    drawable.hasDrawn_ = true;
    drawable.bufferDirty_ = false;
    drawable.width_ = MIGRATION_TEST_SURFACE_SIZE;
    drawable.height_ = MIGRATION_TEST_SURFACE_SIZE;
    drawable.producerSurface_ = CreateDetachTestProducerSurface();
    ASSERT_NE(drawable.producerSurface_, nullptr);
    drawable.bufferRequested_ = true;

    auto detached = canvasModifiersDraw->DetachDrawable(MIGRATION_TEST_NODE_ID);

    ASSERT_NE(detached, nullptr);
    // snapshot failed on null drawing surface (guard after the snapshot short-circuit)
    EXPECT_EQ(detached->snapshotImage_, nullptr);
    EXPECT_EQ(detached->drawingSurface_, nullptr);
    EXPECT_FALSE(detached->bufferRequested_);
}

/**
 * @tc.name: DetachDrawable_SnapshotCarriedOver001
 * @tc.desc: DetachDrawable carries the pre-attached snapshot over to the detached drawable on the drawn path
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawTest2, DetachDrawable_SnapshotCarriedOver001, TestSize.Level1)
{
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);
    // inert GPUContext so the drawn path reaches GetImage; GetImage returns the carried snapshot
    // before any real GPU use, and the current implementation then reads it back and rebuilds it
    canvasModifiersDraw->canvasModifiersContext_->gpuContext_ = std::make_shared<Drawing::GPUContext>();
    auto snapshot = CreateMigrationSnapshotImage();
    ASSERT_NE(snapshot, nullptr);
    auto& drawable = canvasModifiersDraw->drawableMap_[MIGRATION_TEST_NODE_ID];
    drawable.nodeId_ = MIGRATION_TEST_NODE_ID;
    drawable.hasDrawn_ = true;
    drawable.bufferDirty_ = false;
    drawable.width_ = MIGRATION_TEST_SURFACE_SIZE;
    drawable.height_ = MIGRATION_TEST_SURFACE_SIZE;
    drawable.producerSurface_ = CreateDetachTestProducerSurface();
    ASSERT_NE(drawable.producerSurface_, nullptr);
    drawable.bufferRequested_ = true;
    drawable.snapshotImage_ = snapshot;

    auto detached = canvasModifiersDraw->DetachDrawable(MIGRATION_TEST_NODE_ID);

    ASSERT_NE(detached, nullptr);
    EXPECT_TRUE(canvasModifiersDraw->drawableMap_.empty());
    // the snapshot carried before detach is carried over to the detached drawable; the current
    // implementation reads it back and rebuilds the image, so object identity is not asserted
    ASSERT_NE(detached->snapshotImage_, nullptr);
    EXPECT_EQ(detached->snapshotImage_->GetWidth(), snapshot->GetWidth());
    EXPECT_EQ(detached->snapshotImage_->GetHeight(), snapshot->GetHeight());
    // thread-bound state is stripped
    EXPECT_EQ(detached->drawingSurface_, nullptr);
    EXPECT_FALSE(detached->bufferRequested_);
    EXPECT_FALSE(detached->bufferDirty_);
    EXPECT_GT(canvasModifiersDraw->lastGpuContextActiveTime_, 0);
}

/**
 * @tc.name: DetachDrawable_BufferDirtySubmitsAndCancels001
 * @tc.desc: DetachDrawable submits pending buffers and cancels the current frame when bufferDirty_, and
 *           carries the pre-attached snapshot over to the detached drawable
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawTest2, DetachDrawable_BufferDirtySubmitsAndCancels001, TestSize.Level1)
{
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);
    // inert GPUContext: Submit() early-returns on its null grContext_, environment independent
    canvasModifiersDraw->canvasModifiersContext_->gpuContext_ = std::make_shared<Drawing::GPUContext>();
    auto snapshot = CreateMigrationSnapshotImage();
    ASSERT_NE(snapshot, nullptr);
    auto& drawable = canvasModifiersDraw->drawableMap_[MIGRATION_TEST_NODE_ID];
    drawable.nodeId_ = MIGRATION_TEST_NODE_ID;
    drawable.hasDrawn_ = true;
    drawable.bufferDirty_ = true;
    drawable.width_ = MIGRATION_TEST_SURFACE_SIZE;
    drawable.height_ = MIGRATION_TEST_SURFACE_SIZE;
    // OhosVulkan-derived mock so the static_pointer_cast downcast in DetachDrawable is legal;
    // CancelBufferForCurrentFrame on it early-returns on the empty surface list
    drawable.producerSurface_ = CreateDetachTestProducerSurface();
    ASSERT_NE(drawable.producerSurface_, nullptr);
    // no drawingSurface_: GetImage takes the snapshot short-circuit before the null-surface guard
    drawable.bufferRequested_ = true;
    drawable.snapshotImage_ = snapshot;

    auto detached = canvasModifiersDraw->DetachDrawable(MIGRATION_TEST_NODE_ID);

    ASSERT_NE(detached, nullptr);
    EXPECT_TRUE(canvasModifiersDraw->drawableMap_.empty());
    // the bufferDirty_ branch ran: pending submit + frame cancel executed without crash,
    // then bufferDirty_ was reset
    EXPECT_FALSE(detached->bufferDirty_);
    // the snapshot carried before detach is carried over to the detached drawable; the current
    // implementation reads it back and rebuilds the image, so object identity is not asserted
    ASSERT_NE(detached->snapshotImage_, nullptr);
    EXPECT_EQ(detached->snapshotImage_->GetWidth(), snapshot->GetWidth());
    EXPECT_EQ(detached->snapshotImage_->GetHeight(), snapshot->GetHeight());
    EXPECT_EQ(detached->drawingSurface_, nullptr);
    EXPECT_FALSE(detached->bufferRequested_);
    EXPECT_GT(canvasModifiersDraw->lastGpuContextActiveTime_, 0);
}

/**
 * @tc.name: DetachDrawable_BufferDirtyCancelsWithoutDrawn001
 * @tc.desc: DetachDrawable cancels the current frame on bufferDirty_ even when never drawn
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawTest2, DetachDrawable_BufferDirtyCancelsWithoutDrawn001, TestSize.Level1)
{
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);
    auto& drawable = canvasModifiersDraw->drawableMap_[MIGRATION_TEST_NODE_ID];
    drawable.nodeId_ = MIGRATION_TEST_NODE_ID;
    // hasDrawn_=false skips the snapshot block entirely, so only the frame-cancel
    // branch of the bufferDirty_ path runs
    drawable.hasDrawn_ = false;
    drawable.bufferDirty_ = true;
    drawable.bufferRequested_ = true;
    drawable.producerSurface_ = CreateDetachTestProducerSurface();
    ASSERT_NE(drawable.producerSurface_, nullptr);

    auto detached = canvasModifiersDraw->DetachDrawable(MIGRATION_TEST_NODE_ID);

    ASSERT_NE(detached, nullptr);
    EXPECT_TRUE(canvasModifiersDraw->drawableMap_.empty());
    // frame cancel ran without crash and bufferDirty_ was reset afterwards
    EXPECT_FALSE(detached->bufferDirty_);
    // never drawn: no snapshot was taken, thread-bound state was stripped
    EXPECT_EQ(detached->snapshotImage_, nullptr);
    EXPECT_EQ(detached->drawingSurface_, nullptr);
    EXPECT_FALSE(detached->bufferRequested_);
}

/**
 * @tc.name: DetachDrawable_DrawnWithoutProducerSurface001
 * @tc.desc: DetachDrawable skips the snapshot block when a drawn drawable has no producer surface
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawTest2, DetachDrawable_DrawnWithoutProducerSurface001, TestSize.Level1)
{
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);
    auto& drawable = canvasModifiersDraw->drawableMap_[MIGRATION_TEST_NODE_ID];
    drawable.nodeId_ = MIGRATION_TEST_NODE_ID;
    drawable.hasDrawn_ = true;
    // bufferDirty_ must stay false: the frame-cancel branch would dereference the null surface
    drawable.bufferDirty_ = false;
    drawable.width_ = MIGRATION_TEST_SURFACE_SIZE;
    drawable.height_ = MIGRATION_TEST_SURFACE_SIZE;
    drawable.producerSurface_ = nullptr;

    auto detached = canvasModifiersDraw->DetachDrawable(MIGRATION_TEST_NODE_ID);

    ASSERT_NE(detached, nullptr);
    EXPECT_TRUE(canvasModifiersDraw->drawableMap_.empty());
    // no producer surface: snapshot block guard fails, no snapshot is taken
    EXPECT_EQ(detached->snapshotImage_, nullptr);
    EXPECT_EQ(detached->drawingSurface_, nullptr);
    EXPECT_FALSE(detached->bufferDirty_);
}

/**
 * @tc.name: DetachDrawable_DrawnZeroSizeSkipsSnapshot001
 * @tc.desc: DetachDrawable skips the snapshot block for zero width or zero height drawables
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawTest2, DetachDrawable_DrawnZeroSizeSkipsSnapshot001, TestSize.Level1)
{
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);
    // zero width: the size guard fails at width
    auto& drawable = canvasModifiersDraw->drawableMap_[MIGRATION_TEST_NODE_ID];
    drawable.nodeId_ = MIGRATION_TEST_NODE_ID;
    drawable.hasDrawn_ = true;
    drawable.bufferDirty_ = false;
    drawable.width_ = 0;
    drawable.height_ = MIGRATION_TEST_SURFACE_SIZE;
    drawable.producerSurface_ = CreateDetachTestProducerSurface();
    ASSERT_NE(drawable.producerSurface_, nullptr);
    // zero height: the size guard fails at height
    auto& drawable2 = canvasModifiersDraw->drawableMap_[MIGRATION_TEST_NODE_ID + 1];
    drawable2.nodeId_ = MIGRATION_TEST_NODE_ID + 1;
    drawable2.hasDrawn_ = true;
    drawable2.bufferDirty_ = false;
    drawable2.width_ = MIGRATION_TEST_SURFACE_SIZE;
    drawable2.height_ = 0;
    drawable2.producerSurface_ = CreateDetachTestProducerSurface();
    ASSERT_NE(drawable2.producerSurface_, nullptr);

    auto detached = canvasModifiersDraw->DetachDrawable(MIGRATION_TEST_NODE_ID);
    auto detached2 = canvasModifiersDraw->DetachDrawable(MIGRATION_TEST_NODE_ID + 1);

    ASSERT_NE(detached, nullptr);
    ASSERT_NE(detached2, nullptr);
    EXPECT_TRUE(canvasModifiersDraw->drawableMap_.empty());
    // invalid size: no snapshot is taken on either path
    EXPECT_EQ(detached->snapshotImage_, nullptr);
    EXPECT_EQ(detached2->snapshotImage_, nullptr);
    EXPECT_FALSE(detached->bufferDirty_);
    EXPECT_FALSE(detached2->bufferDirty_);
}

/**
 * @tc.name: DetachDrawable_BufferDirtySkipsSubmitOnNullGpuContext001
 * @tc.desc: DetachDrawable skips Submit but still cancels the frame when gpuContext is null
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawTest2, DetachDrawable_BufferDirtySkipsSubmitOnNullGpuContext001, TestSize.Level1)
{
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);
    // gpuContext_ member stays null: Submit is skipped, GetImage then fails on the gpuContext guard
    auto& drawable = canvasModifiersDraw->drawableMap_[MIGRATION_TEST_NODE_ID];
    drawable.nodeId_ = MIGRATION_TEST_NODE_ID;
    drawable.hasDrawn_ = true;
    drawable.bufferDirty_ = true;
    drawable.width_ = MIGRATION_TEST_SURFACE_SIZE;
    drawable.height_ = MIGRATION_TEST_SURFACE_SIZE;
    // bufferDirty_=true reaches the frame-cancel downcast, so an OhosVulkan-derived surface is required
    drawable.producerSurface_ = CreateDetachTestProducerSurface();
    ASSERT_NE(drawable.producerSurface_, nullptr);

    auto detached = canvasModifiersDraw->DetachDrawable(MIGRATION_TEST_NODE_ID);

    ASSERT_NE(detached, nullptr);
    EXPECT_TRUE(canvasModifiersDraw->drawableMap_.empty());
    // Submit skipped, GetImage returned null on the null gpuContext, frame still cancelled
    EXPECT_EQ(detached->snapshotImage_, nullptr);
    EXPECT_FALSE(detached->bufferDirty_);
    EXPECT_EQ(detached->drawingSurface_, nullptr);
    EXPECT_GT(canvasModifiersDraw->lastGpuContextActiveTime_, 0);
}

/**
 * @tc.name: DetachDrawable_ClearsCachedBuffers001
 * @tc.desc: DetachDrawable drops the drawing surfaces cached in the producer surface and cancels the
 *           unsubmitted buffer even when bufferDirty_ is false
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawTest2, DetachDrawable_ClearsCachedBuffers001, TestSize.Level1)
{
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);
    // the consumer and its listener must outlive every buffer request through the producer surface
    sptr<IConsumerSurface> consumer;
    sptr<IBufferConsumerListener> listener;
    std::shared_ptr<TestSurfaceOhosVulkanForDetach> producerSurface;
    auto queueRet = CreateSingleBufferTestProducerSurface(consumer, listener, producerSurface);
    ASSERT_EQ(queueRet, GSERROR_OK) << "set queue size of the single-buffer surface failed, ret=" << queueRet;
    ASSERT_NE(producerSurface, nullptr);
    // Same state RequestFrame leaves without a GPU: one requested, unsubmitted buffer and a drawing
    // surface (raster, not GPU-backed) cached for it.
    producerSurface->mNativeWindow = CreateNativeWindowFromSurface(&producerSurface->producer_);
    NativeWindowBuffer* buffer = nullptr;
    int32_t requestRet = 0;
    ASSERT_TRUE(RequestBufferFromSurface(producerSurface, buffer, requestRet))
        << "request buffer in prepare stage failed, ret=" << requestRet;
    producerSurface->mSurfaceMap[buffer].drawingSurface = Drawing::Surface::MakeRasterN32Premul(
        MIGRATION_TEST_SURFACE_SIZE, MIGRATION_TEST_SURFACE_SIZE);
    producerSurface->mSurfaceList.emplace_back(buffer);
    ASSERT_EQ(producerSurface->mSurfaceMap.size(), 1u);
    ASSERT_EQ(producerSurface->mSurfaceList.size(), 1u);
    auto& drawable = canvasModifiersDraw->drawableMap_[MIGRATION_TEST_NODE_ID];
    drawable.nodeId_ = MIGRATION_TEST_NODE_ID;
    drawable.hasDrawn_ = false;
    // bufferDirty_ stays false: the clearing must not depend on it
    drawable.bufferDirty_ = false;
    drawable.producerSurface_ = producerSurface;

    auto detached = canvasModifiersDraw->DetachDrawable(MIGRATION_TEST_NODE_ID);

    ASSERT_NE(detached, nullptr);
    // the producer surface travels with the drawable, now without cached drawing surfaces
    EXPECT_EQ(detached->producerSurface_, producerSurface);
    EXPECT_TRUE(producerSurface->mSurfaceMap.empty());
    EXPECT_TRUE(producerSurface->mSurfaceList.empty());
    // the unsubmitted buffer was cancelled back to the single-buffer queue, so it can be requested again
    ASSERT_TRUE(RequestBufferFromSurface(producerSurface, buffer, requestRet))
        << "request buffer after DetachDrawable failed, ret=" << requestRet;
    NativeWindowCancelBuffer(producerSurface->mNativeWindow, buffer);
}

/**
 * @tc.name: AttachDrawable_RejectsInvalidDrawable001
 * @tc.desc: AttachDrawable ignores both a null drawable and a drawable whose producer surface is null
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawTest2, AttachDrawable_RejectsInvalidDrawable001, TestSize.Level1)
{
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);
    canvasModifiersDraw->AttachDrawable(MIGRATION_TEST_NODE_ID, nullptr);
    EXPECT_TRUE(canvasModifiersDraw->drawableMap_.empty());
    auto drawable = std::make_shared<RSCanvasModifiersDrawable>();
    drawable->producerSurface_ = nullptr;
    canvasModifiersDraw->AttachDrawable(MIGRATION_TEST_NODE_ID, drawable);
    EXPECT_TRUE(canvasModifiersDraw->drawableMap_.empty());
}

/**
 * @tc.name: AttachDrawable_NullGpuContext001
 * @tc.desc: AttachDrawable rejects the drawable when the target thread has no gpuContext
 * @tc.type: FUNC
 */
namespace {
// Temporarily nulls the BASIC_RENDER VK interface of the process-wide RsVulkanContext
// singleton so GetGpuContext()'s VK-validity guard fails, and restores it on scope exit.
// RAII is mandatory: a bare restore would leak the nulled process-wide state if an
// assertion fails mid-case and poison later cases that depend on real VK state.
class VkInterfaceNullGuard {
public:
    VkInterfaceNullGuard()
        : saved_(RsVulkanContext::Get(RenderEngineType::BASIC_RENDER).GetRsVulkanInterface())
    {
        RsVulkanContext::Get(RenderEngineType::BASIC_RENDER).GetRsVulkanInterface() = nullptr;
    }
    ~VkInterfaceNullGuard()
    {
        RsVulkanContext::Get(RenderEngineType::BASIC_RENDER).GetRsVulkanInterface() = saved_;
    }

private:
    std::shared_ptr<RsVulkanInterface> saved_;
};
} // namespace

HWTEST_F(RSCanvasModifiersDrawTest2, AttachDrawable_NullGpuContext001, TestSize.Level1)
{
    // Temporarily null the VK interface to simulate GPU context unavailability, so
    // GetGpuContext() returns null and AttachDrawable takes the rejection branch on
    // any environment, including real devices with a valid VK context.
    VkInterfaceNullGuard vkGuard;
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);
    // do not pre-set gpuContext_: GetGpuContext() must fail at the VK-validity guard
    auto drawable = std::make_shared<RSCanvasModifiersDrawable>();
    auto stub = std::make_shared<RSSurfaceStubForTest>();
    drawable->producerSurface_ = stub;
    drawable->bufferRequested_ = true;

    canvasModifiersDraw->AttachDrawable(MIGRATION_TEST_NODE_ID, drawable);

    // rejected: nothing inserted and the drawable was not moved-from
    EXPECT_TRUE(canvasModifiersDraw->drawableMap_.empty());
    EXPECT_EQ(stub->setRenderContextCount_, 0);
    EXPECT_TRUE(drawable->bufferRequested_);
}

/**
 * @tc.name: AttachDrawable_StoresAndRebinds001
 * @tc.desc: AttachDrawable rebinds the producer surface and stores the drawable via move
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawTest2, AttachDrawable_StoresAndRebinds001, TestSize.Level1)
{
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);
    // inert GPUContext placeholder so the GetGpuContext() guard passes
    canvasModifiersDraw->canvasModifiersContext_->gpuContext_ = std::make_shared<Drawing::GPUContext>();
    auto drawable = std::make_shared<RSCanvasModifiersDrawable>();
    auto stub = std::make_shared<RSSurfaceStubForTest>();
    drawable->producerSurface_ = stub;

    canvasModifiersDraw->AttachDrawable(MIGRATION_TEST_NODE_ID, drawable);

    ASSERT_EQ(canvasModifiersDraw->drawableMap_.size(), 1u);
    auto& stored = canvasModifiersDraw->drawableMap_[MIGRATION_TEST_NODE_ID];
    // the producer surface travels with the drawable and is rebound to this thread
    EXPECT_EQ(stored.producerSurface_, stub);
    EXPECT_EQ(stub->setRenderContextCount_, 1);
    EXPECT_GT(canvasModifiersDraw->lastGpuContextActiveTime_, 0);
    // second attach on a non-empty map covers the map-size != 1 branch (clean task not restarted)
    auto drawable2 = std::make_shared<RSCanvasModifiersDrawable>();
    auto stub2 = std::make_shared<RSSurfaceStubForTest>();
    drawable2->producerSurface_ = stub2;
    canvasModifiersDraw->AttachDrawable(MIGRATION_TEST_NODE_ID + 1, drawable2);
    ASSERT_EQ(canvasModifiersDraw->drawableMap_.size(), 2u);
    EXPECT_EQ(stub2->setRenderContextCount_, 1);
    // stop the worker thread started by the clean-free-buffers repost inside AttachDrawable
    canvasModifiersDraw->Destroy();
}

/**
 * @tc.name: DetachDrawable_GetBitmapFails001
 * @tc.desc: DetachDrawable carries no snapshot image and still strips thread-bound state when GetBitmap
 *           fails because the gpuContext is null
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawTest2, DetachDrawable_GetBitmapFails001, TestSize.Level1)
{
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);
    auto& drawable = canvasModifiersDraw->drawableMap_[MIGRATION_TEST_NODE_ID];
    drawable.nodeId_ = MIGRATION_TEST_NODE_ID;
    drawable.hasDrawn_ = true;
    drawable.bufferDirty_ = false;
    drawable.width_ = MIGRATION_TEST_SURFACE_SIZE;
    drawable.height_ = MIGRATION_TEST_SURFACE_SIZE;
    // OhosVulkan-derived surface; bufferDirty_=false, so the frame-cancel downcast is never reached
    drawable.producerSurface_ = CreateDetachTestProducerSurface();
    ASSERT_NE(drawable.producerSurface_, nullptr);
    drawable.drawingSurface_ = Drawing::Surface::MakeRasterN32Premul(MIGRATION_TEST_SURFACE_SIZE,
        MIGRATION_TEST_SURFACE_SIZE);
    ASSERT_NE(drawable.drawingSurface_, nullptr);
    // gpuContext_ is never set: GetImage returns null on its gpuContext guard, so GetBitmap fails
    ASSERT_NE(canvasModifiersDraw->canvasModifiersContext_, nullptr);
    ASSERT_EQ(canvasModifiersDraw->canvasModifiersContext_->gpuContext_, nullptr);
    auto detached = canvasModifiersDraw->DetachDrawable(MIGRATION_TEST_NODE_ID);
    ASSERT_NE(detached, nullptr);
    // the node was removed from drawableMap_
    EXPECT_EQ(canvasModifiersDraw->drawableMap_.count(MIGRATION_TEST_NODE_ID), 0);
    // GetBitmap failed, so the moved drawable carries no snapshot image
    EXPECT_EQ(detached->snapshotImage_, nullptr);
    // thread-bound state is still stripped although the snapshot failed
    EXPECT_EQ(detached->drawingSurface_, nullptr);
    EXPECT_FALSE(detached->bufferRequested_);
    EXPECT_FALSE(detached->bufferDirty_);
}
} // namespace Rosen
} // namespace OHOS
