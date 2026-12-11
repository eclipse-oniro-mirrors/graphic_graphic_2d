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
#include "render_context/render_context.h"
#include "transaction/rs_render_interface.h"
#include "vulkan_context/rs_vulkan_context.h"
#include <memory>
#include <future>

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

// Same fixture names as rs_canvas_modifiers_draw_test.cpp so gtest groups the cases
// under identical test suites. All members are defined inline here: the out-of-line
// definitions live in the other TU as strong symbols, inline definitions emit weak
// symbols only, so no duplicate-symbol conflict at link time.
class RSCanvasModifiersDrawableTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override {}
};

class RSCanvasModifiersDrawTest : public testing::Test {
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
} // namespace

/**
 * @tc.name: Draw_SnapshotImageCompositedAndConsumed001
 * @tc.desc: Draw composites snapshotImage_ once and consumes it after buffer is ready
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawableTest, Draw_SnapshotImageCompositedAndConsumed001, TestSize.Level1)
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
HWTEST_F(RSCanvasModifiersDrawableTest, Draw_SnapshotImageWithoutBufferRequested001, TestSize.Level1)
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
HWTEST_F(RSCanvasModifiersDrawableTest, Reset_ClearsSnapshotImage001, TestSize.Level1)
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
HWTEST_F(RSCanvasModifiersDrawableTest, GetImage_ReturnsSnapshotWithoutConsuming001, TestSize.Level1)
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
HWTEST_F(RSCanvasModifiersDrawableTest, GetImage_NullGpuContextBeforeSnapshot001, TestSize.Level1)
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
HWTEST_F(RSCanvasModifiersDrawableTest, GetImage_NullDrawingSurfaceWithSnapshotEmpty001, TestSize.Level1)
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
HWTEST_F(RSCanvasModifiersDrawTest, DetachDrawable_NodeNotFound001, TestSize.Level1)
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
HWTEST_F(RSCanvasModifiersDrawTest, DetachDrawable_NotDrawnSkipsSnapshot001, TestSize.Level1)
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
HWTEST_F(RSCanvasModifiersDrawTest, DetachDrawable_DrawnWithoutGpuContext001, TestSize.Level1)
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
    drawable.producerSurface_ = std::make_shared<RSSurfaceStubForTest>();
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
HWTEST_F(RSCanvasModifiersDrawTest, DetachDrawable_DrawnWithoutDrawingSurface001, TestSize.Level1)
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
    drawable.producerSurface_ = std::make_shared<RSSurfaceStubForTest>();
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
 * @tc.desc: DetachDrawable takes the carried snapshot on the drawn path (GetImage snapshot short-circuit)
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawTest, DetachDrawable_SnapshotCarriedOver001, TestSize.Level1)
{
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);
    // inert GPUContext so the drawn path reaches GetImage; the snapshot short-circuit
    // returns before any real GPU use
    canvasModifiersDraw->canvasModifiersContext_->gpuContext_ = std::make_shared<Drawing::GPUContext>();
    auto snapshot = CreateMigrationSnapshotImage();
    ASSERT_NE(snapshot, nullptr);
    auto& drawable = canvasModifiersDraw->drawableMap_[MIGRATION_TEST_NODE_ID];
    drawable.nodeId_ = MIGRATION_TEST_NODE_ID;
    drawable.hasDrawn_ = true;
    drawable.bufferDirty_ = false;
    drawable.width_ = MIGRATION_TEST_SURFACE_SIZE;
    drawable.height_ = MIGRATION_TEST_SURFACE_SIZE;
    drawable.producerSurface_ = std::make_shared<RSSurfaceStubForTest>();
    drawable.bufferRequested_ = true;
    drawable.snapshotImage_ = snapshot;

    auto detached = canvasModifiersDraw->DetachDrawable(MIGRATION_TEST_NODE_ID);

    ASSERT_NE(detached, nullptr);
    EXPECT_TRUE(canvasModifiersDraw->drawableMap_.empty());
    // the snapshot travels with the detached drawable (GetImage snapshot short-circuit)
    EXPECT_EQ(detached->snapshotImage_, snapshot);
    // thread-bound state is stripped
    EXPECT_EQ(detached->drawingSurface_, nullptr);
    EXPECT_FALSE(detached->bufferRequested_);
    EXPECT_FALSE(detached->bufferDirty_);
    EXPECT_GT(canvasModifiersDraw->lastGpuContextActiveTime_, 0);
}

/**
 * @tc.name: AttachDrawable_NullDrawable001
 * @tc.desc: AttachDrawable ignores a null drawable
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawTest, AttachDrawable_NullDrawable001, TestSize.Level1)
{
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);

    canvasModifiersDraw->AttachDrawable(MIGRATION_TEST_NODE_ID, nullptr);

    EXPECT_TRUE(canvasModifiersDraw->drawableMap_.empty());
}

/**
 * @tc.name: AttachDrawable_NullProducerSurface001
 * @tc.desc: AttachDrawable ignores a drawable whose producer surface is null
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasModifiersDrawTest, AttachDrawable_NullProducerSurface001, TestSize.Level1)
{
    auto canvasModifiersDraw = CreateInertCanvasModifiersDraw();
    ASSERT_NE(canvasModifiersDraw, nullptr);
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

HWTEST_F(RSCanvasModifiersDrawTest, AttachDrawable_NullGpuContext001, TestSize.Level1)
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
HWTEST_F(RSCanvasModifiersDrawTest, AttachDrawable_StoresAndRebinds001, TestSize.Level1)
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
    // stop the worker thread started by the clean-free-buffers repost inside AttachDrawable
    canvasModifiersDraw->Destroy();
}
} // namespace Rosen
} // namespace OHOS
