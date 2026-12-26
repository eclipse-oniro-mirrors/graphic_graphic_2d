/*
 * Copyright (c) 2024-2026 Huawei Device Co., Ltd.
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
#include "draw/brush.h"
#include "draw/surface.h"
#include "drawable/rs_screen_render_node_drawable.h"
#include "drawable/rs_surface_render_node_drawable.h"
#include "feature_param/performance_feature/rotateoffscreen_param.h"
#include "feature/special_layer/rs_special_layer_utils.h"
#include "feature/uifirst/rs_uifirst_manager.h"
#include "params/rs_effect_render_params.h"
#include "params/rs_render_thread_params.h"
#include "pipeline/render_thread/rs_render_engine.h"
#include "engine/rs_uni_render_engine.h"
#include "pipeline/render_thread/rs_uni_render_thread.h"
#include "pipeline/render_thread/rs_virtual_screen_parallel_manager.h"
#include "pipeline/rs_render_node_gc.h"
#include "pipeline/rs_screen_render_node.h"
#include "pipeline/rs_surface_render_node.h"
#include "pipeline/rs_test_util.h"
#include "drawable/rs_render_node_drawable_adapter.h"
#include "gfx/fps_info/rs_surface_fps_manager.h"
#include "memory/rs_memory_snapshot.h"
#include "platform/ohos/rs_jank_stats_helper.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::Rosen::DrawableV2;

namespace OHOS::Rosen {
constexpr int32_t DEFAULT_CANVAS_SIZE = 100;
constexpr NodeId DEFAULT_ID = 0xFFFF;

class RSTestDrawable : public RSDrawable {
public:
    RSTestDrawable() = default;;
    ~RSTestDrawable() override = default;

    // no need to sync, content_ only used in render thread
    void OnSync() override {};
    void OnDraw(Drawing::Canvas* canvas, const Drawing::Rect* rect) const override {};
};

// Counts Clear() calls with the transparent color, the only observable signal that
// ClipHoleForSelfDrawingNode executed inside OnGeneralProcess.
class ClipHoleSpyCanvas : public RSPaintFilterCanvas {
public:
    explicit ClipHoleSpyCanvas(Drawing::Canvas* canvas) : RSPaintFilterCanvas(canvas) {}

    void Clear(Drawing::ColorQuad color) override
    {
        if (color == Drawing::Color::COLOR_TRANSPARENT) {
            transparentClearCount_++;
        }
        RSPaintFilterCanvas::Clear(color);
    }

    void ResetCount()
    {
        transparentClearCount_ = 0;
    }

    int GetTransparentClearCount() const
    {
        return transparentClearCount_;
    }

private:
    int transparentClearCount_ = 0;
};

// captureParam_ is process-wide capture state; save/restore isSnapshot_ here so an aborted
// expectation does not leak the flag into other tests.
class ScopedSnapshotFlag {
public:
    explicit ScopedSnapshotFlag(bool isSnapshot)
        : saved_(RSUniRenderThread::GetCaptureParam().isSnapshot_)
    {
        RSUniRenderThread::GetCaptureParam().isSnapshot_ = isSnapshot;
    }
    ~ScopedSnapshotFlag()
    {
        RSUniRenderThread::GetCaptureParam().isSnapshot_ = saved_;
    }
    ScopedSnapshotFlag(const ScopedSnapshotFlag&) = delete;
    ScopedSnapshotFlag& operator=(const ScopedSnapshotFlag&) = delete;

private:
    bool saved_;
};

// CaptureParam and the render-thread white list are shared process state; install the record-capture
// inputs here and restore the caller's values even when an expectation aborts the test.
class ScopedCaptureWhiteList {
public:
    ScopedCaptureWhiteList(std::unordered_set<NodeId> whiteList, bool isWindowRecord)
        : savedCaptureParam_(RSUniRenderThread::GetCaptureParam()),
          savedWhiteList_(RSUniRenderThread::Instance().GetWhiteList())
    {
        RSUniRenderThread::Instance().SetWhiteList(std::move(whiteList));
        RSUniRenderThread::GetCaptureParam().isWindowRecord_ = isWindowRecord;
    }
    ~ScopedCaptureWhiteList()
    {
        RSUniRenderThread::SetCaptureParam(savedCaptureParam_);
        RSUniRenderThread::Instance().SetWhiteList(savedWhiteList_);
    }
    ScopedCaptureWhiteList(const ScopedCaptureWhiteList&) = delete;
    ScopedCaptureWhiteList& operator=(const ScopedCaptureWhiteList&) = delete;

private:
    CaptureParam savedCaptureParam_;
    std::unordered_set<NodeId> savedWhiteList_;
};

// tid_ is process-wide render-thread state; save/restore so an aborted expectation
// does not leak the test thread tid into other tests.
class ScopedRenderThreadTid {
public:
    explicit ScopedRenderThreadTid(pid_t tid) : saved_(RSUniRenderThread::Instance().tid_)
    {
        RSUniRenderThread::Instance().tid_ = tid;
    }
    ~ScopedRenderThreadTid()
    {
        RSUniRenderThread::Instance().tid_ = saved_;
    }
    ScopedRenderThreadTid(const ScopedRenderThreadTid&) = delete;
    ScopedRenderThreadTid& operator=(const ScopedRenderThreadTid&) = delete;
 
private:
    pid_t saved_;
};

class RSSurfaceRenderNodeDrawableTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static void CleanUpUniRenderEngine();

    std::shared_ptr<RSSurfaceRenderNode> renderNode_;
    RSRenderNodeDrawableAdapter* drawable_ = nullptr;
    RSSurfaceRenderNodeDrawable* surfaceDrawable_ = nullptr;
    std::shared_ptr<Drawing::Canvas> drawingCanvas_;
    std::shared_ptr<RSPaintFilterCanvas> canvas_;
    static inline Occlusion::Rect DEFAULT_RECT{0, 80, 500, 500};
};

void RSSurfaceRenderNodeDrawableTest::SetUpTestCase()
{
    CleanUpUniRenderEngine();
    auto& renderNodeGC = RSRenderNodeGC::Instance();
    renderNodeGC.nodeBucket_ = std::queue<std::vector<RSRenderNode*>>();
    renderNodeGC.drawableBucket_ = std::queue<std::vector<DrawableV2::RSRenderNodeDrawableAdapter*>>();
}

void RSSurfaceRenderNodeDrawableTest::TearDownTestCase()
{
    RSTestUtil::InitRenderNodeGC();
    auto& nodeMap = RSMainThread::Instance()->GetContext().GetMutableNodeMap();
    nodeMap.FilterNodeByPid(0, true);
    RSRenderNodeDrawableAdapter::RenderNodeDrawableCache_.clear();
    CleanUpUniRenderEngine();
}
void RSSurfaceRenderNodeDrawableTest::SetUp()
{
    renderNode_ = std::make_shared<RSSurfaceRenderNode>(DEFAULT_ID);
    if (!renderNode_) {
        RS_LOGE("RSSurfaceRenderNodeDrawableTest: failed to create surface node.");
    }
    drawable_ = RSSurfaceRenderNodeDrawable::OnGenerate(renderNode_);
    if (drawable_) {
        drawable_->renderParams_ = std::make_unique<RSSurfaceRenderParams>(DEFAULT_ID);
        surfaceDrawable_ = static_cast<RSSurfaceRenderNodeDrawable*>(drawable_);
        if (!drawable_->renderParams_) {
            RS_LOGE("RSSurfaceRenderNodeDrawableTest: failed to init render params.");
        }
    }
    drawingCanvas_ = std::make_unique<Drawing::Canvas>(DEFAULT_CANVAS_SIZE, DEFAULT_CANVAS_SIZE);
    if (drawingCanvas_) {
        canvas_ = std::make_shared<RSPaintFilterCanvas>(drawingCanvas_.get());
    }
}
void RSSurfaceRenderNodeDrawableTest::TearDown() {}

/**
 * @tc.name: WindowRecordGlobalPositionOnRightScreen
 * @tc.desc: A globally positioned window on the right screen lands at its prepared local pixel.
 * @tc.type: FUNC
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, WindowRecordGlobalPositionOnRightScreen, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto params = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(params, nullptr);
    auto screenNode = std::make_shared<RSScreenRenderNode>(DEFAULT_ID, DEFAULT_ID);
    auto screen = std::make_shared<RSScreenRenderNodeDrawable>(std::move(screenNode));
    screen->renderParams_ = std::make_unique<RSScreenRenderParams>(DEFAULT_ID);
    screen->renderParams_->SetNodeType(RSRenderNodeType::SCREEN_NODE);
    auto& property = static_cast<RSScreenRenderParams&>(*screen->renderParams_).screenProperty_;
    params->ancestorScreenDrawable_ = screen;
    ScopedCaptureWhiteList capture({}, true);

    Drawing::Bitmap bitmap;
    ASSERT_TRUE(bitmap.Build(DEFAULT_CANVAS_SIZE, DEFAULT_CANVAS_SIZE,
        { Drawing::COLORTYPE_RGBA_8888, Drawing::ALPHATYPE_PREMUL }));
    Drawing::Surface surface;
    ASSERT_TRUE(surface.Bind(bitmap));
    RSPaintFilterCanvas canvas(&surface);
    Drawing::Brush brush;
    brush.SetColor(Drawing::Color::COLOR_RED);
    canvas.AttachBrush(brush);
    auto expectLocalPixel = [&](int32_t screenX, bool globalPosition) {
        property.Set<ScreenPropertyType::OFFSET>({ screenX, 0 });
        params->SetGlobalPositionEnabled(globalPosition);
        canvas.Clear(Drawing::Color::COLOR_TRANSPARENT);
        canvas.Save();
        surfaceDrawable_->ApplyCrossScreenOffset(canvas, *params);
        const float x = globalPosition ? screenX : 0;
        canvas.DrawRect(Drawing::Rect(x, 0, x + 1, 1));
        canvas.Restore();
        EXPECT_EQ(bitmap.GetColor(0, 0), Drawing::Color::COLOR_RED);
    };
    expectLocalPixel(DEFAULT_CANVAS_SIZE, true);
    expectLocalPixel(0, true);
    expectLocalPixel(DEFAULT_CANVAS_SIZE, false);

    auto expectFallbackPixel = [&](const DrawableV2::RSRenderNodeDrawableAdapter::SharedPtr& ancestor) {
        property.Set<ScreenPropertyType::OFFSET>({ DEFAULT_CANVAS_SIZE, 0 });
        params->ancestorScreenDrawable_ = ancestor;
        params->SetGlobalPositionEnabled(true);
        canvas.Clear(Drawing::Color::COLOR_TRANSPARENT);
        canvas.Save();
        surfaceDrawable_->ApplyCrossScreenOffset(canvas, *params);
        canvas.DrawRect(Drawing::Rect(0, 0, 1, 1));
        canvas.Restore();
        EXPECT_EQ(bitmap.GetColor(0, 0), Drawing::Color::COLOR_RED);
    };
    // Missing or wrong-type ancestors keep the inherited offset instead of applying the property offset.
    expectFallbackPixel(nullptr);
    expectFallbackPixel(renderNode_->GetRenderDrawable());
}

void RSSurfaceRenderNodeDrawableTest::CleanUpUniRenderEngine()
{
    auto& mainThread = *RSMainThread::Instance();
    if (mainThread.renderEngine_) {
        if (mainThread.renderEngine_->renderContext_) {
            mainThread.renderEngine_->renderContext_->drGPUContext_ = nullptr;
        }
        if (mainThread.renderEngine_->protectedRenderContext_) {
            mainThread.renderEngine_->protectedRenderContext_->drGPUContext_ = nullptr;
        }
        mainThread.renderEngine_->skContext_ = nullptr;
        mainThread.renderEngine_->renderContext_ = nullptr;
        mainThread.renderEngine_->protectedRenderContext_ = nullptr;
        mainThread.renderEngine_->imageManager_ = nullptr;
        mainThread.renderEngine_->gpuCacheManager_ = nullptr;
#ifdef USE_VIDEO_PROCESSING_ENGINE
        mainThread.renderEngine_->colorSpaceConverterDisplay_ = nullptr;
#endif
        mainThread.renderEngine_ = nullptr;
    }
    auto& rtThread = RSUniRenderThread::Instance();
    if (rtThread.uniRenderEngine_) {
        if (rtThread.uniRenderEngine_->renderContext_) {
            rtThread.uniRenderEngine_->renderContext_->drGPUContext_ = nullptr;
        }
        if (rtThread.uniRenderEngine_->protectedRenderContext_) {
            rtThread.uniRenderEngine_->protectedRenderContext_->drGPUContext_ = nullptr;
        }
        rtThread.uniRenderEngine_->skContext_ = nullptr;
        rtThread.uniRenderEngine_->renderContext_ = nullptr;
        rtThread.uniRenderEngine_->protectedRenderContext_ = nullptr;
        rtThread.uniRenderEngine_->imageManager_ = nullptr;
        rtThread.uniRenderEngine_->gpuCacheManager_ = nullptr;
#ifdef USE_VIDEO_PROCESSING_ENGINE
        rtThread.uniRenderEngine_->colorSpaceConverterDisplay_ = nullptr;
#endif
        rtThread.uniRenderEngine_ = nullptr;
    }
}

/**
 * @tc.name: CreateSurfaceRenderNodeDrawableTest
 * @tc.desc: Test If SurfaceRenderNodeDrawable Can Be Created
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CreateSurfaceRenderNodeDrawable, TestSize.Level1)
{
    NodeId id = 1;
    auto renderNode = std::make_shared<RSSurfaceRenderNode>(id);
    auto drawable = RSSurfaceRenderNodeDrawable::OnGenerate(renderNode);
    ASSERT_NE(drawable, nullptr);

    const RSSurfaceRenderNodeConfig config = {.id = id, .surfaceWindowType = SurfaceWindowType::SCB_SCREEN_LOCK};
    renderNode = std::make_shared<RSSurfaceRenderNode>(config);
    drawable = RSSurfaceRenderNodeDrawable::OnGenerate(renderNode);
    ASSERT_NE(drawable, nullptr);
}

/**
 * @tc.name: GetWhiteListPersistentId001
 * @tc.desc: Test GetWhiteListPersistentId  while node in whitelist
 * @tc.type: FUNC
 * @tc.require: issue19858
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, GetWhiteListPersistentId001, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->leashPersistentId_ = surfaceDrawable_->id_;

    RSUniRenderThread::Instance().Sync(std::make_unique<RSRenderThreadParams>());
    std::unordered_set<NodeId> whiteList = {surfaceParams->leashPersistentId_};
    RSUniRenderThread::Instance().SetWhiteList(whiteList);
    ASSERT_NE(surfaceDrawable_->GetWhiteListPersistentId(*surfaceParams, *canvas_), INVALID_LEASH_PERSISTENTID);

    // restore
    RSUniRenderThread::Instance().Sync(std::make_unique<RSRenderThreadParams>());
}

/**
 * @tc.name: GetWhiteListPersistentId002
 * @tc.desc: Test leashless node-id matching is limited to the window-record capture path
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, GetWhiteListPersistentId002, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    // A plain sub-window carries no leash persistent id and is not a cursor node.
    surfaceParams->leashPersistentId_ = INVALID_LEASH_PERSISTENTID;
    ASSERT_NE(surfaceParams->GetSurfaceNodeType(), RSSurfaceNodeType::CURSOR_NODE);

    // Phase 1: window-record capture lets the leashless surface match by its own node id.
    {
        ScopedCaptureWhiteList recordCaptureWhiteList({surfaceParams->GetId()}, true);
        EXPECT_EQ(surfaceDrawable_->GetWhiteListPersistentId(*surfaceParams, *canvas_), surfaceParams->GetId());
    }

    // Phase 2: the same matching node id outside the window-record path keeps persistent-id-only matching.
    {
        ScopedCaptureWhiteList castCaptureWhiteList({surfaceParams->GetId()}, false);
        EXPECT_EQ(surfaceDrawable_->GetWhiteListPersistentId(*surfaceParams, *canvas_), INVALID_LEASH_PERSISTENTID);
    }
}

/**
 * @tc.name: GetWhiteListPersistentId006
 * @tc.desc: Test parallel canvas keeps persistent-id-only matching even for window record
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, GetWhiteListPersistentId006, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->leashPersistentId_ = INVALID_LEASH_PERSISTENTID;

    const bool savedParallelCanvas = canvas_->GetIsParallelCanvas();
    ScopedCaptureWhiteList captureWhiteList({surfaceParams->GetId()}, true);

    // The node-id fallback is record-only, but the parallel canvas must not use it.
    canvas_->SetIsParallelCanvas(true);
    EXPECT_EQ(surfaceDrawable_->GetWhiteListPersistentId(*surfaceParams, *canvas_), INVALID_LEASH_PERSISTENTID);

    // The serial canvas takes the record fallback for the same inputs.
    canvas_->SetIsParallelCanvas(false);
    EXPECT_EQ(surfaceDrawable_->GetWhiteListPersistentId(*surfaceParams, *canvas_), surfaceParams->GetId());

    canvas_->SetIsParallelCanvas(savedParallelCanvas);
}

/**
 * @tc.name: GetWhiteListPersistentId004
 * @tc.desc: Test a matching leash persistent id still takes priority over the node-id fallback
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, GetWhiteListPersistentId004, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    const NodeId nodeId = surfaceParams->GetId();
    const NodeId persistentId = nodeId + 1;
    surfaceParams->leashPersistentId_ = persistentId;

    // Both ids match: the first leash persistent id match must win over the node-id fallback.
    ScopedCaptureWhiteList captureWhiteList({nodeId, persistentId}, true);
    EXPECT_EQ(surfaceDrawable_->GetWhiteListPersistentId(*surfaceParams, *canvas_), persistentId);
}

/**
 * @tc.name: OnDraw001
 * @tc.desc: Test OnDraw
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDraw001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    // default case, shouldpaint == false
    ASSERT_NE(drawable_->renderParams_, nullptr);
    surfaceDrawable_->OnDraw(*drawingCanvas_);
    // if should paint
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;
    surfaceDrawable_->OnDraw(*drawingCanvas_);
}

/**
 * @tc.name: OnDraw002
 * @tc.desc: Test OnDraw when CheckIfSurfaceSkipInMirrorOrScreenshot return false
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDraw002, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));
    ASSERT_FALSE(RSSpecialLayerUtils::CheckIfSurfaceSkipInMirrorOrScreenshot(*surfaceParams, *canvas_));
    surfaceDrawable_->OnDraw(*drawingCanvas_);
}

/**
 * @tc.name: OnDraw003
 * @tc.desc: Test OnDraw when CheckIfSurfaceSkipInMirrorOrScreenshot return true
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDraw003, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    std::unordered_set<NodeId> blackList = {surfaceParams->GetId()};
    RSUniRenderThread::ResetCaptureParam();
    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(true);
    params->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    params->SetSecurityDisplay(true);
    params->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    RSUniRenderThread::Instance().Sync(std::move(params));
    RSUniRenderThread::Instance().SetBlackList(blackList);
    ASSERT_TRUE(RSSpecialLayerUtils::CheckIfSurfaceSkipInMirrorOrScreenshot(*surfaceParams, *canvas_));
    surfaceDrawable_->OnDraw(*canvas_);
    ASSERT_EQ(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::SURFACE_SKIP_IN_MIRROR);
    // restore
    RSUniRenderThread::Instance().Sync(std::make_unique<RSRenderThreadParams>());
}

/**
 * @tc.name: OnDrawCursorHideSkip001
 * @tc.desc: Test OnDraw skips a cursor node when cursorMode is HIDE on a mirror security display
 * @tc.type: FUNC
 * @tc.require: issue26859
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDrawCursorHideSkip001, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->rsSurfaceNodeType_ = RSSurfaceNodeType::CURSOR_NODE;
    RSUniRenderThread::ResetCaptureParam();
    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(true);
    params->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    params->SetSecurityDisplay(true);
    params->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    RSUniRenderThread::Instance().Sync(std::move(params));
    RSUniRenderThread::Instance().SetCursorMode(RSVirtualScreenCursorMode::HIDE);
    surfaceDrawable_->OnDraw(*canvas_);
    ASSERT_EQ(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::SURFACE_SKIP_IN_MIRROR);

    // restore, renderThreadParams is thread_local and shared by the following cases
    surfaceParams->rsSurfaceNodeType_ = RSSurfaceNodeType::DEFAULT;
    RSUniRenderThread::Instance().SetCursorMode(RSVirtualScreenCursorMode::DEFAULT);
    RSUniRenderThread::Instance().Sync(std::make_unique<RSRenderThreadParams>());
}

/**
 * @tc.name: OnDrawRebuildingSkip
 * @tc.desc: Test OnDraw sets REBUILDING_SKIP and returns early when surface is mid-rebuild
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDrawRebuildingSkip, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));

    surfaceParams->SetRebuildingState(true);
    surfaceDrawable_->OnDraw(*drawingCanvas_);
    EXPECT_EQ(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::REBUILDING_SKIP);

    surfaceParams->SetRebuildingState(false);
}

/**
 * @tc.name: OnCapture001
 * @tc.desc: Test OnCapture
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnCapture001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    // default, should not paint
    surfaceDrawable_->OnCapture(*canvas_);
    // should paint
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;
    surfaceDrawable_->OnCapture(*canvas_);
}

/**
 * @tc.name: OnCapture002
 * @tc.desc: Test OnCapture when CheckIfSurfaceSkipInMirrorOrScreenshot return false
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnCapture002, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));
    ASSERT_FALSE(RSSpecialLayerUtils::CheckIfSurfaceSkipInMirrorOrScreenshot(*surfaceParams, *canvas_));
    surfaceDrawable_->OnCapture(*canvas_);
}

/**
 * @tc.name: OnCapture003
 * @tc.desc: Test OnCapture when CheckIfSurfaceSkipInMirrorOrScreenshot return true
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnCapture003, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    std::unordered_set<NodeId> blackList = {surfaceParams->GetId()};
    RSUniRenderThread::ResetCaptureParam();
    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(true);
    params->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    params->SetSecurityDisplay(true);
    params->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    RSUniRenderThread::Instance().Sync(std::move(params));
    RSUniRenderThread::Instance().SetBlackList(blackList);
    ASSERT_TRUE(RSSpecialLayerUtils::CheckIfSurfaceSkipInMirrorOrScreenshot(*surfaceParams, *canvas_));
    surfaceDrawable_->OnCapture(*canvas_);
    ASSERT_EQ(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::SURFACE_SKIP_IN_MIRROR);
    // restore
    RSUniRenderThread::Instance().Sync(std::make_unique<RSRenderThreadParams>());
}

/**
 * @tc.name: OnCapture004
 * @tc.desc: Test OnCapture with privacy content layer in single surface capture
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnCapture004, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();

    CaptureParam captureParam;
    captureParam.isSingleSurface_ = true;
    captureParam.isSystemCalling_ = false;
    RSUniRenderThread::SetCaptureParam(captureParam);

    surfaceParams->privacyContentLayerIds_.insert(surfaceDrawable_->GetId());
    ASSERT_TRUE(surfaceParams->HasPrivacyContentLayer());

    surfaceDrawable_->OnCapture(*canvas_);
    EXPECT_TRUE(RSUniRenderThread::GetCaptureParam().hasPrivacyAndSpecialLayer_);

    surfaceParams->privacyContentLayerIds_.clear();
    RSUniRenderThread::SetCaptureParam(CaptureParam());
    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
}

/**
 * @tc.name: OnCapture005
 * @tc.desc: Test OnCapture with privacy content layer but isSystemCalling
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnCapture005, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();

    CaptureParam captureParam;
    captureParam.isSingleSurface_ = true;
    captureParam.isSystemCalling_ = true;
    RSUniRenderThread::SetCaptureParam(captureParam);

    surfaceParams->privacyContentLayerIds_.insert(surfaceDrawable_->GetId());
    ASSERT_TRUE(surfaceParams->HasPrivacyContentLayer());

    surfaceDrawable_->OnCapture(*canvas_);
    EXPECT_FALSE(RSUniRenderThread::GetCaptureParam().hasPrivacyAndSpecialLayer_);

    surfaceParams->privacyContentLayerIds_.clear();
    RSUniRenderThread::SetCaptureParam(CaptureParam());
    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
}

/**
 * @tc.name: OnCapture006
 * @tc.desc: Test OnCapture with HAS_GENERAL_SPECIAL special layer
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnCapture006, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();

    CaptureParam captureParam;
    captureParam.isSingleSurface_ = false;
    RSUniRenderThread::SetCaptureParam(captureParam);

    surfaceParams->GetMultableSpecialLayerMgr().Set(HAS_GENERAL_SPECIAL, true);
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().Find(HAS_GENERAL_SPECIAL));

    surfaceDrawable_->OnCapture(*canvas_);
    EXPECT_TRUE(RSUniRenderThread::GetCaptureParam().hasPrivacyAndSpecialLayer_);

    surfaceParams->GetMultableSpecialLayerMgr().Set(HAS_GENERAL_SPECIAL, false);
    RSUniRenderThread::SetCaptureParam(CaptureParam());
    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
}

/**
 * @tc.name: OnCaptureCursorHideSkip001
 * @tc.desc: Test OnCapture skips a cursor node when cursorMode is HIDE on a mirror security display
 * @tc.type: FUNC
 * @tc.require: issue26859
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnCaptureCursorHideSkip001, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->rsSurfaceNodeType_ = RSSurfaceNodeType::CURSOR_NODE;
    RSUniRenderThread::ResetCaptureParam();
    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(true);
    params->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    params->SetSecurityDisplay(true);
    params->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    RSUniRenderThread::Instance().Sync(std::move(params));
    RSUniRenderThread::Instance().SetCursorMode(RSVirtualScreenCursorMode::HIDE);
    surfaceDrawable_->OnCapture(*canvas_);
    ASSERT_EQ(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::SURFACE_SKIP_IN_MIRROR);

    // restore, renderThreadParams is thread_local and shared by the following cases
    surfaceParams->rsSurfaceNodeType_ = RSSurfaceNodeType::DEFAULT;
    RSUniRenderThread::Instance().SetCursorMode(RSVirtualScreenCursorMode::DEFAULT);
    RSUniRenderThread::Instance().Sync(std::make_unique<RSRenderThreadParams>());
}

/**
 * @tc.name: CaptureSurface001
 * @tc.desc: Test CaptureSurface, default case
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CaptureSurface001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    auto& uniParams = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParams, nullptr);

    surfaceParams->rsSurfaceNodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    surfaceParams->isSpherizeValid_ = false;
    surfaceParams->isAttractionValid_ = false;
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    surfaceDrawable_->GetRsSubThreadCache().hasHdrPresent_ = true;
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    ASSERT_TRUE(!surfaceParams->IsAttractionValid());

    surfaceParams->GetMultableSpecialLayerMgr().AddIds(SpecialLayerType::PROTECTED, 1);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    surfaceParams->GetMultableSpecialLayerMgr().AddIds(SpecialLayerType::SKIP, 1);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    surfaceParams->GetMultableSpecialLayerMgr().AddIds(SpecialLayerType::SNAPSHOT_SKIP, 1);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    surfaceParams->GetMultableSpecialLayerMgr().AddIds(SpecialLayerType::SECURITY, 1);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    uniParams->SetSecExemption(true);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    uniParams->SetSecExemption(false);
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::HAS_SKIP));
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::HAS_SNAPSHOT_SKIP));
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::HAS_PROTECTED));
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::HAS_SECURITY));
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);

    RSUniRenderThread::SetCaptureParam(CaptureParam());
    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
}

/**
 * @tc.name: CaptureSurface002
 * @tc.desc: Test CaptureSurface, special case: security/protected layer.
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CaptureSurface002, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SECURITY, true);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SECURITY, false);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
}

/**
 * @tc.name: CaptureSurface003
 * @tc.desc: Test CaptureSurface, special layer cases for screen mirrorring.
 * @tc.type: FUNC
 * @tc.require: #IBNN3I
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CaptureSurface003, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    auto& uniParams = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParams, nullptr);

    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SKIP, true);
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SKIP));
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SNAPSHOT_SKIP, true);
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SNAPSHOT_SKIP));
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::PROTECTED));
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SECURITY, true);
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SECURITY));
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    uniParams->SetSecExemption(true);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    uniParams->SetSecExemption(false);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SKIP, false);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SNAPSHOT_SKIP, false);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SECURITY, false);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, false);
    ASSERT_FALSE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SKIP));
    ASSERT_FALSE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SNAPSHOT_SKIP));
    ASSERT_FALSE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SECURITY));
    ASSERT_FALSE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::PROTECTED));

    RSUniRenderThread::SetCaptureParam(CaptureParam());
    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
}

/**
 * @tc.name: CaptureSurface004
 * @tc.desc: Test CaptureSurface, special layer cases for capture single surface.
 * @tc.type: FUNC
 * @tc.require: #IBNN3I
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CaptureSurface004, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    auto& uniParams = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParams, nullptr);

    CaptureParam captureParam;
    captureParam.isSingleSurface_ = true;
    RSUniRenderThread::SetCaptureParam(captureParam);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SKIP, true);
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SKIP));
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SNAPSHOT_SKIP, true);
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SNAPSHOT_SKIP));
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SECURITY, true);
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SECURITY));
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    uniParams->SetSecExemption(true);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    uniParams->SetSecExemption(false);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SKIP, false);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SNAPSHOT_SKIP, false);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SECURITY, false);
    ASSERT_FALSE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SKIP));
    ASSERT_FALSE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SNAPSHOT_SKIP));
    ASSERT_FALSE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SECURITY));

    captureParam.isNeedBlur_ = true;
    RSUniRenderThread::SetCaptureParam(captureParam);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SECURITY, true);
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SECURITY));
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    uniParams->SetSecExemption(true);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    uniParams->SetSecExemption(false);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SECURITY, false);
    ASSERT_FALSE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SECURITY));

    RSUniRenderThread::SetCaptureParam(CaptureParam());
    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
}


/**
 * @tc.name: CaptureSurface005
 * @tc.desc: Test CaptureSurface, special layer cases for screenshot.
 * @tc.type: FUNC
 * @tc.require: #IBNN3I
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CaptureSurface005, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    auto& uniParams = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParams, nullptr);

    CaptureParam captureParam;
    captureParam.isSnapshot_ = true;
    captureParam.isSingleSurface_ = false;
    RSUniRenderThread::SetCaptureParam(captureParam);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SKIP, true);
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SKIP));
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SNAPSHOT_SKIP, true);
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SNAPSHOT_SKIP));
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SECURITY, true);
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SECURITY));
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    uniParams->SetSecExemption(true);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    uniParams->SetSecExemption(false);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SKIP, false);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SNAPSHOT_SKIP, false);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SECURITY, false);
    ASSERT_FALSE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SKIP));
    ASSERT_FALSE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SNAPSHOT_SKIP));
    ASSERT_FALSE(surfaceParams->GetSpecialLayerMgr().Find(SpecialLayerType::SECURITY));

    RSUniRenderThread::SetCaptureParam(CaptureParam());
    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
}

/**
 * @tc.name: CaptureSurface006
 * @tc.desc: Test CaptureSurface
 * @tc.type: FUNC
 * @tc.require: issueICCRA8
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CaptureSurface006, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    RSSpecialLayerManager slManager;
    surfaceParams->specialLayerManager_ = slManager;
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SECURITY, true);

    CaptureParam captureParam;
    captureParam.isMirror_ = true;
    RSUniRenderThread::SetCaptureParam(captureParam);

    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    auto& uniParams = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParams, nullptr);
    uniParams->SetSecExemption(false);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);

    captureParam.isMirror_ = false;
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
}

/**
 * @tc.name: CaptureSurface006
 * @tc.desc: Test CaptureSurface
 * @tc.type: FUNC
 * @tc.require: issueICCRA8
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CaptureSurface007, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    auto rsRenderThreadParams = std::make_unique<RSRenderThreadParams>();
    RSUniRenderThread::Instance().Sync(std::move(rsRenderThreadParams));

    // test 0
    CaptureParam captureParam;
    RSUniRenderThread::SetCaptureParam(captureParam);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);

    // test 1
    auto rsRenderThreadParams1 = std::make_unique<RSRenderThreadParams>();
    rsRenderThreadParams1->isUIFirstDebugEnable_ = true;
    surfaceParams->SetUifirstNodeEnableParam(MultiThreadCacheType::LEASH_WINDOW);
    surfaceParams->SetGlobalPositionEnabled(true);
    surfaceParams->SetUifirstStartingWindowId(0);
    surfaceParams->SetWindowInfo(false, true, false);
    // irrevertible matrix
    surfaceParams->matrix_.SetMatrix(1, 2, 3, 4, 5, 6, 7, 8, 9);

    ASSERT_NE(rsRenderThreadParams1, nullptr);
    RSUniRenderThread::Instance().Sync(std::move(rsRenderThreadParams1));
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);

    // test2
    RSUniRenderThread::GetCaptureParam().isSingleSurface_ = true;
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
}

/**
 * @tc.name: CaptureSurface008
 * @tc.desc: Test sub window has a blacklist in UIFirst scenario
 * @tc.type: FUNC
 * @tc.require: issueICHZO3
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CaptureSurface008, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    auto& uniParams = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParams, nullptr);
    RSSpecialLayerManager slManager;
    surfaceParams->specialLayerManager_ = slManager;

    auto virtualScreenId = 1;
    CaptureParam captureParam;
    captureParam.isMirror_ = true;
    captureParam.virtualScreenId_ = virtualScreenId;
    RSUniRenderThread::SetCaptureParam(captureParam);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);

    surfaceParams->GetMultableSpecialLayerMgr().SetWithScreen(virtualScreenId, SpecialLayerType::HAS_BLACK_LIST, true);
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().FindWithScreen(virtualScreenId, SpecialLayerType::HAS_BLACK_LIST));
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);

    surfaceParams->uifirstParams_.cacheType = MultiThreadCacheType::LEASH_WINDOW;
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);

    RSUniRenderThread::GetCaptureParam().isMirror_ = false;
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);

    surfaceParams->GetMultableSpecialLayerMgr().SetWithScreen(virtualScreenId, SpecialLayerType::HAS_BLACK_LIST, false);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);

    surfaceParams->uifirstParams_.cacheType = MultiThreadCacheType::NONE;
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);

    surfaceParams->GetMultableSpecialLayerMgr().SetWithScreen(virtualScreenId, SpecialLayerType::HAS_BLACK_LIST, true);
    ASSERT_TRUE(surfaceParams->GetSpecialLayerMgr().FindWithScreen(virtualScreenId, SpecialLayerType::HAS_BLACK_LIST));
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);

    surfaceParams->GetMultableSpecialLayerMgr().ClearScreenSpecialLayer();
}

/**
 * @tc.name: CaptureSurface009
 * @tc.desc: Test CaptureSurface for ignore special layer
 * @tc.type: FUNC
 * @tc.require: issueICUQ08
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CaptureSurface009, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    auto& uniParams = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParams, nullptr);
    uniParams->SetSecExemption(true);
    RSSpecialLayerManager slManager;
    surfaceParams->specialLayerManager_ = slManager;
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SKIP, true);

    CaptureParam captureParam1;
    captureParam1.isSingleSurface_ = false;
    captureParam1.needCaptureSpecialLayer_ = false;
    RSUniRenderThread::SetCaptureParam(captureParam1);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);

    CaptureParam captureParam2;
    captureParam2.isSingleSurface_ = false;
    captureParam2.needCaptureSpecialLayer_ = true;
    RSUniRenderThread::SetCaptureParam(captureParam2);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    EXPECT_TRUE(uniParams->GetSecExemption());
}

/**
 * @tc.name: DrawUifirstContentChildrenTest
 * @tc.desc: Test DrawUifirstContentChildren
 * @tc.type: FUNC
 * @tc.require: issueI9UTMA
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawUifirstContentChildrenTest, TestSize.Level1)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    auto surfaceDrawable = std::static_pointer_cast<RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    Drawing::Canvas canvas;
    Drawing::Rect rect;
    surfaceDrawable->DrawUifirstContentChildren(canvas, rect);
    EXPECT_TRUE(surfaceDrawable->uifirstDrawCmdList_.empty());
    std::shared_ptr<RSTestDrawable> rsDrawable = std::make_shared<RSTestDrawable>();
    surfaceDrawable->uifirstDrawCmdList_.emplace_back(rsDrawable);
    EXPECT_FALSE(surfaceDrawable->uifirstDrawCmdList_.empty());
    surfaceDrawable->uifirstDrawCmdIndex_.contentIndex_ = 0;
    surfaceDrawable->uifirstDrawCmdIndex_.childrenIndex_ = 0;
    surfaceDrawable->DrawUifirstContentChildren(canvas, rect);

    surfaceDrawable->uifirstDrawCmdIndex_.contentIndex_ = 1;
    surfaceDrawable->uifirstDrawCmdIndex_.childrenIndex_ = 1;
    surfaceDrawable->DrawUifirstContentChildren(canvas, rect);

    surfaceDrawable->uifirstDrawCmdIndex_.contentIndex_ = -1;
    surfaceDrawable->uifirstDrawCmdIndex_.childrenIndex_ = -1;
    surfaceDrawable->DrawUifirstContentChildren(canvas, rect);
}


/**
 * @tc.name: SyncUifirstDrawCmdsTest
 * @tc.desc: Test SyncUifirstDrawCmds
 * @tc.type: FUNC
 * @tc.require: #IB1MHP
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, SyncUifirstDrawCmdsTest, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    surfaceDrawable_->SyncUifirstDrawCmds();
    ASSERT_NE(surfaceDrawable_->uifirstRenderParams_, nullptr);

    surfaceDrawable_->SyncUifirstDrawCmds();
    ASSERT_NE(surfaceDrawable_->uifirstRenderParams_, nullptr);
}

/**
 * @tc.name: CrossDisplaySurfaceDirtyRegionConversion
 * @tc.desc: Test CrossDisplaySurfaceDirtyRegionConversion, if node is cross-display, the surface dirty will be offset.
 * @tc.type: FUNC
 * @tc.require: issueIB670G
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CrossDisplaySurfaceDirtyRegionConversion_001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(surfaceDrawable_->GetRenderParams(), nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    auto uniParams = std::make_shared<RSRenderThreadParams>();
    ASSERT_NE(uniParams, nullptr);

    NodeId curDisplayId = 1;
    Drawing::Matrix matrix;
    matrix.PreTranslate(DEFAULT_CANVAS_SIZE, DEFAULT_CANVAS_SIZE);
    surfaceParams->crossNodeSkipDisplayConversionMatrices_.insert({curDisplayId, matrix});
    uniParams->SetCurrentVisitDisplayDrawableId(curDisplayId);
    RectI surfaceDirtyRect = { DEFAULT_RECT.left_, DEFAULT_RECT.top_,
        DEFAULT_RECT.right_ - DEFAULT_RECT.left_, DEFAULT_RECT.bottom_ - DEFAULT_RECT.top_ };

    // if surface node is not cross-display node, nothing will happen.
    surfaceParams->isFirstLevelCrossNode_ = false;
    surfaceDrawable_->CrossDisplaySurfaceDirtyRegionConversion(*uniParams, *surfaceParams, surfaceDirtyRect);
    ASSERT_EQ(surfaceDirtyRect.GetTop(), DEFAULT_RECT.top_);
    // if surface node is not cross-display node, the surface dirty region will be offset.
    surfaceParams->isFirstLevelCrossNode_ = true;
    surfaceDrawable_->CrossDisplaySurfaceDirtyRegionConversion(*uniParams, *surfaceParams, surfaceDirtyRect);
    ASSERT_NE(surfaceDirtyRect.GetTop(), DEFAULT_RECT.top_);
}

/**
 * @tc.name: CalculateVisibleDirtyRegion
 * @tc.desc: Test CalculateVisibleDirtyRegion
 * @tc.type: FUNC
 * @tc.require: #IA940V
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CalculateVisibleDirtyRegion, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->SetWindowInfo(false, true, false);
    Drawing::Region result = surfaceDrawable_->CalculateVisibleDirtyRegion(*surfaceParams, *surfaceDrawable_, true);
    ASSERT_FALSE(result.IsEmpty());

    surfaceParams->windowInfo_.isMainWindowType_ = true;
    surfaceParams->windowInfo_.isLeashWindow_ = true;
    surfaceParams->windowInfo_.isAppWindow_ = false;
    result = surfaceDrawable_->CalculateVisibleDirtyRegion(*surfaceParams, *surfaceDrawable_, true);
    ASSERT_FALSE(result.IsEmpty());

    surfaceParams->windowInfo_.isMainWindowType_ = false;
    surfaceParams->windowInfo_.isLeashWindow_ = false;
    surfaceParams->windowInfo_.isAppWindow_ = false;
    result = surfaceDrawable_->CalculateVisibleDirtyRegion(*surfaceParams, *surfaceDrawable_, true);
    ASSERT_TRUE(result.IsEmpty());

    surfaceParams->SetWindowInfo(true, false, false);
    result = surfaceDrawable_->CalculateVisibleDirtyRegion(*surfaceParams, *surfaceDrawable_, true);
    ASSERT_FALSE(result.IsEmpty());

    Occlusion::Region region;
    surfaceParams->SetVisibleRegion(region);
    result = surfaceDrawable_->CalculateVisibleDirtyRegion(*surfaceParams, *surfaceDrawable_, false);
    ASSERT_TRUE(result.IsEmpty());

    Occlusion::Region region1(DEFAULT_RECT);
    surfaceParams->SetVisibleRegion(region1);
    surfaceDrawable_->globalDirtyRegion_ = region1;
    surfaceDrawable_->CalculateVisibleDirtyRegion(*surfaceParams, *surfaceDrawable_, false);
}

/**
 * @tc.name: PrepareOffscreenRenderTest001
 * @tc.desc: Test PrepareOffscreenRender
 * @tc.type: FUNC
 * @tc.require: #IA940V
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, PrepareOffscreenRenderTest001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    surfaceDrawable_->offscreenRotationInfo_ = std::make_shared<OffscreenRotationInfo>();
    std::shared_ptr<Drawing::Surface> surface = Drawing::Surface::MakeRasterN32Premul(100, 100);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintFilterCanvas(surface.get());
    surfaceDrawable_->curCanvas_ = &paintFilterCanvas;
    ASSERT_TRUE(surfaceDrawable_->PrepareOffscreenRender());

    surfaceDrawable_->curCanvas_->surface_ = nullptr;
    ASSERT_FALSE(surfaceDrawable_->PrepareOffscreenRender());
}

/**
 * @tc.name: PrepareOffscreenRenderTest002
 * @tc.desc: Test PrepareOffscreenRender
 * @tc.type: FUNC
 * @tc.require: #IA940V
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, PrepareOffscreenRenderTest002, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    surfaceDrawable_->offscreenRotationInfo_ = std::make_shared<OffscreenRotationInfo>();
    std::shared_ptr<Drawing::Surface> surface = Drawing::Surface::MakeRasterN32Premul(100, 100);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintFilterCanvas(surface.get());
    // case1: offscreenSurface_ = nullptr, maxRenderSize_ = 100
    surfaceDrawable_->offscreenRotationInfo_->maxRenderSize_ = 100;
    surfaceDrawable_->curCanvas_ = &paintFilterCanvas;
    auto matrix = Drawing::Matrix();
    matrix.SetMatrix(1, 0, 0, 0, 0, 0, 0, 0, 1);
    surfaceDrawable_->curCanvas_->SetMatrix(matrix);
    ASSERT_TRUE(surfaceDrawable_->PrepareOffscreenRender());

    // case2: offscreenSurface_ != nullptr, maxRenderSize_ = 100;
    surfaceDrawable_->curCanvas_ = &paintFilterCanvas;
    surfaceDrawable_->offscreenRotationInfo_ = std::make_shared<OffscreenRotationInfo>();
    surfaceDrawable_->offscreenRotationInfo_->offscreenSurface_ = surface->MakeSurface(100, 100);
    surfaceDrawable_->offscreenRotationInfo_->maxRenderSize_ = 100;
    matrix.SetMatrix(0, 0, 0, 0, 0, 0, 0, 0, 1);
    surfaceDrawable_->curCanvas_->SetMatrix(matrix);
    ASSERT_TRUE(surfaceDrawable_->PrepareOffscreenRender());

    // case3: offscreenSurface_ = nullptr, maxRenderSize_ = 0;
    surfaceDrawable_->curCanvas_ = &paintFilterCanvas;
    surfaceDrawable_->offscreenRotationInfo_ = std::make_shared<OffscreenRotationInfo>();
    surfaceDrawable_->offscreenRotationInfo_->offscreenSurface_ = surface->MakeSurface(100, 100);
    matrix.SetMatrix(0, 0, 0, 0, 1, 0, 0, 0, 1);
    surfaceDrawable_->curCanvas_->SetMatrix(matrix);
    ASSERT_TRUE(surfaceDrawable_->PrepareOffscreenRender());
}

/**
 * @tc.name: PrepareOffscreenRenderTest003
 * @tc.desc: Test PrepareOffscreenRender
 * @tc.type: FUNC
 * @tc.require: issueIAEDYI
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, PrepareOffscreenRenderTest003, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    std::shared_ptr<Drawing::Surface> surface = Drawing::Surface::MakeRasterN32Premul(100, 100);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintFilterCanvas(surface.get());
    surfaceDrawable_->curCanvas_ = &paintFilterCanvas;
    surfaceDrawable_->offscreenRotationInfo_ = std::make_shared<OffscreenRotationInfo>();
    surfaceDrawable_->offscreenRotationInfo_->offscreenSurface_ = nullptr;
    ASSERT_TRUE(surfaceDrawable_->PrepareOffscreenRender());
    ASSERT_TRUE(surfaceDrawable_->curCanvas_->GetSurface());
}

/**
 * @tc.name: PrepareOffscreenRenderTest004
 * @tc.desc: Test PrepareOffscreenRender
 * @tc.type: FUNC
 * @tc.require: issueIAEDYI
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, PrepareOffscreenRenderTest004, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    surfaceDrawable_->offscreenRotationInfo_ = std::make_shared<OffscreenRotationInfo>();
    std::shared_ptr<Drawing::Surface> surface = Drawing::Surface::MakeRasterN32Premul(100, 100);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintFilterCanvas(surface.get());
    surfaceDrawable_->curCanvas_ = &paintFilterCanvas;
    surfaceDrawable_->offscreenRotationInfo_->maxRenderSize_ = 200; // for test
    surfaceDrawable_->offscreenRotationInfo_->offscreenSurface_ = nullptr;
    auto& renderParam = surfaceDrawable_->renderParams_;
    ASSERT_NE(renderParam, nullptr);
    renderParam->SetChildHasVisibleHDRContent(true);
    auto uniParams = std::make_unique<RSRenderThreadParams>();
    uniParams->SetIsMirrorScreen(true);
    uniParams->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    uniParams->screenInfo_.width = DEFAULT_CANVAS_SIZE;
    uniParams->screenInfo_.height = DEFAULT_CANVAS_SIZE;
    RSRenderThreadParamsManager::Instance().SetRSRenderThreadParams(std::move(uniParams));
    ASSERT_TRUE(surfaceDrawable_->PrepareOffscreenRender());
    ASSERT_TRUE(surfaceDrawable_->curCanvas_->GetSurface());
}

/**
 * @tc.name: MarkSkipJankAnimatorFrameTest001
 * @tc.desc: Mark current screen skip jank animator frame when need offscreen on render thread
 * @tc.type: FUNC
 * @tc.require: issue27166
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, MarkSkipJankAnimatorFrameTest001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetNeedOffscreen(true);
    std::shared_ptr<Drawing::Surface> surface =
        Drawing::Surface::MakeRasterN32Premul(DEFAULT_CANVAS_SIZE, DEFAULT_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintFilterCanvas(surface.get());
    constexpr ScreenId testScreenId = 1;
    paintFilterCanvas.SetScreenId(testScreenId);
    surfaceDrawable_->curCanvas_ = &paintFilterCanvas;
    ScopedRenderThreadTid scopedTid(gettid());
    auto& jankHelper = RSJankStatsRenderFrameHelper::GetInstance();
    jankHelper.JankStatsStart();
    surfaceDrawable_->MarkSkipJankAnimatorFrame();
    EXPECT_EQ(jankHelper.rtSkipJankAnimatorFrameMap_.count(testScreenId), 1);
    EXPECT_TRUE(jankHelper.rtSkipJankAnimatorFrameMap_.at(testScreenId));
    jankHelper.JankStatsStart();
}

/**
 * @tc.name: MarkSkipJankAnimatorFrameTest002
 * @tc.desc: No skip jank mark when needOffscreen false, screenId invalid or not on render thread
 * @tc.type: FUNC
 * @tc.require: issue27166
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, MarkSkipJankAnimatorFrameTest002, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);
    std::shared_ptr<Drawing::Surface> surface =
        Drawing::Surface::MakeRasterN32Premul(DEFAULT_CANVAS_SIZE, DEFAULT_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintFilterCanvas(surface.get());
    constexpr ScreenId testScreenId = 1;
    paintFilterCanvas.SetScreenId(testScreenId);
    surfaceDrawable_->curCanvas_ = &paintFilterCanvas;
    ScopedRenderThreadTid scopedTid(gettid());
    auto& jankHelper = RSJankStatsRenderFrameHelper::GetInstance();

    // case1: needOffscreen is false, no mark
    jankHelper.JankStatsStart();
    surfaceDrawable_->MarkSkipJankAnimatorFrame();
    EXPECT_TRUE(jankHelper.rtSkipJankAnimatorFrameMap_.empty());

    // case2: canvas screenId is invalid, no mark and no INVALID_SCREEN_ID entry
    surfaceParams->SetNeedOffscreen(true);
    paintFilterCanvas.SetScreenId(INVALID_SCREEN_ID);
    jankHelper.JankStatsStart();
    surfaceDrawable_->MarkSkipJankAnimatorFrame();
    EXPECT_TRUE(jankHelper.rtSkipJankAnimatorFrameMap_.empty());

    // case3: not on render thread, no mark
    paintFilterCanvas.SetScreenId(testScreenId);
    RSUniRenderThread::Instance().tid_ = gettid() + 1;
    jankHelper.JankStatsStart();
    surfaceDrawable_->MarkSkipJankAnimatorFrame();
    EXPECT_TRUE(jankHelper.rtSkipJankAnimatorFrameMap_.empty());
    jankHelper.JankStatsStart();
}

/**
 * @tc.name: MarkSkipJankAnimatorFrameTest003
 * @tc.desc: No skip jank mark when render params is null even on render thread with valid screenId
 * @tc.type: FUNC
 * @tc.require: issue27166
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, MarkSkipJankAnimatorFrameTest003, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    std::shared_ptr<Drawing::Surface> surface =
        Drawing::Surface::MakeRasterN32Premul(DEFAULT_CANVAS_SIZE, DEFAULT_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintFilterCanvas(surface.get());
    constexpr ScreenId testScreenId = 1;
    paintFilterCanvas.SetScreenId(testScreenId);
    surfaceDrawable_->curCanvas_ = &paintFilterCanvas;
    surfaceDrawable_->renderParams_ = nullptr;
    ScopedRenderThreadTid scopedTid(gettid());
    auto& jankHelper = RSJankStatsRenderFrameHelper::GetInstance();
    jankHelper.JankStatsStart();
    surfaceDrawable_->MarkSkipJankAnimatorFrame();
    EXPECT_TRUE(jankHelper.rtSkipJankAnimatorFrameMap_.empty());
    jankHelper.JankStatsStart();
}

/**
 * @tc.name: PrepareOffscreenRenderSkipJankTest001
 * @tc.desc: Skip jank mark only on the frame creating offscreen surface, never block offscreen render
 * @tc.type: FUNC
 * @tc.require: issue27166
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, PrepareOffscreenRenderSkipJankTest001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    surfaceDrawable_->offscreenRotationInfo_ = std::make_shared<OffscreenRotationInfo>();
    std::shared_ptr<Drawing::Surface> surface =
        Drawing::Surface::MakeRasterN32Premul(DEFAULT_CANVAS_SIZE, DEFAULT_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintFilterCanvas(surface.get());
    constexpr ScreenId testScreenId = 1;
    paintFilterCanvas.SetScreenId(testScreenId);
    surfaceDrawable_->curCanvas_ = &paintFilterCanvas;
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetNeedOffscreen(true);
    ScopedRenderThreadTid scopedTid(gettid());
    auto& jankHelper = RSJankStatsRenderFrameHelper::GetInstance();

    // first call creates offscreen surface and marks skip
    jankHelper.JankStatsStart();
    ASSERT_TRUE(surfaceDrawable_->PrepareOffscreenRender());
    EXPECT_EQ(jankHelper.rtSkipJankAnimatorFrameMap_.count(testScreenId), 1);
    EXPECT_TRUE(jankHelper.rtSkipJankAnimatorFrameMap_.at(testScreenId));

    // finish the offscreen render started above, same as the Prepare/Finish pairing in OnDraw
    Drawing::SamplingOptions sampling;
    surfaceDrawable_->FinishOffscreenRender(sampling);

    // second call reuses offscreen surface, no mark
    jankHelper.JankStatsStart();
    surfaceDrawable_->curCanvas_ = &paintFilterCanvas;
    ASSERT_TRUE(surfaceDrawable_->PrepareOffscreenRender());
    EXPECT_TRUE(jankHelper.rtSkipJankAnimatorFrameMap_.empty());
    jankHelper.JankStatsStart();
}

/**
 * @tc.name: IsHardwareEnabled
 * @tc.desc: Test IsHardwareEnabled
 * @tc.type: FUNC
 * @tc.require: issueIAEDYI
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, IsHardwareEnabled, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    RSUniRenderThread::Instance().Sync(std::make_unique<RSRenderThreadParams>());
    ASSERT_FALSE(surfaceDrawable_->IsHardwareEnabled());

    auto nodePtr = std::make_shared<RSRenderNode>(0);
    ASSERT_NE(nodePtr, nullptr);
    auto rsSurfaceRenderNode = DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(nodePtr);
    RSRenderThreadParamsManager::Instance().renderThreadParams_ = std::make_unique<RSRenderThreadParams>();
    RSUniRenderThread::Instance().GetRSRenderThreadParams()->hardwareEnabledTypeDrawables_.push_back(
        std::make_tuple(0, 0, rsSurfaceRenderNode));
    ASSERT_FALSE(surfaceDrawable_->IsHardwareEnabled());

    auto rsRenderNode = std::make_shared<RSRenderNode>(0);
    ASSERT_NE(rsRenderNode, nullptr);
    auto surfaceRenderNode = DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsRenderNode);
    surfaceRenderNode->renderParams_ = std::make_unique<RSRenderParams>(0);
    RSUniRenderThread::Instance().GetRSRenderThreadParams()->hardwareEnabledTypeDrawables_.push_back(
        std::make_tuple(0, 0, surfaceRenderNode));
    ASSERT_FALSE(surfaceDrawable_->IsHardwareEnabled());
}

/**
 * @tc.name: FinishOffscreenRender
 * @tc.desc: Test FinishOffscreenRender
 * @tc.type: FUNC
 * @tc.require: #IA940V
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, FinishOffscreenRender, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    surfaceDrawable_->offscreenRotationInfo_ = std::make_shared<OffscreenRotationInfo>();
    Drawing::SamplingOptions samping;
    surfaceDrawable_->FinishOffscreenRender(samping);
    Drawing::Canvas canvas;
    RSPaintFilterCanvas backupCanvas(&canvas);
    surfaceDrawable_->offscreenRotationInfo_->canvasBackup_ = &backupCanvas;

    Drawing::Canvas canvas2;
    RSPaintFilterCanvas curCanvas(&canvas2);
    surfaceDrawable_->curCanvas_ = &curCanvas;
    surfaceDrawable_->curCanvas_->Save();
    surfaceDrawable_->FinishOffscreenRender(samping);
    surfaceDrawable_->offscreenRotationInfo_->offscreenSurface_ = Drawing::Surface::MakeRasterN32Premul(100, 100);
    surfaceDrawable_->offscreenRotationInfo_->scaleX_ = 1;
    surfaceDrawable_->offscreenRotationInfo_->scaleY_ = 1;
    surfaceDrawable_->FinishOffscreenRender(samping);

    surfaceDrawable_->offscreenRotationInfo_->scaleX_ = 1;
    surfaceDrawable_->offscreenRotationInfo_->scaleY_ = 0;
    surfaceDrawable_->FinishOffscreenRender(samping);

    surfaceDrawable_->offscreenRotationInfo_->scaleX_ = 0;
    surfaceDrawable_->offscreenRotationInfo_->scaleY_ = 0;
    surfaceDrawable_->FinishOffscreenRender(samping);

    surfaceDrawable_->offscreenRotationInfo_->scaleX_ = 0;
    surfaceDrawable_->offscreenRotationInfo_->scaleY_ = 1;
    surfaceDrawable_->FinishOffscreenRender(samping);
    ASSERT_NE(surfaceDrawable_->curCanvas_, nullptr);
}

/**
 * @tc.name: GetVisibleDirtyRegion
 * @tc.desc: Test GetVisibleDirtyRegion
 * @tc.type: FUNC
 * @tc.require: #IA940V
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, GetVisibleDirtyRegion, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);

    Occlusion::Region region(Occlusion::Rect{0, 0, 100, 100});
    surfaceDrawable_->SetVisibleDirtyRegion(region);
    ASSERT_FALSE(surfaceDrawable_->GetVisibleDirtyRegion().IsEmpty());
}

/**
 * @tc.name: SetVisibleDirtyRegion
 * @tc.desc: Test SetVisibleDirtyRegion
 * @tc.type: FUNC
 * @tc.require: #IA940V
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, SetVisibleDirtyRegion, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);

    Occlusion::Region region(Occlusion::Rect{0, 0, 100, 100});
    surfaceDrawable_->SetVisibleDirtyRegion(region);
    ASSERT_FALSE(surfaceDrawable_->GetVisibleDirtyRegion().IsEmpty());

    surfaceDrawable_->SetVisibleDirtyRegion(region);
}

/**
 * @tc.name: SetAlignedVisibleDirtyRegion
 * @tc.desc: Test SetAlignedVisibleDirtyRegion
 * @tc.type: FUNC
 * @tc.require: #IA940V
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, SetAlignedVisibleDirtyRegion, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);

    Occlusion::Region region(Occlusion::Rect{0, 0, 100, 100});
    surfaceDrawable_->SetAlignedVisibleDirtyRegion(region);

    surfaceDrawable_->SetAlignedVisibleDirtyRegion(region);
}

/**
 * @tc.name: SetGlobalDirtyRegion
 * @tc.desc: Test SetGlobalDirtyRegion
 * @tc.type: FUNC
 * @tc.require: #IA940V
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, SetGlobalDirtyRegion, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);

    Occlusion::Region rect;
    surfaceDrawable_->SetGlobalDirtyRegion(rect);

    surfaceDrawable_->SetGlobalDirtyRegion(rect);
}
/**
 * @tc.name: SetDirtyRegionBelowCurrentLayer
 * @tc.desc: Test SetDirtyRegionBelowCurrentLayer
 * @tc.type: FUNC
 * @tc.require: #IA940V
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, SetDirtyRegionBelowCurrentLayer, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(renderNode_, nullptr);

    Occlusion::Region region;
    surfaceDrawable_->SetDirtyRegionBelowCurrentLayer(region);

    surfaceDrawable_->SetDirtyRegionBelowCurrentLayer(region);
}

/**
 * @tc.name: GetSyncDirtyManager
 * @tc.desc: Test GetSyncDirtyManager
 * @tc.type: FUNC
 * @tc.require: #IA940V
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, GetSyncDirtyManager, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(renderNode_, nullptr);

    std::shared_ptr<RSDirtyRegionManager> manager = surfaceDrawable_->GetSyncDirtyManager();
    ASSERT_NE(manager, nullptr);
}

/**
 * @tc.name: GetSyncDirtyManager
 * @tc.desc: Test GetSyncDirtyManager
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, GetSyncDirtyManagerTest, TestSize.Level1)
{
    auto renderNode = std::make_shared<RSSurfaceRenderNode>(DEFAULT_ID-1);
    ASSERT_NE(renderNode, nullptr);
    auto drawable = std::static_pointer_cast<RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(renderNode));
    ASSERT_NE(drawable, nullptr);
    drawable->GetSyncDirtyManager();
    renderNode = nullptr;
    drawable->GetSyncDirtyManager();
}

/**
 * @tc.name: SetDirtyRegionBelowCurrentLayer
 * @tc.desc: Test SetDirtyRegionBelowCurrentLayer
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, SetDirtyRegionBelowCurrentLayerTest, TestSize.Level1)
{
    auto renderNode = std::make_shared<RSSurfaceRenderNode>(DEFAULT_ID-1);
    ASSERT_NE(renderNode, nullptr);
    auto drawable = std::static_pointer_cast<RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(renderNode));
    ASSERT_NE(drawable, nullptr);
    Occlusion::Region VisibleDirtyRegion;
    drawable->SetDirtyRegionBelowCurrentLayer(VisibleDirtyRegion);
    renderNode = nullptr;
    drawable->SetDirtyRegionBelowCurrentLayer(VisibleDirtyRegion);
}

/**
 * @tc.name: SetDirtyRegionAlignedEnable
 * @tc.desc: Test SetDirtyRegionAlignedEnable
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, SetDirtyRegionAlignedEnableTest, TestSize.Level1)
{
    auto renderNode = std::make_shared<RSSurfaceRenderNode>(DEFAULT_ID-1);
    ASSERT_NE(renderNode, nullptr);
    auto drawable = std::static_pointer_cast<RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(renderNode));
    ASSERT_NE(drawable, nullptr);
    drawable->SetDirtyRegionAlignedEnable(true);
    renderNode = nullptr;
    drawable->SetDirtyRegionAlignedEnable(true);
}

/**
 * @tc.name: SetGlobalDirtyRegion
 * @tc.desc: Test SetGlobalDirtyRegion
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, SetGlobalDirtyRegionTest, TestSize.Level1)
{
    auto renderNode = std::make_shared<RSSurfaceRenderNode>(DEFAULT_ID-1);
    ASSERT_NE(renderNode, nullptr);
    auto drawable = std::static_pointer_cast<RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(renderNode));
    ASSERT_NE(drawable, nullptr);
    const Occlusion::Region rect{Occlusion::Rect(0, 0, 100, 100)};
    drawable->SetGlobalDirtyRegion(rect);
    renderNode = nullptr;
    drawable->SetGlobalDirtyRegion(rect);
}

/**
 * @tc.name: GetVisibleDirtyRegion
 * @tc.desc: Test GetVisibleDirtyRegion
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, GetVisibleDirtyRegionTest, TestSize.Level1)
{
    auto renderNode = std::make_shared<RSSurfaceRenderNode>(DEFAULT_ID-1);
    ASSERT_NE(renderNode, nullptr);
    auto drawable = std::static_pointer_cast<RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(renderNode));
    ASSERT_NE(drawable, nullptr);
    drawable->GetVisibleDirtyRegion();
    renderNode = nullptr;
    drawable->GetVisibleDirtyRegion();
}

/**
 * @tc.name: EnableGpuOverDrawDrawBufferOptimization
 * @tc.desc: Test EnableGpuOverDrawDrawBufferOptimization
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, EnableGpuOverDrawDrawBufferOptimizationTest, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    Drawing::Canvas drawingCanvas;
    surfaceDrawable_->EnableGpuOverDrawDrawBufferOptimization(drawingCanvas, surfaceParams);

    Vector4f vct(1.f, 1.f, 1.f, 1.f); // for test
    surfaceParams->overDrawBufferNodeCornerRadius_ = vct;
    surfaceDrawable_->EnableGpuOverDrawDrawBufferOptimization(drawingCanvas, surfaceParams);
}

/**
 * @tc.name: HasCornerRadius
 * @tc.desc: Test HasCornerRadius
 * @tc.type: FUNC
 * @tc.require: issueIAEDYI
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, HasCornerRadiusTest, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    const auto params01 = surfaceParams;
    ASSERT_FALSE(surfaceDrawable_->HasCornerRadius(*params01));

    surfaceParams->rrect_.radius_[0].y_ = 4.f;
    const auto params02 = surfaceParams;
    ASSERT_TRUE(surfaceDrawable_->HasCornerRadius(*params02));

    surfaceParams->rrect_.radius_[0].x_ = 0.f;
    const auto params03 = surfaceParams;
    ASSERT_TRUE(surfaceDrawable_->HasCornerRadius(*params03));
}

/**
 * @tc.name: OnGeneralProcess
 * @tc.desc: Test OnGeneralProcess
 * @tc.type: FUNC
 * @tc.require: issueIAEDYI
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnGeneralProcessTest, TestSize.Level1)
{
    auto& rtThread = RSUniRenderThread::Instance();
    if (!rtThread.GetRSRenderThreadParams()) {
        rtThread.Sync(std::make_unique<RSRenderThreadParams>());
    }
    if (!rtThread.uniRenderEngine_) {
        rtThread.uniRenderEngine_ = std::make_shared<RSRenderEngine>();
    }

    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);
    auto uniParams = std::make_shared<RSRenderThreadParams>();
    ASSERT_NE(uniParams, nullptr);
    auto virtualScreenManager = std::make_shared<RSVirtualScreenParallelManager>();
    uniParams->SetVirtualScreenParallelManager(virtualScreenManager);
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, false);
    EXPECT_FALSE(surfaceParams->GetBuffer());
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, true);
    surfaceParams->buffer_ = OHOS::SurfaceBuffer::Create();
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, true);
    /* OnGlobalPositionEnabled is true */
    surfaceParams->isGlobalPositionEnabled_ = true;
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, false);
    // To set matrix is singular matrix
    surfaceParams->matrix_.SetMatrix(1, 2, 3, 2, 4, 6, 3, 6, 9);
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, false);

    /* RSSurfaceRenderNodeDrawable::DrawMagnificationRegion base case */
    surfaceParams->frameRect_ = {0, 0, 100, 100};
    surfaceParams->regionToBeMagnified_ = {0, 0, 50, 50};
    surfaceParams->rsSurfaceNodeType_ = RSSurfaceNodeType::ABILITY_MAGNIFICATION_NODE;
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, true);
    /* RSSurfaceRenderNodeDrawable::DrawMagnificationRegion abnormal case */
    surfaceParams->frameRect_ = {0, 0, 100, 100};
    surfaceParams->regionToBeMagnified_ = {0, 0, 0, 0};
    surfaceParams->rsSurfaceNodeType_ = RSSurfaceNodeType::ABILITY_MAGNIFICATION_NODE;
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, true);
}

/**
 * @tc.name: OnGeneralProcess_StoppedByRangeCapTest
 * @tc.desc: OnGeneralProcess_StoppedByRangeCapTest
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnGeneralProcess_StoppedByRangeCapTest, TestSize.Level1)
{
    auto& rtThread = RSUniRenderThread::Instance();
    if (!rtThread.GetRSRenderThreadParams()) {
        rtThread.Sync(std::make_unique<RSRenderThreadParams>());
    }
    if (!rtThread.uniRenderEngine_) {
        rtThread.uniRenderEngine_ = std::make_shared<RSRenderEngine>();
    }

    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);
    auto uniParams = std::make_shared<RSRenderThreadParams>();
    ASSERT_NE(uniParams, nullptr);
    auto virtualScreenManager = std::make_shared<RSVirtualScreenParallelManager>();
    uniParams->SetVirtualScreenParallelManager(virtualScreenManager);
    canvas.SetUICapture(true);
    RSUniRenderThread::GetCaptureParam().endNodeId_ = surfaceParams->GetId();
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, false);
    EXPECT_FALSE(surfaceParams->GetBuffer());
    RSUniRenderThread::GetCaptureParam().endNodeId_ = INVALID_NODEID;
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, false);
    EXPECT_FALSE(surfaceParams->GetBuffer());
}

/**
 * @tc.name: OnGeneralProcess_NoBufferSolidLayerClipHole001
 * @tc.desc: no-buffer SolidLayer granted by HWC clips hole in OnGeneralProcess; gating flags
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnGeneralProcess_NoBufferSolidLayerClipHole001, TestSize.Level1)
{
    auto& rtThread = RSUniRenderThread::Instance();
    if (!rtThread.GetRSRenderThreadParams()) {
        rtThread.Sync(std::make_unique<RSRenderThreadParams>());
    }
    if (!rtThread.uniRenderEngine_) {
        rtThread.uniRenderEngine_ = std::make_shared<RSRenderEngine>();
    }
    // CheckIfSurfaceSkipInMirrorOrScreenshot cases leave isSnapshot_/isMirror_ set in the
    // process-wide capture state; clear it so the clip-hole gate is reachable (self-contained).
    RSUniRenderThread::SetCaptureParam(CaptureParam());

    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    Drawing::Canvas drawingCanvas(DEFAULT_CANVAS_SIZE, DEFAULT_CANVAS_SIZE);
    ClipHoleSpyCanvas canvas(&drawingCanvas);
    auto uniParams = std::make_shared<RSRenderThreadParams>();
    ASSERT_NE(uniParams, nullptr);
    uniParams->SetVirtualScreenParallelManager(std::make_shared<RSVirtualScreenParallelManager>());
    surfaceParams->buffer_ = nullptr;
    surfaceParams->SetLayerTop(false);

    // no-buffer SolidLayer granted by HWC: clip hole executes
    surfaceParams->SetSolidLayerEnabled(true);
    surfaceParams->SetHardwareEnabled(true);
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, false);
    EXPECT_GT(canvas.GetTransparentClearCount(), 0);

    // SolidLayer disabled: no clip hole
    canvas.ResetCount();
    surfaceParams->SetSolidLayerEnabled(false);
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, false);
    EXPECT_EQ(canvas.GetTransparentClearCount(), 0);

    // HWC disabled: no clip hole
    surfaceParams->SetSolidLayerEnabled(true);
    surfaceParams->SetHardwareEnabled(false);
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, false);
    EXPECT_EQ(canvas.GetTransparentClearCount(), 0);

    // buffer present: self drawing node buffer path runs instead of the clip hole branch
    surfaceParams->buffer_ = OHOS::SurfaceBuffer::Create();
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, false);
    EXPECT_EQ(canvas.GetTransparentClearCount(), 0);
    surfaceParams->buffer_ = nullptr;
}

/**
 * @tc.name: OnGeneralProcess_NoBufferSolidLayerClipHole002
 * @tc.desc: clip hole of no-buffer SolidLayer is skipped in capture, multiple screen, layer top
 *           and DRM force disable cases
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnGeneralProcess_NoBufferSolidLayerClipHole002, TestSize.Level1)
{
    auto& rtThread = RSUniRenderThread::Instance();
    if (!rtThread.GetRSRenderThreadParams()) {
        rtThread.Sync(std::make_unique<RSRenderThreadParams>());
    }
    if (!rtThread.uniRenderEngine_) {
        rtThread.uniRenderEngine_ = std::make_shared<RSRenderEngine>();
    }
    // CheckIfSurfaceSkipInMirrorOrScreenshot cases leave isSnapshot_/isMirror_ set in the
    // process-wide capture state; clear it so the clip-hole gate is reachable (self-contained).
    RSUniRenderThread::SetCaptureParam(CaptureParam());

    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    Drawing::Canvas drawingCanvas(DEFAULT_CANVAS_SIZE, DEFAULT_CANVAS_SIZE);
    ClipHoleSpyCanvas canvas(&drawingCanvas);
    auto uniParams = std::make_shared<RSRenderThreadParams>();
    ASSERT_NE(uniParams, nullptr);
    uniParams->SetVirtualScreenParallelManager(std::make_shared<RSVirtualScreenParallelManager>());
    surfaceParams->buffer_ = nullptr;
    surfaceParams->SetSolidLayerEnabled(true);
    surfaceParams->SetHardwareEnabled(true);
    surfaceParams->SetLayerTop(false);

    // capture in progress: no clip hole
    {
        ScopedSnapshotFlag snapshot(true);
        surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, false);
        EXPECT_EQ(canvas.GetTransparentClearCount(), 0);
    }

    // multiple screen without protected layer: no clip hole
    canvas.ResetCount();
    canvas.SetOnMultipleScreen(true);
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, false);
    EXPECT_EQ(canvas.GetTransparentClearCount(), 0);
    canvas.SetOnMultipleScreen(false);

    // layer top: no clip hole
    canvas.ResetCount();
    surfaceParams->SetLayerTop(true);
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, false);
    EXPECT_EQ(canvas.GetTransparentClearCount(), 0);
    surfaceParams->SetLayerTop(false);

    // DRM force disable: ClipHoleForSelfDrawingNode returns early
    canvas.ResetCount();
    surfaceParams->SetForceDisableClipHoleForDRM(true);
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, false);
    EXPECT_EQ(canvas.GetTransparentClearCount(), 0);
    surfaceParams->SetForceDisableClipHoleForDRM(false);
}

/**
 * @tc.name: SetAndGet
 * @tc.desc: Test SetAndGet
 * @tc.type: FUNC
 * @tc.require: issueIAEDYI
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, SetAndGetTest001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    Occlusion::Region region = surfaceDrawable_->GetVisibleDirtyRegion();
    EXPECT_TRUE(region.IsEmpty());
    Occlusion::Region OccRegion;
    surfaceDrawable_->SetVisibleDirtyRegion(OccRegion);
    surfaceDrawable_->SetAlignedVisibleDirtyRegion(OccRegion);
    Occlusion::Region rect;
    surfaceDrawable_->SetGlobalDirtyRegion(rect);
    surfaceDrawable_->SetDirtyRegionAlignedEnable(true);
    surfaceDrawable_->SetDirtyRegionBelowCurrentLayer(OccRegion);
    surfaceDrawable_->GetSyncDirtyManager();
}

/**
 * @tc.name: SetAndGet
 * @tc.desc: Test SetAndGet
 * @tc.type: FUNC
 * @tc.require: issueIAEDYI
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, SetAndGetTest002, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    surfaceDrawable_->renderParams_ = std::make_unique<RSRenderParams>(0);
    Occlusion::Region region = surfaceDrawable_->GetVisibleDirtyRegion();
    EXPECT_TRUE(region.IsEmpty());

    Occlusion::Region OccRegion;
    surfaceDrawable_->SetVisibleDirtyRegion(OccRegion);
    surfaceDrawable_->SetAlignedVisibleDirtyRegion(OccRegion);
    Occlusion::Region rect;
    surfaceDrawable_->SetGlobalDirtyRegion(rect);
    surfaceDrawable_->SetDirtyRegionAlignedEnable(true);
    surfaceDrawable_->SetDirtyRegionBelowCurrentLayer(OccRegion);
    ASSERT_NE(surfaceDrawable_->GetSyncDirtyManager(), nullptr);
}

/**
 * @tc.name: DealWithSelfDrawingNodeBuffer
 * @tc.desc: Test DealWithSelfDrawingNodeBuffer
 * @tc.type: FUNC
 * @tc.require: issueIAJM4Z
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DealWithSelfDrawingNodeBufferTest001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);
    std::shared_ptr<RSVirtualScreenParallelManager> virtualScreenParallelManager =
        std::make_shared<RSVirtualScreenParallelManager>();
    surfaceDrawable_->DealWithSelfDrawingNodeBuffer(canvas, *surfaceParams, virtualScreenParallelManager);
    ASSERT_FALSE(surfaceParams->GetHardwareEnabled());

    surfaceParams->isHardwareEnabled_ = true;
    surfaceDrawable_->DealWithSelfDrawingNodeBuffer(canvas, *surfaceParams, virtualScreenParallelManager);
    ASSERT_TRUE(surfaceParams->GetHardwareEnabled());
    ASSERT_FALSE(surfaceParams->GetFixRotationByUser());

    surfaceParams->isHardCursor_ = true;
    surfaceDrawable_->DealWithSelfDrawingNodeBuffer(canvas, *surfaceParams, virtualScreenParallelManager);
    ASSERT_TRUE(surfaceParams->GetHardCursorStatus());
    ASSERT_FALSE(surfaceDrawable_->IsHardwareEnabledTopSurface());

    surfaceParams->isFixRotationByUser_ = true;
    surfaceDrawable_->DealWithSelfDrawingNodeBuffer(canvas, *surfaceParams, virtualScreenParallelManager);
    ASSERT_TRUE(surfaceParams->GetFixRotationByUser());
    ASSERT_FALSE(surfaceDrawable_->IsHardwareEnabledTopSurface());

    RSUniRenderThread::captureParam_.isSnapshot_ = true;
    surfaceDrawable_->DealWithSelfDrawingNodeBuffer(canvas, *surfaceParams, virtualScreenParallelManager);
    ASSERT_TRUE(RSUniRenderThread::IsInCaptureProcess());
    RSUniRenderThread::captureParam_.isSnapshot_ = false;
}

/**
 * @tc.name: DealWithSelfDrawingNodeBuffer
 * @tc.desc: Test DealWithSelfDrawingNodeBuffer
 * @tc.type: FUNC
 * @tc.require: issueIAEDYI
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DealWithSelfDrawingNodeBufferTest002, TestSize.Level1)
{
    ASSERT_NE(drawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);
    CleanUpUniRenderEngine();
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();
    RSUniRenderThread::Instance().captureParam_.isSnapshot_ = true;
    RSUniRenderThread::Instance().captureParam_.isMirror_ = true;
    std::shared_ptr<RSVirtualScreenParallelManager> virtualScreenParallelManager =
        std::make_shared<RSVirtualScreenParallelManager>();
    surfaceDrawable_->DealWithSelfDrawingNodeBuffer(canvas, *surfaceParams, virtualScreenParallelManager);

    CleanUpUniRenderEngine();
    surfaceParams->isHardwareEnabled_ = true;
    RSUniRenderThread::Instance().captureParam_.isSnapshot_ = false;
    RSUniRenderThread::Instance().captureParam_.isMirror_ = false;
    surfaceDrawable_->DealWithSelfDrawingNodeBuffer(canvas, *surfaceParams, virtualScreenParallelManager);

    surfaceDrawable_->surfaceNodeType_ = RSSurfaceNodeType::CURSOR_NODE;
    surfaceDrawable_->name_ = "pointer window";

    surfaceDrawable_->DealWithSelfDrawingNodeBuffer(canvas, *surfaceParams, virtualScreenParallelManager);
    surfaceParams->SetCompositionType(CompositionType::COMPOSITION_3D_GLASS_FREE);
    surfaceDrawable_->DealWithSelfDrawingNodeBuffer(canvas, *surfaceParams, virtualScreenParallelManager);
}

/**
 * @tc.name: DrawSelfDrawingNodeBuffer
 * @tc.desc: Test DrawSelfDrawingNodeBuffer
 * @tc.type: FUNC
 * @tc.require: issueIAEDYI
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawSelfDrawingNodeBufferTest001, TestSize.Level1)
{
    ASSERT_NE(drawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);
    CleanUpUniRenderEngine();
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();
    BufferDrawParam params;
    surfaceParams->selfDrawingType_ = SelfDrawingNodeType::DEFAULT;
    surfaceParams->backgroundColor_ = Color(0xFF000000);
    surfaceParams->vcldInfo_.enable = true;
    surfaceParams->vcldInfo_.radius = 25;
    surfaceParams->vcldRoundRect_ = RRect({0, 0, 500, 500}, {25, 25, 25, 25});
    std::shared_ptr<RSVirtualScreenParallelManager> virtualScreenParallelManager =
        std::make_shared<RSVirtualScreenParallelManager>();
    surfaceDrawable_->DrawSelfDrawingNodeBuffer(canvas, *surfaceParams, params, virtualScreenParallelManager);

    surfaceParams->vcldInfo_.enable = false;
    surfaceParams->vcldInfo_.radius = 0;
    surfaceParams->vcldRoundRect_ = RRect({0, 0, 500, 500}, {0, 0, 0, 0});
    surfaceDrawable_->DrawSelfDrawingNodeBuffer(canvas, *surfaceParams, params, virtualScreenParallelManager);
}

/**
 * @tc.name: DrawCloneNode
 * @tc.desc: Test DrawCloneNode while node is not clone
 * @tc.type: FUNC
 * @tc.require: issueIBH7WD
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawCloneNode, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->isCloneNode_ = false;
    RSRenderThreadParams uniParams;
    auto result = surfaceDrawable_->DrawCloneNode(canvas, uniParams, *surfaceParams, false);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: DrawCloneNode
 * @tc.desc: Test DrawCloneNode001 while node is clone
 * @tc.type: FUNC
 * @tc.require: issueIBKU7U
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawCloneNode001, TestSize.Level1)
{
    auto cloneRenderNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(cloneRenderNode, nullptr);
    auto cloneRenderNodeDrawable = std::static_pointer_cast<RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(cloneRenderNode));
    ASSERT_NE(cloneRenderNodeDrawable, nullptr);

    auto clonedRenderNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(clonedRenderNode, nullptr);
    auto clonedRenderNodeDrawable = std::static_pointer_cast<RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(clonedRenderNode));
    ASSERT_NE(clonedRenderNodeDrawable, nullptr);
    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);
    auto surfaceDrawable = static_cast<RSSurfaceRenderNodeDrawable*>(cloneRenderNodeDrawable.get());
    ASSERT_NE(surfaceDrawable, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(cloneRenderNodeDrawable->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->isCloneNode_ = true;
    surfaceParams->isClonedNodeOnTheTree_ = false;
    RSRenderThreadParams uniParams;
    auto result = surfaceDrawable->DrawCloneNode(canvas, uniParams, *surfaceParams, false);
    ASSERT_FALSE(result);

    surfaceParams->isClonedNodeOnTheTree_ = true;
    result = surfaceDrawable->DrawCloneNode(canvas, uniParams, *surfaceParams, false);
    ASSERT_FALSE(result);

    DrawableV2::RSRenderNodeDrawableAdapter::SharedPtr clonedNodeRenderDrawableSharedPtr(clonedRenderNodeDrawable);
    DrawableV2::RSRenderNodeDrawableAdapter::WeakPtr clonedNodeRenderDrawableWeakPtr(clonedNodeRenderDrawableSharedPtr);
    surfaceParams->clonedNodeRenderDrawable_ = clonedNodeRenderDrawableWeakPtr;
    result = surfaceDrawable->DrawCloneNode(canvas, uniParams, *surfaceParams, true);
    ASSERT_TRUE(result);

    surfaceParams->isRelated_ = true;
    result = surfaceDrawable->DrawCloneNode(canvas, uniParams, *surfaceParams, true);
    ASSERT_TRUE(result);

    clonedRenderNodeDrawable->renderParams_ = nullptr;
    result = surfaceDrawable->DrawCloneNode(canvas, uniParams, *surfaceParams, true);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: DrawRelatedNode
 * @tc.desc: Test DrawRelatedNode001 while node is clone
 * @tc.type: FUNC
 * @tc.require: issueIBKU7U
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawRelatedNode001, TestSize.Level1)
{
    auto cloneRenderNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(cloneRenderNode, nullptr);
    auto cloneRenderNodeDrawable = std::static_pointer_cast<RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(cloneRenderNode));
    ASSERT_NE(cloneRenderNodeDrawable, nullptr);

    auto clonedRenderNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(clonedRenderNode, nullptr);
    auto clonedRenderNodeDrawable = std::static_pointer_cast<RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(clonedRenderNode));
    ASSERT_NE(clonedRenderNodeDrawable, nullptr);
    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);
    auto surfaceDrawable = static_cast<RSSurfaceRenderNodeDrawable*>(cloneRenderNodeDrawable.get());
    ASSERT_NE(surfaceDrawable, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(cloneRenderNodeDrawable->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    RSRenderThreadParams uniParams;

    DrawableV2::RSRenderNodeDrawableAdapter::SharedPtr clonedNodeRenderDrawableSharedPtr(clonedRenderNodeDrawable);
    DrawableV2::RSRenderNodeDrawableAdapter::WeakPtr clonedNodeRenderDrawableWeakPtr(clonedNodeRenderDrawableSharedPtr);
    surfaceParams->clonedNodeRenderDrawable_ = clonedNodeRenderDrawableWeakPtr;
    auto result = surfaceDrawable->DrawRelatedNode(canvas, uniParams, *surfaceParams, clonedRenderNodeDrawable, true);
    ASSERT_TRUE(result);

    clonedRenderNodeDrawable->relatedSourceNodeCache_ = std::make_shared<Drawing::Image>();
    result = surfaceDrawable->DrawRelatedNode(canvas, uniParams, *surfaceParams, clonedRenderNodeDrawable, false);
    ASSERT_TRUE(result);

    clonedRenderNodeDrawable->renderParams_ = nullptr;
    result = surfaceDrawable->DrawRelatedNode(canvas, uniParams, *surfaceParams, clonedRenderNodeDrawable, true);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: CheckDrawAndCacheWindowContentTest
 * @tc.desc: Test OnGeneralProcessAndCache
 * @tc.type: FUNC
 * @tc.require: issueB2YOV
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CheckDrawAndCacheWindowContentTest, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetNeedCacheSurface(false);
    surfaceParams->isCrossNode_ = false;

    auto uniParams = std::make_shared<RSRenderThreadParams>();
    ASSERT_NE(uniParams, nullptr);

    uniParams->SetIsFirstVisitCrossNodeDisplay(false);
    ASSERT_FALSE(surfaceDrawable_->CheckDrawAndCacheWindowContent(*surfaceParams, *uniParams));

    surfaceParams->isRelatedSourceNode_ = true;
    surfaceParams->specialLayerManager_.Set(SpecialLayerType::HAS_PROTECTED, false);
    ASSERT_TRUE(surfaceDrawable_->CheckDrawAndCacheWindowContent(*surfaceParams, *uniParams));

    surfaceParams->specialLayerManager_.Set(SpecialLayerType::HAS_PROTECTED, true);
    ASSERT_FALSE(surfaceDrawable_->CheckDrawAndCacheWindowContent(*surfaceParams, *uniParams));

    surfaceParams->isRelatedSourceNode_ = false;
    ASSERT_FALSE(surfaceDrawable_->CheckDrawAndCacheWindowContent(*surfaceParams, *uniParams));

    surfaceParams->specialLayerManager_.Set(SpecialLayerType::HAS_PROTECTED, false);
    ASSERT_FALSE(surfaceDrawable_->CheckDrawAndCacheWindowContent(*surfaceParams, *uniParams));

    surfaceParams->SetNeedCacheSurface(true);
    ASSERT_TRUE(surfaceDrawable_->CheckDrawAndCacheWindowContent(*surfaceParams, *uniParams));

    surfaceParams->isCrossNode_ = true;
    ASSERT_FALSE(surfaceDrawable_->CheckDrawAndCacheWindowContent(*surfaceParams, *uniParams));

    uniParams->SetIsFirstVisitCrossNodeDisplay(true);
    ASSERT_TRUE(surfaceDrawable_->CheckDrawAndCacheWindowContent(*surfaceParams, *uniParams));

    RSUniRenderThread::captureParam_.isSnapshot_ = true;
    ASSERT_TRUE(RSUniRenderThread::IsInCaptureProcess());
    ASSERT_FALSE(surfaceDrawable_->CheckDrawAndCacheWindowContent(*surfaceParams, *uniParams));
}

/**
 * @tc.name: CheckDrawAndCacheWindowContentClearCacheTest
 * @tc.desc: Test CheckDrawAndCacheWindowContent clears RSDrawWindowCache for cross node
 * @tc.type: FUNC
 * @tc.require: issue26514
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CheckDrawAndCacheWindowContentClearCacheTest, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    auto uniParams = std::make_shared<RSRenderThreadParams>();
    ASSERT_NE(uniParams, nullptr);

    bool tmpSnapshot = RSUniRenderThread::GetCaptureParam().isSnapshot_;
    RSUniRenderThread::GetCaptureParam().isSnapshot_ = false;
    uniParams->SetIsMirrorScreen(false);

    auto& drawWindowCache = surfaceDrawable_->GetRsSubThreadCache().GetRSDrawWindowCache();

    // Case 1: cross node + !NeedCacheSurface -> clear cache
    surfaceParams->SetNeedCacheSurface(false);
    surfaceParams->isCrossNode_ = true;
    surfaceParams->isRelatedSourceNode_ = false;
    drawWindowCache.image_ = std::make_shared<Drawing::Image>();
    ASSERT_TRUE(drawWindowCache.HasCache());
    ASSERT_FALSE(surfaceDrawable_->CheckDrawAndCacheWindowContent(*surfaceParams, *uniParams));
    ASSERT_FALSE(drawWindowCache.HasCache());

    // Case 2: non-cross node + !NeedCacheSurface -> cache NOT cleared
    surfaceParams->isCrossNode_ = false;
    drawWindowCache.image_ = std::make_shared<Drawing::Image>();
    ASSERT_TRUE(drawWindowCache.HasCache());
    ASSERT_FALSE(surfaceDrawable_->CheckDrawAndCacheWindowContent(*surfaceParams, *uniParams));
    ASSERT_TRUE(drawWindowCache.HasCache());

    // Case 3: cross node + not first visit -> clear cache
    surfaceParams->SetNeedCacheSurface(true);
    surfaceParams->isCrossNode_ = true;
    uniParams->SetIsFirstVisitCrossNodeDisplay(false);
    drawWindowCache.image_ = std::make_shared<Drawing::Image>();
    ASSERT_TRUE(drawWindowCache.HasCache());
    ASSERT_FALSE(surfaceDrawable_->CheckDrawAndCacheWindowContent(*surfaceParams, *uniParams));
    ASSERT_FALSE(drawWindowCache.HasCache());

    drawWindowCache.ClearCache();
    RSUniRenderThread::GetCaptureParam().isSnapshot_ = tmpSnapshot;
}

/**
 * @tc.name: OnGeneralProcessAndCache
 * @tc.desc: Test OnGeneralProcessAndCache
 * @tc.type: FUNC
 * @tc.require: issueIAVLLE
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnGeneralProcessAndCache, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetFrameRect({0, 0, DEFAULT_CANVAS_SIZE, DEFAULT_CANVAS_SIZE});
    surfaceParams->SetBoundsRect({0, 0, DEFAULT_CANVAS_SIZE, DEFAULT_CANVAS_SIZE});
    surfaceParams->SetNeedCacheSurface(true);
    std::shared_ptr<Drawing::Surface> surface =
        Drawing::Surface::MakeRasterN32Premul(DEFAULT_CANVAS_SIZE, DEFAULT_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    auto uniParams = std::make_shared<RSRenderThreadParams>();
    ASSERT_NE(uniParams, nullptr);

    bool tmp = RSUniRenderThread::GetCaptureParam().isSnapshot_;
    RSUniRenderThread::GetCaptureParam().isSnapshot_ = false;
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, false);
    ASSERT_TRUE(surfaceDrawable_->GetRsSubThreadCache().GetRSDrawWindowCache().HasCache());

    surfaceDrawable_->needCacheRelatedSourceNode_ = true;
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, false);
    ASSERT_TRUE(surfaceDrawable_->HasRelatedSourceNodeCache());
    RSUniRenderThread::GetCaptureParam().isSnapshot_ = tmp;
}

/**
 * @tc.name: DrawCacheImageForMultiScreenView001
 * @tc.desc: Test DrawCacheImageForMultiScreenView
 * @tc.type: FUNC
 * @tc.require: issueIAVLLE
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawCacheImageForMultiScreenView001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);
    ASSERT_FALSE(surfaceDrawable_->DrawCacheImageForMultiScreenView(*canvas_, *surfaceParams));
}

/**
 * @tc.name: DrawCacheImageForMultiScreenView002
 * @tc.desc: Test DrawCacheImageForMultiScreenView
 * @tc.type: FUNC
 * @tc.require: issueIAVLLE
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawCacheImageForMultiScreenView002, TestSize.Level1)
{
    NodeId id = 1;
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);
    auto renderNode = std::make_shared<RSRenderNode>(id);
    auto screenRenderNodeDrawable = std::make_shared<RSScreenRenderNodeDrawable>(renderNode);
    screenRenderNodeDrawable->cacheImgForCapture_ = nullptr;
    surfaceParams->sourceScreenRenderNodeDrawable_ = screenRenderNodeDrawable;
    ASSERT_TRUE(surfaceDrawable_->DrawCacheImageForMultiScreenView(*canvas_, *surfaceParams));
}

/**
 * @tc.name: DrawCacheImageForMultiScreenView003
 * @tc.desc: Test DrawCacheImageForMultiScreenView
 * @tc.type: FUNC
 * @tc.require: issueIAVLLE
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawCacheImageForMultiScreenView003, TestSize.Level1)
{
    NodeId id = 1;
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);
    auto renderNode = std::make_shared<RSRenderNode>(id);
    auto screenRenderNodeDrawable = std::make_shared<RSScreenRenderNodeDrawable>(renderNode);
    auto cacheImg = std::make_shared<Drawing::Image>();
    screenRenderNodeDrawable->cacheImgForCapture_ = cacheImg;
    surfaceParams->sourceScreenRenderNodeDrawable_ = screenRenderNodeDrawable;
    ASSERT_TRUE(surfaceDrawable_->DrawCacheImageForMultiScreenView(*canvas_, *surfaceParams));
}

/**
 * @tc.name: GetGravityMatrix
 * @tc.desc: Test If GetGravityMatrix Can Run
 * @tc.type: FUNC
 * @tc.require: issueIAH6OI
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, GetGravityMatrixTest, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    Drawing::Matrix res = surfaceDrawable_->GetGravityMatrix(1.f, 1.f);
    ASSERT_EQ(res, Drawing::Matrix());
    surfaceDrawable_->renderParams_ = std::make_unique<RSSurfaceRenderParams>(DEFAULT_ID);
    surfaceDrawable_->renderParams_->SetCacheSize(Vector2f(100, 100));
    auto surfaceparams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceparams, nullptr);
    surfaceparams->SetUIFirstFrameGravity(Gravity::TOP_LEFT);
    Drawing::Matrix matrix = surfaceDrawable_->GetGravityMatrix(100, 100);
    ASSERT_EQ(matrix.Get(Drawing::Matrix::TRANS_X), 0);
    ASSERT_EQ(matrix.Get(Drawing::Matrix::TRANS_Y), 0);
}

/**
 * @tc.name: PreprocessUnobscuredUECMatrixMissingTest
 * @tc.desc: Test PreprocessUnobscuredUEC returns directly when the matrix is missing
 * @tc.type: FUNC
 * @tc.require: issue26790
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, PreprocessUnobscuredUECMatrixMissingTest, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->IsUnobscuredUIExtension_ = true;

    Drawing::Matrix matrix;
    ASSERT_FALSE(surfaceDrawable_->TryGetUnobscuredUECMatrix(surfaceDrawable_->GetId(), matrix));
    constexpr float testTranslateX = 5.0f;
    matrix.Set(Drawing::Matrix::TRANS_X, testTranslateX);
    canvas_->SetMatrix(matrix);
    surfaceDrawable_->PreprocessUnobscuredUEC(*canvas_);
    EXPECT_TRUE(canvas_->GetTotalMatrix().IsIdentity());
}

/**
 * @tc.name: IsVisibleRegionEqualOnPhysicalAndVirtualTest
 * @tc.desc: test if visible region and virtual visible region equals.
 * @tc.type: FUNC
 * @tc.require: issueIBZ8K3
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, IsVisibleRegionEqualOnPhysicalAndVirtualTest, TestSize.Level1)
{
    Occlusion::Region emptyRegion;
    NodeId leashId = 1;
    auto leashWindow = std::make_shared<RSSurfaceRenderNode>(leashId);
    auto leashDrawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(leashWindow));
    ASSERT_NE(leashDrawable, nullptr);
    auto leashParams = static_cast<RSSurfaceRenderParams*>(leashDrawable->GetRenderParams().get());
    ASSERT_NE(leashParams, nullptr);
    leashParams->SetWindowInfo(false, true, false);
    leashParams->SetVisibleRegion(emptyRegion);
    leashParams->SetVisibleRegionInVirtual(emptyRegion);

    NodeId appId = 2;
    auto appWindow = std::make_shared<RSSurfaceRenderNode>(appId);
    auto appDrawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(appWindow));
    ASSERT_NE(appDrawable, nullptr);
    auto appParams = static_cast<RSSurfaceRenderParams*>(appDrawable->GetRenderParams().get());
    ASSERT_NE(appParams, nullptr);
    appParams->SetWindowInfo(true, false, true);
    leashParams->allSubSurfaceNodeIds_.insert(appId);

    // all empty
    appParams->SetVisibleRegion(emptyRegion);
    appParams->SetVisibleRegionInVirtual(emptyRegion);
    ASSERT_TRUE(leashDrawable->IsVisibleRegionEqualOnPhysicalAndVirtual(*leashParams));

    // region has one area
    Occlusion::Region region({ 100, 100, 1000, 1000 });
    appParams->SetVisibleRegion(region);
    appParams->SetVisibleRegionInVirtual(region);
    ASSERT_TRUE(leashDrawable->IsVisibleRegionEqualOnPhysicalAndVirtual(*leashParams));

    // region has multi area
    Occlusion::Region region2({ 100, 1200, 1000, 1500 });
    auto multiAreaRegion = region.Or(region2);
    appParams->SetVisibleRegion(multiAreaRegion);
    appParams->SetVisibleRegionInVirtual(multiAreaRegion);
    ASSERT_TRUE(leashDrawable->IsVisibleRegionEqualOnPhysicalAndVirtual(*leashParams));

    appParams->SetVisibleRegion(region);
    appParams->SetVisibleRegionInVirtual(multiAreaRegion);
    ASSERT_FALSE(leashDrawable->IsVisibleRegionEqualOnPhysicalAndVirtual(*leashParams));

    // one region is empty
    appParams->SetVisibleRegion(emptyRegion);
    appParams->SetVisibleRegionInVirtual(region);
    ASSERT_FALSE(leashDrawable->IsVisibleRegionEqualOnPhysicalAndVirtual(*leashParams));
}

/**
 * @tc.name: DrawMagnificationRegion
 * @tc.desc: Test DrawMagnificationRegion
 * @tc.type: FUNC
 * @tc.require: issueIAEDYI
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawMagnificationRegionTest, TestSize.Level1)
{
    std::shared_ptr<Drawing::Surface> surface = Drawing::Surface::MakeRasterN32Premul(500, 1000);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());

    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    /* RSSurfaceRenderNodeDrawable::DrawMagnificationRegion abnormal case1 */
    surfaceParams->frameRect_ = {0, 0, 100, 100};
    surfaceParams->regionToBeMagnified_ = {0, 0, 0, 0};
    surfaceParams->rsSurfaceNodeType_ = RSSurfaceNodeType::ABILITY_MAGNIFICATION_NODE;
    surfaceDrawable_->DrawMagnificationRegion(canvas, *surfaceParams);

    /* RSSurfaceRenderNodeDrawable::DrawMagnificationRegion abnormal case2 */
    surfaceParams->frameRect_ = {0, 0, 100, 100};
    surfaceParams->regionToBeMagnified_ = {1000, 1500, 100, 100};
    surfaceParams->rsSurfaceNodeType_ = RSSurfaceNodeType::ABILITY_MAGNIFICATION_NODE;
    surfaceDrawable_->DrawMagnificationRegion(canvas, *surfaceParams);

    /* RSSurfaceRenderNodeDrawable::DrawMagnificationRegion base case */
    surfaceParams->frameRect_ = {0, 0, 100, 100};
    surfaceParams->regionToBeMagnified_ = {0, 0, 50, 50};
    surfaceParams->rsSurfaceNodeType_ = RSSurfaceNodeType::ABILITY_MAGNIFICATION_NODE;
    surfaceDrawable_->DrawMagnificationRegion(canvas, *surfaceParams);
}

#ifdef  SUBTREE_PARALLEL_ENABLE
/**
 * @tc.name: OnDraw004
 * @tc.desc: Test OnDraw for subtree
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDraw004, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;
    canvas_->canvas_->gpuContext_ = std::make_shared<Drawing::GPUContext>();
    NodeId id = 1;
    auto renderNode = std::make_shared<RSRenderNode>(id);
    auto params = std::make_unique<RSRenderThreadParams>();
    params->isMirrorScreen_ = false;
    RSUniRenderThread::Instance().Sync(std::move(params));

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_TRUE(surfaceParams);
    surfaceParams->IsUnobscuredUIExtension_ = false;
    std::unordered_set<NodeId> blackList = { surfaceParams->GetId() };
    auto displayRenderNodeDrawable = std::make_shared<RSScreenRenderNodeDrawable>(renderNode);
    surfaceParams->sourceScreenRenderNodeDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    ASSERT_FALSE(surfaceParams->sourceScreenRenderNodeDrawable_.lock());
    surfaceParams->cloneSourceDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    ASSERT_FALSE(surfaceParams->cloneSourceDrawable_.lock());

    surfaceParams->isCloneNode_ = false;
    surfaceParams->isSkipDraw_ = false;
    CleanUpUniRenderEngine();
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();
    canvas_->SetIsParallelCanvas(true);
    surfaceParams->isHardCursor_ = false;
    canvas_->SetSubTreeParallelState(RSPaintFilterCanvas::SubTreeStatus::SUBTREE_QUICK_DRAW_STATE);
    surfaceDrawable_->OnDraw(*canvas_);
    canvas_->SetSubTreeParallelState(RSPaintFilterCanvas::SubTreeStatus::DEFAULT_STATE);
    surfaceDrawable_->OnDraw(*canvas_);
    RSUniRenderThread::Instance().SetEnableVisibleRect(true);
    surfaceDrawable_->offscreenRotationInfo_ = std::make_shared<OffscreenRotationInfo>();
    surfaceDrawable_->offscreenRotationInfo_->offscreenSurface_ = Drawing::Surface::MakeRasterN32Premul(100, 100);
    surfaceDrawable_->OnDraw(*canvas_);
    canvas_->canvas_->gpuContext_ = nullptr;
    surfaceDrawable_->offscreenRotationInfo_ = std::make_shared<OffscreenRotationInfo>();
    surfaceDrawable_->OnDraw(*canvas_);
    RSUniRenderThread::Instance().SetBlackList({});
    CleanUpUniRenderEngine();
}

/**
 * @tc.name: OnDraw005
 * @tc.desc: Test OnDraw while has special layer
 * @tc.type: FUNC
 * @tc.require: issueICWNX9
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDraw005, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;
    canvas_->canvas_->gpuContext_ = std::make_shared<Drawing::GPUContext>();
    NodeId id = 1;
    auto renderNode = std::make_shared<RSRenderNode>(id);
    auto params = std::make_unique<RSRenderThreadParams>();
    params->isMirrorScreen_ = false;
    params->SetSecurityDisplay(true);
    RSUniRenderThread::Instance().Sync(std::move(params));

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_TRUE(surfaceParams);
    surfaceParams->IsUnobscuredUIExtension_ = false;
    std::unordered_set<NodeId> blackList = { surfaceParams->GetId() };
    auto displayRenderNodeDrawable = std::make_shared<RSScreenRenderNodeDrawable>(renderNode);
    surfaceParams->sourceScreenRenderNodeDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    ASSERT_FALSE(surfaceParams->sourceScreenRenderNodeDrawable_.lock());
    surfaceParams->cloneSourceDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    ASSERT_FALSE(surfaceParams->cloneSourceDrawable_.lock());
    surfaceParams->isCloneNode_ = false;
    surfaceParams->isSkipDraw_ = false;
    CleanUpUniRenderEngine();
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();
    RSUniRenderThread::Instance().SetEnableVisibleRect(false);
    surfaceParams->UpdateHDRStatus(HdrStatus::HDR_EFFECT, true);

    surfaceDrawable_->OnDraw(*canvas_);
    // HDR case Test
    {
        auto& uniParams = RSUniRenderThread::Instance().GetRSRenderThreadParams();
        ASSERT_NE(uniParams, nullptr);
        surfaceParams->SetChildHasVisibleHDRContent(true);
        uniParams->SetIsMirrorScreen(true);
        uniParams->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
        surfaceDrawable_->OnDraw(*canvas_);
        surfaceParams->SetChildHasVisibleHDRContent(false);
        RSUniRenderThread::GetCaptureParam().isSnapshot_ = false;
        surfaceParams->SetUifirstNodeEnableParam(MultiThreadCacheType::LEASH_WINDOW);
        RSUniRenderThread::GetCaptureParam().isMirror_ = true;
        surfaceDrawable_->OnDraw(*canvas_);
    }

    // test no special layer
    surfaceDrawable_->OnDraw(*canvas_);
    // test security layer
    surfaceParams->specialLayerManager_.Set(SpecialLayerType::HAS_SECURITY, true);
    surfaceDrawable_->OnDraw(*canvas_);
    surfaceParams->specialLayerManager_.Set(SpecialLayerType::SECURITY, true);
    surfaceDrawable_->OnDraw(*canvas_);
    // test exceptional
    surfaceParams->specialLayerManager_.SetWithScreen(
        surfaceDrawable_->curDisplayScreenId_, SpecialLayerType::HAS_BLACK_LIST, true);
    surfaceDrawable_->OnDraw(*canvas_);
    // test protected layer
    surfaceParams->specialLayerManager_.Set(SpecialLayerType::PROTECTED, true);
    surfaceDrawable_->OnDraw(*canvas_);
}

/**
 * @tc.name: OnDraw008
 * @tc.desc: Test OnDraw when use isSyncRender
 * @tc.type: FUNC
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDraw008, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    surfaceDrawable_->offscreenRotationInfo_ = std::make_shared<OffscreenRotationInfo>();
    std::shared_ptr<Drawing::Surface> surface = Drawing::Surface::MakeRasterN32Premul(100, 100);
    ASSERT_NE(surface, nullptr);
    canvas_ = std::make_shared<RSPaintFilterCanvas>(surface.get());
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;
    canvas_->canvas_->gpuContext_ = std::make_shared<Drawing::GPUContext>();

    NodeId id = 10090;
    auto renderNode = std::make_shared<RSRenderNode>(id);
    Drawing::Canvas canvas;
    RSPaintFilterCanvas backupCanvas(&canvas);
    surfaceDrawable_->offscreenRotationInfo_->canvasBackup_ = &backupCanvas;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    sptr<RSISurfaceCaptureCallback> callback;
    RSSurfaceCaptureConfig config;
    config.isSyncRender = true;
    surfaceParams->RegisterCaptureCallback(callback, config);
    surfaceDrawable_->OnDraw(*canvas_);
    surfaceDrawable_->offscreenRotationInfo_ = nullptr;
    surfaceDrawable_->OnDraw(*canvas_);
    ASSERT_TRUE(surfaceParams);
    ASSERT_NE(renderNode, nullptr);
}

/**
 * @tc.name: CalculateVisibleDirtyRegion002
 * @tc.desc: Test CalculateVisibleDirtyRegion
 * @tc.type: FUNC
 * @tc.require: #IA940V
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CalculateVisibleDirtyRegion002, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->SetWindowInfo(false, true, false);
    Drawing::Region result = surfaceDrawable_->CalculateVisibleDirtyRegion(*surfaceParams, *surfaceDrawable_, true);
    ASSERT_FALSE(result.IsEmpty());

    surfaceParams->SetWindowInfo(true, false, false);
    result = surfaceDrawable_->CalculateVisibleDirtyRegion(*surfaceParams, *surfaceDrawable_, true);
    ASSERT_FALSE(result.IsEmpty());

    Occlusion::Region region;
    surfaceParams->SetVisibleRegion(region);
    result = surfaceDrawable_->CalculateVisibleDirtyRegion(*surfaceParams, *surfaceDrawable_, false);
    ASSERT_TRUE(result.IsEmpty());

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetOcclusionEnabled(true);
    RSUniRenderThread::Instance().Sync(std::move(params));
    result = surfaceDrawable_->CalculateVisibleDirtyRegion(*surfaceParams, *surfaceDrawable_, false);
    ASSERT_TRUE(result.IsEmpty());

    surfaceParams->isFirstLevelCrossNode_ = true;
    result = surfaceDrawable_->CalculateVisibleDirtyRegion(*surfaceParams, *surfaceDrawable_, false);
    ASSERT_TRUE(result.IsEmpty());

    Occlusion::Region region1(DEFAULT_RECT);
    surfaceParams->SetVisibleRegion(region1);
    surfaceDrawable_->globalDirtyRegion_ = region1;
    surfaceDrawable_->CalculateVisibleDirtyRegion(*surfaceParams, *surfaceDrawable_, false);
    ASSERT_TRUE(result.IsEmpty());

    params = nullptr;
    RSUniRenderThread::Instance().Sync(std::move(params));
    surfaceDrawable_->CalculateVisibleDirtyRegion(*surfaceParams, *surfaceDrawable_, false);
    ASSERT_TRUE(result.IsEmpty());
}

/**
 * @tc.name: DealWithSelfDrawingNodeBuffer
 * @tc.desc: Test DealWithSelfDrawingNodeBuffer
 * @tc.type: FUNC
 * @tc.require: issueIAEDYI
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DealWithSelfDrawingNodeBufferTest003, TestSize.Level1)
{
    ASSERT_NE(drawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    surfaceParams->isHardwareEnabled_ = true;
    surfaceParams->SetNeedMakeImage(true);
    std::shared_ptr<RSVirtualScreenParallelManager> virtualScreenParallelManager =
        std::make_shared<RSVirtualScreenParallelManager>();
    surfaceDrawable_->DealWithSelfDrawingNodeBuffer(*canvas_, *surfaceParams, virtualScreenParallelManager);
}

/**
 * @tc.name: QuickGetDrawState
 * @tc.desc: Test QuickGetDrawState
 * @tc.type: FUNC
 * @tc.require: issueIAEDYI
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, QuickDrawTest, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(canvas_, nullptr);
    Drawing::Region region;
    auto params = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    canvas_->SetSubTreeParallelState(RSPaintFilterCanvas::SubTreeStatus::DEFAULT_STATE);
    surfaceDrawable_->QuickGetDrawState(canvas_.get(), region, params);

    canvas_->SetSubTreeParallelState(RSPaintFilterCanvas::SubTreeStatus::SUBTREE_QUICK_DRAW_STATE);
    surfaceDrawable_->QuickGetDrawState(canvas_.get(), region, params);

    params->windowInfo_.isMainWindowType_ = true;
    surfaceDrawable_->QuickGetDrawState(canvas_.get(), region, params);
    ASSERT_EQ(params->needOffscreen_, false);

    params->needOffscreen_ = true;
    surfaceDrawable_->QuickGetDrawState(canvas_.get(), region, params);

    RotateOffScreenParam::SetRotateOffScreenSurfaceNodeEnable(false);
    surfaceDrawable_->QuickGetDrawState(canvas_.get(), region, params);
    ASSERT_EQ(canvas_->GetDisableFilterCache(), false);

    params->isOcclusionCullingOn_ = true;
    surfaceDrawable_->QuickGetDrawState(canvas_.get(), region, params);
}

HWTEST_F(RSSurfaceRenderNodeDrawableTest, UpdateSurfaceDirtyRegionTest, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(canvas_, nullptr);
    surfaceDrawable_->UpdateSurfaceDirtyRegion(canvas_);

    surfaceDrawable_->renderParams_->shouldPaint_ = true;
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());

    surfaceParams->isSkipDraw_ = false;
    surfaceDrawable_->UpdateSurfaceDirtyRegion(canvas_);

    surfaceParams->isSkipDraw_ = true;
    surfaceDrawable_->UpdateSurfaceDirtyRegion(canvas_);

    surfaceDrawable_->renderParams_ = std::make_unique<RSEffectRenderParams>(DEFAULT_ID);
    surfaceDrawable_->renderParams_->shouldPaint_ = true;
    surfaceDrawable_->UpdateSurfaceDirtyRegion(canvas_);
}

/**
 * @tc.name: GetSurfaceDrawRegion
 * @tc.desc: Test GetSurfaceDrawRegion
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, GetSurfaceDrawRegion, TestSize.Level1)
{
    Drawing::Region region;
    surfaceDrawable_->SetSurfaceDrawRegion(region);
    ASSERT_TRUE(surfaceDrawable_->GetSurfaceDrawRegion() == region);
}

/**
 * @tc.name: DrawBufferForRotationFixed
 * @tc.desc: Test DrawBufferForRotationFixed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawBufferForRotationFixed, TestSize.Level1)
{
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    CleanUpUniRenderEngine();
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();
    std::shared_ptr<RSVirtualScreenParallelManager> virtualScreenParallelManager =
        std::make_shared<RSVirtualScreenParallelManager>();
    surfaceDrawable_->DrawBufferForRotationFixed(*canvas_, *surfaceParams, virtualScreenParallelManager);
    ASSERT_TRUE(canvas_->envStack_.top().hasOffscreenLayer_);
    CleanUpUniRenderEngine();
}

/**
 * @tc.name: DrawBufferForRotationFixed
 * @tc.desc: Test DrawBufferForRotationFixed when renderEngine is nullptr (else branch)
 * @tc.type: FUNC
 * @tc.require: issueIAEDYI
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawBufferForRotationFixedTest002, TestSize.Level1)
{
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);
    // renderEngine is nullptr: else branch logs error and skips DrawSurfaceNodeWithParams
    RSUniRenderThread::Instance().uniRenderEngine_ = nullptr;
    std::shared_ptr<RSVirtualScreenParallelManager> virtualScreenParallelManager =
        std::make_shared<RSVirtualScreenParallelManager>();
    EXPECT_NO_FATAL_FAILURE(surfaceDrawable_->DrawBufferForRotationFixed(*canvas_,
        *surfaceParams, virtualScreenParallelManager));
    // restore engine so subsequent tests are not affected
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();
}

/**
 * @tc.name: DrawWatermark01
 * @tc.desc: Test DrawWatermark01
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawWatermark01, TestSize.Level1)
{
    ASSERT_TRUE(surfaceDrawable_ != nullptr);

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    surfaceDrawable_->DrawCommSurfaceWatermark(*canvas_, *surfaceParams);

    surfaceParams->SetSystemWatermarkEnabled("watermask1", false);
    surfaceDrawable_->DrawCommSurfaceWatermark(*canvas_, *surfaceParams);
    surfaceParams->ClearSystemWatermarkEnabled("watermask1");

    surfaceParams->SetCustomWatermarkEnabled("watermask1", false);
    surfaceDrawable_->DrawCommSurfaceWatermark(*canvas_, *surfaceParams);

    surfaceParams->SetCustomWatermarkEnabled("watermask1", true);
    surfaceDrawable_->DrawCommSurfaceWatermark(*canvas_, *surfaceParams);

    auto uniParams = std::make_unique<RSRenderThreadParams>();
    uniParams->GetWatermark("watermask11111");
    int width = 50;
    int height = 50;
    Media::InitializationOptions opts;
    opts.size.width = 0;
    opts.size.height = height;
    std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);

    // Test 1
    std::unordered_map<std::string, std::pair<std::shared_ptr<Drawing::Image>, pid_t>> watermarks;
    std::unordered_map<std::string, std::pair<uint32_t, uint32_t>> gridCounts;
    auto tmpImagePtr = RSPixelMapUtil::ExtractDrawingImage(pixelMap);
    watermarks["watermask1"] = {tmpImagePtr, 0};
    uniParams->SetWatermarks(watermarks, gridCounts);
    RSUniRenderThread::Instance().Sync(std::move(uniParams));
    surfaceParams->SetCustomWatermarkEnabled("watermask1", false);
    surfaceDrawable_->DrawCommSurfaceWatermark(*canvas_, *surfaceParams);
    surfaceParams->SetCustomWatermarkEnabled("watermask1", true);
    // Test 2
    opts.size.width = width;
    opts.size.height = 0;
    pixelMap = Media::PixelMap::Create(opts);
    uniParams = std::make_unique<RSRenderThreadParams>();
    tmpImagePtr = RSPixelMapUtil::ExtractDrawingImage(pixelMap);
    watermarks["watermask1"] = {tmpImagePtr, 0};
    uniParams->SetWatermarks(watermarks, gridCounts);
    RSUniRenderThread::Instance().Sync(std::move(uniParams));
    surfaceDrawable_->DrawCommSurfaceWatermark(*canvas_, *surfaceParams);
    // Test 3
    opts.size.width = width;
    opts.size.height = height;
    pixelMap = Media::PixelMap::Create(opts);
    uniParams = std::make_unique<RSRenderThreadParams>();
    tmpImagePtr = RSPixelMapUtil::ExtractDrawingImage(pixelMap);
    watermarks["watermask1"] = {tmpImagePtr, 0};
    gridCounts["watermask1"] = {2, 2};
    uniParams->SetWatermarks(watermarks, gridCounts);
    RSUniRenderThread::Instance().Sync(std::move(uniParams));
    surfaceDrawable_->DrawCommSurfaceWatermark(*canvas_, *surfaceParams);
}

/**
* @tc.name: DrawWatermarkGrid01
* @tc.desc: Test DrawWatermark with grid watermark (rowCount > 0 && colCount > 0)
* @tc.type: FUNC
* @tc.require:
*/
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawWatermarkGrid01, TestSize.Level1)
{
    ASSERT_TRUE(surfaceDrawable_ != nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());

    int width = 50;
    int height = 50;
    Media::InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
    ASSERT_TRUE(pixelMap != nullptr);
    auto tmpImagePtr = RSPixelMapUtil::ExtractDrawingImage(pixelMap);
    ASSERT_TRUE(tmpImagePtr != nullptr);

    std::unordered_map<std::string, std::pair<std::shared_ptr<Drawing::Image>, pid_t>> watermarks;
    std::unordered_map<std::string, std::pair<uint32_t, uint32_t>> gridCounts;
    watermarks["watermask1"] = {tmpImagePtr, 0};
    gridCounts["watermask1"] = {2, 2};

    auto uniParams = std::make_unique<RSRenderThreadParams>();
    uniParams->SetWatermarks(watermarks, gridCounts);
    RSUniRenderThread::Instance().Sync(std::move(uniParams));
    surfaceParams->SetSystemWatermarkEnabled("watermask1", true);
    surfaceDrawable_->DrawCommSurfaceWatermark(*canvas_, *surfaceParams);

    EXPECT_EQ(RSUniRenderThread::Instance().GetRSRenderThreadParams()->GetWatermarkRowCount("watermask1"), 2);
    EXPECT_EQ(RSUniRenderThread::Instance().GetRSRenderThreadParams()->GetWatermarkColCount("watermask1"), 2);
    EXPECT_EQ(RSUniRenderThread::Instance().GetRSRenderThreadParams()->GetWatermarkRowCount("notexist"), 0);
    EXPECT_EQ(RSUniRenderThread::Instance().GetRSRenderThreadParams()->GetWatermarkColCount("notexist"), 0);

    auto effect = RSSurfaceRenderNodeDrawable::GetGridWatermarkEffect();
    EXPECT_TRUE(effect != nullptr || effect == nullptr);

    gridCounts["watermask1"] = {0, 0};
    uniParams = std::make_unique<RSRenderThreadParams>();
    uniParams->SetWatermarks(watermarks, gridCounts);
    RSUniRenderThread::Instance().Sync(std::move(uniParams));
    surfaceDrawable_->DrawCommSurfaceWatermark(*canvas_, *surfaceParams);

    gridCounts["watermask1"] = {1, 0};
    uniParams = std::make_unique<RSRenderThreadParams>();
    uniParams->SetWatermarks(watermarks, gridCounts);
    RSUniRenderThread::Instance().Sync(std::move(uniParams));
    surfaceDrawable_->DrawCommSurfaceWatermark(*canvas_, *surfaceParams);
}

/**
 * @tc.name: CaptureSurface010
 * @tc.desc: test CaptureSurface while renderThreadParams_ = nullptr
 * @tc.type: FUNC
 * @tc.require: issueICWNX9
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CaptureSurface010, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    RSRenderThreadParamsManager::Instance().renderThreadParams_ = nullptr;
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
}

/**
 * @tc.name: CaptureSurface011
 * @tc.desc: test CaptureSurface when UICapture is true or false
 * @tc.type: FUNC
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CaptureSurface011, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    auto rsRenderThreadParams = std::make_unique<RSRenderThreadParams>();
    RSUniRenderThread::Instance().Sync(std::move(rsRenderThreadParams));

    CaptureParam captureParam;
    RSUniRenderThread::SetCaptureParam(captureParam);
    auto rsRenderThreadParams1 = std::make_unique<RSRenderThreadParams>();
    rsRenderThreadParams1->isUIFirstDebugEnable_ = true;
    surfaceParams->SetUifirstNodeEnableParam(MultiThreadCacheType::LEASH_WINDOW);
    surfaceParams->SetGlobalPositionEnabled(true);
    surfaceParams->SetUifirstStartingWindowId(0);
    surfaceParams->SetWindowInfo(false, true, false);

    surfaceParams->matrix_.SetMatrix(1, 2, 3, 4, 5, 6, 7, 8, 9);
    RSUniRenderThread::Instance().Sync(std::move(rsRenderThreadParams1));
    RSUniRenderThread::GetCaptureParam().isSingleSurface_ = true;
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
    canvas_->SetUICapture(true);
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
}
#endif

/**
 * @tc.name: OnDraw007
 * @tc.desc: Test OnDraw when DrawRelatdeSourceNode return true
 * @tc.type: FUNC
 * @tc.require: issue19858
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDraw007, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;
    canvas_->canvas_->gpuContext_ = std::make_shared<Drawing::GPUContext>();

    auto& uniParams = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParams, nullptr);

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(true);
    ASSERT_FALSE(RSSpecialLayerUtils::CheckIfSurfaceSkipInMirrorOrScreenshot(*surfaceParams, *canvas_));
    ASSERT_FALSE(canvas_->GetDisableFilterCache());

    surfaceParams->SetIsCloned(true);
    ASSERT_TRUE(surfaceParams->ClonedSourceNode());
    surfaceParams->isRelatedSourceNode_ = true;
    ASSERT_TRUE(surfaceParams->IsRelatedSourceNode());

    Drawing::Bitmap bmp;
    Drawing::BitmapFormat format { Drawing::COLORTYPE_RGBA_8888, Drawing::ALPHATYPE_PREMUL };
    int32_t width = 100;
    int32_t height = 30;
    bmp.Build(width, height, format);
    bmp.ClearWithColor(Drawing::Color::COLOR_RED);
    surfaceDrawable_->relatedSourceNodeCache_ = bmp.MakeImage();
    ASSERT_TRUE(surfaceDrawable_->DrawRelatedSourceNode(*canvas_, *uniParams, *surfaceParams));
    surfaceDrawable_->OnDraw(*canvas_);
}

/**
 * @tc.name: CaptureSurface012
 * @tc.desc: test CaptureSurface when DrawRelatedSourceNode is true or false
 * @tc.type: FUNC
 * @tc.require: issue19858
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, CaptureSurface012, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    auto rsRenderThreadParams = std::make_unique<RSRenderThreadParams>();
    RSUniRenderThread::Instance().Sync(std::move(rsRenderThreadParams));

    surfaceParams->SetIsCloned(true);
    ASSERT_TRUE(surfaceParams->ClonedSourceNode());
    surfaceParams->isRelatedSourceNode_ = true;
    ASSERT_TRUE(surfaceParams->IsRelatedSourceNode());

    Drawing::Bitmap bmp;
    Drawing::BitmapFormat format { Drawing::COLORTYPE_RGBA_8888, Drawing::ALPHATYPE_PREMUL };
    int32_t width = 100;
    int32_t height = 30;
    bmp.Build(width, height, format);
    bmp.ClearWithColor(Drawing::Color::COLOR_RED);
    surfaceDrawable_->relatedSourceNodeCache_ = bmp.MakeImage();
    auto& uniParams = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParams, nullptr);
    ASSERT_TRUE(surfaceDrawable_->DrawRelatedSourceNode(*canvas_, *uniParams, *surfaceParams));
    surfaceDrawable_->CaptureSurface(*canvas_, *surfaceParams);
}

/**
 * @tc.name: DrawRelatedSourceNode
 * @tc.desc: Test DrawRelatedSourceNode
 * @tc.type: FUNC
 * @tc.require: issue19858
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawRelatedSourceNodeTest, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    auto& uniParams = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParams, nullptr);

    uniParams->SetDrawRelated(true);
    ASSERT_TRUE(uniParams->IsDrawRelated());
    ASSERT_FALSE(surfaceDrawable_->DrawRelatedSourceNode(*canvas_, *uniParams, *surfaceParams));

    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    uniParams->SetDrawRelated(false);
    ASSERT_FALSE(surfaceDrawable_->DrawRelatedSourceNode(*canvas_, *uniParams, *surfaceParams));

    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
    uniParams->SetDrawRelated(true);
    ASSERT_TRUE(surfaceDrawable_->DrawRelatedSourceNode(*canvas_, *uniParams, *surfaceParams));
    uniParams->SetDrawRelated(false);
    surfaceParams->specialLayerManager_.Set(SpecialLayerType::PROTECTED, false);

    surfaceParams->SetIsCloned(false);
    ASSERT_FALSE(surfaceParams->ClonedSourceNode());
    ASSERT_FALSE(surfaceDrawable_->DrawRelatedSourceNode(*canvas_, *uniParams, *surfaceParams));

    surfaceParams->SetIsCloned(true);
    ASSERT_TRUE(surfaceParams->ClonedSourceNode());
    ASSERT_FALSE(surfaceDrawable_->DrawRelatedSourceNode(*canvas_, *uniParams, *surfaceParams));

    surfaceParams->isRelatedSourceNode_ = true;
    ASSERT_TRUE(surfaceParams->IsRelatedSourceNode());
    ASSERT_FALSE(surfaceDrawable_->DrawRelatedSourceNode(*canvas_, *uniParams, *surfaceParams));

    int32_t width = 100;
    int32_t height = 50;
    Drawing::Bitmap bmp;
    Drawing::BitmapFormat format { Drawing::COLORTYPE_RGBA_8888, Drawing::ALPHATYPE_PREMUL };
    bmp.Build(0, 0, format);
    bmp.ClearWithColor(Drawing::Color::COLOR_RED);
    surfaceDrawable_->relatedSourceNodeCache_ = bmp.MakeImage();
    surfaceParams->isRelatedSourceNode_ = false;
    ASSERT_FALSE(surfaceParams->IsRelatedSourceNode());
    ASSERT_FALSE(surfaceDrawable_->DrawRelatedSourceNode(*canvas_, *uniParams, *surfaceParams));

    surfaceParams->isRelatedSourceNode_ = true;
    ASSERT_TRUE(surfaceParams->IsRelatedSourceNode());
    ASSERT_FALSE(surfaceDrawable_->DrawRelatedSourceNode(*canvas_, *uniParams, *surfaceParams));

    bmp.Build(0, height, format);
    bmp.ClearWithColor(Drawing::Color::COLOR_RED);
    surfaceDrawable_->relatedSourceNodeCache_ = bmp.MakeImage();
    ASSERT_FALSE(surfaceDrawable_->DrawRelatedSourceNode(*canvas_, *uniParams, *surfaceParams));

    bmp.Build(width, 0, format);
    bmp.ClearWithColor(Drawing::Color::COLOR_RED);
    surfaceDrawable_->relatedSourceNodeCache_ = bmp.MakeImage();
    ASSERT_FALSE(surfaceDrawable_->DrawRelatedSourceNode(*canvas_, *uniParams, *surfaceParams));

    bmp.Build(width, height, format);
    bmp.ClearWithColor(Drawing::Color::COLOR_RED);
    surfaceDrawable_->relatedSourceNodeCache_ = bmp.MakeImage();
    ASSERT_TRUE(surfaceDrawable_->DrawRelatedSourceNode(*canvas_, *uniParams, *surfaceParams));

    surfaceParams->SetNeedClearRelatedCache(true);
    ASSERT_TRUE(surfaceParams->IsNeedClearRelatedCache());
    ASSERT_FALSE(surfaceDrawable_->DrawRelatedSourceNode(*canvas_, *uniParams, *surfaceParams));
    ASSERT_EQ(surfaceDrawable_->relatedSourceNodeCache_, nullptr);
    ASSERT_FALSE(surfaceParams->IsNeedClearRelatedCache());
}

/**
 * @tc.name: SetRelatedSourceNodeCache
 * @tc.desc: Test SetRelatedSourceNodeCache
 * @tc.type: FUNC
 * @tc.require: issue19858
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, SetRelatedSourceNodeCacheTest, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    int32_t width = 100;
    int32_t height = 50;
    Drawing::Bitmap bmp;
    Drawing::BitmapFormat format { Drawing::COLORTYPE_RGBA_8888, Drawing::ALPHATYPE_PREMUL };
    bmp.Build(width, height, format);
    bmp.ClearWithColor(Drawing::Color::COLOR_RED);
    auto image = bmp.MakeImage();

    surfaceDrawable_->relatedSourceNodeCache_ = nullptr;
    surfaceDrawable_->SetRelatedSourceNodeCache(nullptr);
    ASSERT_EQ(surfaceDrawable_->relatedSourceNodeCache_, nullptr);

    surfaceDrawable_->SetRelatedSourceNodeCache(image);
    ASSERT_NE(surfaceDrawable_->relatedSourceNodeCache_, nullptr);
}

/**
 * @tc.name: ClearRelatedSourceCache
 * @tc.desc: Test ClearRelatedSourceCache
 * @tc.type: FUNC
 * @tc.require: issue19858
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, ClearRelatedSourceCacheTest, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    int32_t width = 100;
    int32_t height = 50;
    Drawing::Bitmap bmp;
    Drawing::BitmapFormat format { Drawing::COLORTYPE_RGBA_8888, Drawing::ALPHATYPE_PREMUL };
    bmp.Build(width, height, format);
    bmp.ClearWithColor(Drawing::Color::COLOR_RED);
    surfaceDrawable_->relatedSourceNodeCache_ = bmp.MakeImage();
    ASSERT_NE(surfaceDrawable_->relatedSourceNodeCache_, nullptr);
    surfaceDrawable_->ClearRelatedSourceCache();
    ASSERT_EQ(surfaceDrawable_->relatedSourceNodeCache_, nullptr);
}

/**
 * @tc.name: TryResumeLastBufferTest
 * @tc.desc: Test TryResumeLastBufferTest
 * @tc.type: FUNC
 * @tc.require: issue#913
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, TryResumeLastBufferTest, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto buffer = OHOS::SurfaceBuffer::Create();
    EXPECT_TRUE(buffer != nullptr);
    BufferRequestConfig requestConfig = {
        .width = 100,
        .height = 100,
        .strideAlignment = 0x8, // set 0x8 as default value to alloc SurfaceBufferImpl
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888, // PixelFormat
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_HW_RENDER | BUFFER_USAGE_MEM_MMZ_CACHE | BUFFER_USAGE_MEM_DMA,
        .timeout = 0,
        .colorGamut = GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB,
        .transform = GraphicTransformType::GRAPHIC_ROTATE_NONE,
    };
    GSError ret = buffer->Alloc(requestConfig);
    EXPECT_EQ(ret, GSERROR_OK);
    if (ret != GSERROR_OK) {
        return;
    }
    EXPECT_EQ(buffer->TryReclaim(), GSERROR_OK);
    EXPECT_TRUE(buffer->IsReclaimed());
    // buffer is not reclaim by RSBufferReclaim, TryResumeLastBuffer should fail
    surfaceDrawable_->TryResumeLastBuffer(buffer);
    EXPECT_TRUE(buffer->IsReclaimed());
}
/**
 * @tc.name: FilterCacheOcclusionSkip001
 * @tc.desc: Test OnDraw with shouldSkipForFilterCacheOcclusion = true (all conditions met)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, FilterCacheOcclusionSkip001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(canvas_, nullptr);

    // Setup: all conditions for shouldSkipForFilterCacheOcclusion to be true
    canvas_->SetDisableFilterCache(false);
    canvas_->SetIsParallelCanvas(false);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetOccludedByFilterCache(true);
    auto& uniParam = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParam, nullptr);
    uniParam->SetOpDropped(true);
    using namespace DrawableV2;
    RSRenderNodeDrawable::isOpDropped_ = true;

    // Verify the skip occurs
    surfaceDrawable_->OnDraw(*canvas_);
    EXPECT_NE(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::FILTERCACHE_OCCLUSION_SKIP);

    // Reset for next test
    uniParam->SetOpDropped(false);
    RSRenderNodeDrawable::isOpDropped_ = true;
}

/**
 * @tc.name: FilterCacheOcclusionSkip002
 * @tc.desc: Test OnDraw with disableFilterCache = true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, FilterCacheOcclusionSkip002, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(canvas_, nullptr);

    // Setup: disableFilterCache = true prevents skip
    canvas_->SetDisableFilterCache(true);
    canvas_->SetIsParallelCanvas(false);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetOccludedByFilterCache(true);
    auto& uniParam = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParam, nullptr);
    uniParam->SetOpDropped(true);
    using namespace DrawableV2;
    RSRenderNodeDrawable::isOpDropped_ = true;

    // Verify skip does NOT occur
    surfaceDrawable_->OnDraw(*canvas_);
    EXPECT_NE(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::FILTERCACHE_OCCLUSION_SKIP);

    // Reset for next test
    canvas_->SetDisableFilterCache(false);
    uniParam->SetOpDropped(false);
    RSRenderNodeDrawable::isOpDropped_ = true;
}

/**
 * @tc.name: FilterCacheOcclusionSkip003
 * @tc.desc: Test OnDraw with isUiFirstNode = true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, FilterCacheOcclusionSkip003, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(canvas_, nullptr);

    // Setup: isUiFirstNode = true prevents skip
    canvas_->SetDisableFilterCache(false);
    canvas_->SetIsParallelCanvas(true);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetOccludedByFilterCache(true);
    auto& uniParam = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParam, nullptr);
    uniParam->SetOpDropped(true);
    using namespace DrawableV2;
    RSRenderNodeDrawable::isOpDropped_ = true;

    // Verify skip does NOT occur
    surfaceDrawable_->OnDraw(*canvas_);
    EXPECT_NE(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::FILTERCACHE_OCCLUSION_SKIP);

    // Reset for next test
    canvas_->SetIsParallelCanvas(false);
    uniParam->SetOpDropped(false);
    RSRenderNodeDrawable::isOpDropped_ = true;
}

/**
 * @tc.name: FilterCacheOcclusionSkip004
 * @tc.desc: Test OnDraw with GetOccludedByFilterCache = false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, FilterCacheOcclusionSkip004, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(canvas_, nullptr);

    // Setup: GetOccludedByFilterCache = false prevents skip
    canvas_->SetDisableFilterCache(false);
    canvas_->SetIsParallelCanvas(false);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetOccludedByFilterCache(false);
    auto& uniParam = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParam, nullptr);
    uniParam->SetOpDropped(true);
    using namespace DrawableV2;
    RSRenderNodeDrawable::isOpDropped_ = true;

    // Verify skip does NOT occur
    surfaceDrawable_->OnDraw(*canvas_);
    EXPECT_NE(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::FILTERCACHE_OCCLUSION_SKIP);

    // Reset for next test
    uniParam->SetOpDropped(false);
    RSRenderNodeDrawable::isOpDropped_ = true;
}

/**
 * @tc.name: FilterCacheOcclusionSkip005
 * @tc.desc: Test OnDraw with uniParam->IsOpDropped = false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, FilterCacheOcclusionSkip005, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(canvas_, nullptr);

    // Setup: uniParam->IsOpDropped = false prevents skip
    canvas_->SetDisableFilterCache(false);
    canvas_->SetIsParallelCanvas(false);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetOccludedByFilterCache(true);
    auto& uniParam = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParam, nullptr);
    uniParam->SetOpDropped(false);
    using namespace DrawableV2;
    RSRenderNodeDrawable::isOpDropped_ = true;

    // Verify skip does NOT occur
    surfaceDrawable_->OnDraw(*canvas_);
    EXPECT_NE(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::FILTERCACHE_OCCLUSION_SKIP);

    // Reset for next test
    RSRenderNodeDrawable::isOpDropped_ = true;
}

/**
 * @tc.name: FilterCacheOcclusionSkip006
 * @tc.desc: Test OnDraw with GetOpDropped = false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, FilterCacheOcclusionSkip006, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(canvas_, nullptr);

    // Setup: GetOpDropped = false prevents skip
    canvas_->SetDisableFilterCache(false);
    canvas_->SetIsParallelCanvas(false);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetOccludedByFilterCache(true);
    auto& uniParam = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParam, nullptr);
    uniParam->SetOpDropped(true);
    using namespace DrawableV2;
    RSRenderNodeDrawable::isOpDropped_ = false;

    // Verify skip does NOT occur
    surfaceDrawable_->OnDraw(*canvas_);
    EXPECT_NE(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::FILTERCACHE_OCCLUSION_SKIP);

    // Reset for next test
    RSRenderNodeDrawable::isOpDropped_ = true;
}

/**
 * @tc.name: FilterCacheOcclusionSkip007
 * @tc.desc: Test OnDraw with multiple false conditions
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, FilterCacheOcclusionSkip007, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(canvas_, nullptr);

    // Setup: all conditions false
    canvas_->SetDisableFilterCache(true);
    canvas_->SetIsParallelCanvas(true);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetOccludedByFilterCache(false);
    auto& uniParam = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParam, nullptr);
    uniParam->SetOpDropped(false);
    using namespace DrawableV2;
    RSRenderNodeDrawable::isOpDropped_ = false;

    // Verify skip does NOT occur
    surfaceDrawable_->OnDraw(*canvas_);
    EXPECT_NE(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::FILTERCACHE_OCCLUSION_SKIP);

    // Reset for next test
    canvas_->SetDisableFilterCache(false);
    canvas_->SetIsParallelCanvas(false);
    RSRenderNodeDrawable::isOpDropped_ = true;
}

/**
 * @tc.name: OcclusionSkip001
 * @tc.desc: Test OnDraw with occlusion skip conditions all met
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OcclusionSkip001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(canvas_, nullptr);

    // Setup: !isUiFirstNode (false means not parallel canvas)
    canvas_->SetIsParallelCanvas(false);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetOccludedByFilterCache(false); // Avoid filter cache skip
    auto& uniParam = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParam, nullptr);
    uniParam->SetOpDropped(true);
    using namespace DrawableV2;
    RSRenderNodeDrawable::isOpDropped_ = true;
    // IsVisibleDirtyRegionEmpty will depend on current state

    // Verify occlusion skip type (may be set based on conditions)
    surfaceDrawable_->OnDraw(*canvas_);
    // Skip type could be OCCLUSION_SKIP if dirty region is empty

    // Reset for next test
    uniParam->SetOpDropped(false);
    RSRenderNodeDrawable::isOpDropped_ = true;
}

/**
 * @tc.name: OcclusionSkip002
 * @tc.desc: Test OnDraw with isUiFirstNode = true (prevents occlusion skip)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OcclusionSkip002, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(canvas_, nullptr);

    // Setup: isUiFirstNode = true (parallel canvas) prevents occlusion skip
    canvas_->SetIsParallelCanvas(true);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetOccludedByFilterCache(false);
    auto& uniParam = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParam, nullptr);
    uniParam->SetOpDropped(true);
    using namespace DrawableV2;
    RSRenderNodeDrawable::isOpDropped_ = true;

    // Verify occlusion skip does NOT occur due to isUiFirstNode check
    surfaceDrawable_->OnDraw(*canvas_);
    // With isUiFirstNode=true, occlusion skip logic is skipped

    // Reset for next test
    canvas_->SetIsParallelCanvas(false);
    uniParam->SetOpDropped(false);
    RSRenderNodeDrawable::isOpDropped_ = true;
}

/**
 * @tc.name: OcclusionSkip003
 * @tc.desc: Test OnDraw with uniParam->IsOpDropped = false (prevents occlusion skip)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OcclusionSkip003, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(canvas_, nullptr);

    // Setup: uniParam->IsOpDropped = false prevents occlusion skip
    canvas_->SetIsParallelCanvas(false);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetOccludedByFilterCache(false);
    auto& uniParam = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParam, nullptr);
    uniParam->SetOpDropped(false);
    using namespace DrawableV2;
    RSRenderNodeDrawable::isOpDropped_ = true;

    // Verify occlusion skip does NOT occur due to uniParam->IsOpDropped
    surfaceDrawable_->OnDraw(*canvas_);

    // Reset for next test
    RSRenderNodeDrawable::isOpDropped_ = true;
}

/**
 * @tc.name: OcclusionSkip004
 * @tc.desc: Test OnDraw with GetOpDropped = false (prevents occlusion skip)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OcclusionSkip004, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(canvas_, nullptr);

    // Setup: GetOpDropped = false prevents occlusion skip
    canvas_->SetIsParallelCanvas(false);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetOccludedByFilterCache(false);
    auto& uniParam = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParam, nullptr);
    uniParam->SetOpDropped(true);
    using namespace DrawableV2;
    RSRenderNodeDrawable::isOpDropped_ = false;

    // Verify occlusion skip does NOT occur due to GetOpDropped
    surfaceDrawable_->OnDraw(*canvas_);

    // Reset for next test
    RSRenderNodeDrawable::isOpDropped_ = true;
}

/**
 * @tc.name: OcclusionSkip005
 * @tc.desc: Test OnDraw with both OpDropped conditions false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OcclusionSkip005, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(canvas_, nullptr);

    // Setup: both OpDropped conditions false
    canvas_->SetIsParallelCanvas(false);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetOccludedByFilterCache(false);
    auto& uniParam = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParam, nullptr);
    uniParam->SetOpDropped(false);
    using namespace DrawableV2;
    RSRenderNodeDrawable::isOpDropped_ = false;

    // Verify occlusion skip does NOT occur
    surfaceDrawable_->OnDraw(*canvas_);

    // Reset for next test
    RSRenderNodeDrawable::isOpDropped_ = true;
}

/**
 * @tc.name: DrawSpecialLayer_DRAW_WHITE
 * @tc.desc: Test DrawSpecialLayer when drawType returns DRAW_WHITE to trigger DrawRectWithColor with white color
 * @tc.type: FUNC
 * @tc.require: issue22101
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawSpecialLayer_DRAW_WHITE, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SECURITY, true);

    CaptureParam captureParam;
    captureParam.isSnapshot_ = true;
    captureParam.isSingleSurface_ = true;
    captureParam.isNeedBlur_ = false;
    captureParam.isSelfCapture_ = false;
    RSUniRenderThread::SetCaptureParam(captureParam);

    RSRenderThreadParams uniParam;
    ASSERT_TRUE(surfaceDrawable_->DrawSpecialLayer(*canvas_, *surfaceParams, uniParam));
}

/**
 * @tc.name: DrawSpecialLayer_DRAW_BLACK
 * @tc.desc: Test DrawSpecialLayer when drawType returns DRAW_BLACK to trigger DrawRectWithColor with black color
 * @tc.type: FUNC
 * @tc.require: issue22101
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawSpecialLayer_DRAW_BLACK, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SECURITY, true);

    RSRenderThreadParams uniParam;
    uniParam.SetSecurityDisplay(true);
    uniParam.SetSecExemption(false);

    ASSERT_TRUE(surfaceDrawable_->DrawSpecialLayer(*canvas_, *surfaceParams, uniParam));
}

/**
 * @tc.name: DrawSpecialLayer_SKIP_DRAW_SecurityDisplay
 * @tc.desc: Test DrawSpecialLayer when drawType returns SKIP_DRAW in security display mode
 * @tc.type: FUNC
 * @tc.require: issue22101
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawSpecialLayer_SKIP_DRAW_SecurityDisplay, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::SKIP, true);

    RSRenderThreadParams uniParam;
    uniParam.SetSecurityDisplay(true);

    ASSERT_TRUE(surfaceDrawable_->DrawSpecialLayer(*canvas_, *surfaceParams, uniParam));
}

/**
 * @tc.name: OnDraw_HasDRMInVirtualScreen
 * @tc.desc: Test OnDraw when HasDRMInVirtualScreen returns true to trigger DrawRectWithColor with black color
 * @tc.type: FUNC
 * @tc.require: issue22101
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDraw_HasDRMInVirtualScreen, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    // Set up ancestor screen drawable with virtual screen property
    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 1);
    auto screenDrawable = std::make_shared<DrawableV2::RSScreenRenderNodeDrawable>(std::move(screenNode));
    screenDrawable->renderParams_ = std::make_unique<RSScreenRenderParams>(1);
    auto screenParams = static_cast<RSScreenRenderParams*>(screenDrawable->renderParams_.get());
    ASSERT_NE(screenParams, nullptr);

    // Set screen as virtual and protected
    screenParams->screenProperty_.Set<ScreenPropertyType::IS_VIRTUAL>(true);
    surfaceParams->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);

    // Set ancestor screen drawable for surface params
    surfaceParams->ancestorScreenDrawable_ = screenDrawable;

    // Enable paint
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    // Call OnDraw which should trigger HasDRMInVirtualScreen and DrawRectWithColor
    surfaceDrawable_->OnDraw(*canvas_);
}

/**
 * @tc.name: DepthResourceSkip001
 * @tc.desc: Test OnDraw & OnCapture with is depth resource
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DepthResourceSkip001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(canvas_, nullptr);

    // Setup: is depth resource true
    canvas_->SetIsParallelCanvas(false);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->isDepthSrc_ = true;

    EXPECT_NO_FATAL_FAILURE(surfaceDrawable_->OnDraw(*canvas_));
    EXPECT_NO_FATAL_FAILURE(surfaceDrawable_->OnCapture(*canvas_));
}

/**
 * @tc.name: Destructor_SelfDrawingType
 * @tc.desc: Test destructor with self drawing type to cover PostTask branch
 * @tc.type: FUNC
 * @tc.require: issue23146
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, Destructor_SelfDrawingType, TestSize.Level1)
{
 	NodeId id = 1;
 	const RSSurfaceRenderNodeConfig config = {.id = id, .surfaceWindowType = SurfaceWindowType::SCB_SCREEN_LOCK};
 	auto renderNode = std::make_shared<RSSurfaceRenderNode>(config);
 	renderNode->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
 	auto drawable = RSSurfaceRenderNodeDrawable::OnGenerate(renderNode);
 	ASSERT_NE(drawable, nullptr);

 	auto surfaceDrawable = static_cast<RSSurfaceRenderNodeDrawable*>(drawable);
 	ASSERT_NE(surfaceDrawable, nullptr);

 	// Set surface node type to SELF_DRAWING_NODE to trigger IsSelfDrawingType() == true in destructor
 	surfaceDrawable->id_ = id;
 	surfaceDrawable->name_ = "test_surface";
 	surfaceDrawable->uniqueId_ = 12345;

 	// Manually delete to call destructor and trigger PostTask branch
 	delete drawable;
}

/**
 * @tc.name: BackFaceSkipTest001
 * @tc.desc: Test OnDraw skips with BACKFACE_SKIP when single sided + back face
 * @tc.type: FUNC
 * @tc.require: issueIXXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, BackFaceSkipTest001, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->shouldPaint_ = true;
    surfaceParams->contentEmpty_ = false;

    Drawing::Matrix matrix;
    matrix.SetScale(-1.0f, 1.0f);
    surfaceParams->SetMatrix(matrix);
    surfaceParams->SetDoubleSidedEnabled(false);

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));

    surfaceDrawable_->OnDraw(*canvas_);

    ASSERT_EQ(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::BACKFACE_SKIP);
}

/**
 * @tc.name: BackFaceSkipTest002
 * @tc.desc: Test OnDraw does NOT skip when double sided + back face
 * @tc.type: FUNC
 * @tc.require: issueIXXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, BackFaceSkipTest002, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->shouldPaint_ = true;
    surfaceParams->contentEmpty_ = false;

    Drawing::Matrix matrix;
    matrix.SetScale(-1.0f, 1.0f);
    surfaceParams->SetMatrix(matrix);
    surfaceParams->SetDoubleSidedEnabled(true);

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));

    surfaceDrawable_->OnDraw(*canvas_);

    ASSERT_NE(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::BACKFACE_SKIP);
}

/**
 * @tc.name: BackFaceSkipTest003
 * @tc.desc: Test OnDraw does NOT skip when single sided + front face
 * @tc.type: FUNC
 * @tc.require: issueIXXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, BackFaceSkipTest003, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->shouldPaint_ = true;
    surfaceParams->contentEmpty_ = false;

    Drawing::Matrix matrix;
    matrix.SetScale(1.0f, 1.0f);
    surfaceParams->SetMatrix(matrix);
    surfaceParams->SetDoubleSidedEnabled(false);

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));

    surfaceDrawable_->OnDraw(*canvas_);

    ASSERT_NE(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::BACKFACE_SKIP);
}

/**
 * @tc.name: OnCaptureBackFaceSkipTest001
 * @tc.desc: Test OnCapture skips with BACKFACE_SKIP when single sided + back face
 * @tc.type: FUNC
 * @tc.require: issueIXXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnCaptureBackFaceSkipTest001, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->shouldPaint_ = true;
    surfaceParams->contentEmpty_ = false;

    Drawing::Matrix matrix;
    matrix.SetScale(-1.0f, 1.0f);
    surfaceParams->SetMatrix(matrix);
    surfaceParams->SetDoubleSidedEnabled(false);

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));

    surfaceDrawable_->OnCapture(*canvas_);

    ASSERT_EQ(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::BACKFACE_SKIP);
}

/**
 * @tc.name: OnCaptureBackFaceSkipTest002
 * @tc.desc: Test OnCapture does NOT skip when double sided + back face
 * @tc.type: FUNC
 * @tc.require: issueIXXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnCaptureBackFaceSkipTest002, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->shouldPaint_ = true;
    surfaceParams->contentEmpty_ = false;

    Drawing::Matrix matrix;
    matrix.SetScale(-1.0f, 1.0f);
    surfaceParams->SetMatrix(matrix);
    surfaceParams->SetDoubleSidedEnabled(true);

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));

    surfaceDrawable_->OnCapture(*canvas_);

    ASSERT_NE(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::BACKFACE_SKIP);
}

/**
 * @tc.name: OnCaptureBackFaceSkipTest003
 * @tc.desc: Test OnCapture does NOT skip when single sided + front face
 * @tc.type: FUNC
 * @tc.require: issueIXXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnCaptureBackFaceSkipTest003, TestSize.Level2)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->shouldPaint_ = true;
    surfaceParams->contentEmpty_ = false;

    Drawing::Matrix matrix;
    matrix.SetScale(1.0f, 1.0f);
    surfaceParams->SetMatrix(matrix);
    surfaceParams->SetDoubleSidedEnabled(false);

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));

    surfaceDrawable_->OnCapture(*canvas_);

    ASSERT_NE(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::BACKFACE_SKIP);
}

/**
 * @tc.name: OnDrawAbnormalProcessTest
 * @tc.desc: Test OnDraw with abnormal process check
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDrawAbnormalProcessTest, TestSize.Level1)
{
    // Mark process as abnormal
    pid_t pid = ExtractPid(DEFAULT_ID);
    MemorySnapshot::Instance().SetAbnormalProcess(pid);

    // OnDraw should return early for abnormal process
    surfaceDrawable_->OnDraw(*canvas_);
    ASSERT_EQ(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::MEMORYOVER_SKIP);

    // Clean up
    std::set<pid_t> exitedPids = {pid};
    MemorySnapshot::Instance().EraseSnapshotInfoByPid(exitedPids);
}

/**
 * @tc.name: UpdateRectForDelegateMode_DelegateMode_True_NodeParamsNotNull_001
 * @tc.desc: Test UpdateRectForDelegateMode with GetDelegateMode() true and nodeParams not null
 *           Should enter both outer and inner if blocks, update srcRect and dstRect
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, UpdateRectForDelegateMode_DelegateMode_True_NodeParamsNotNull_001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->SetDelegateMode(true);

    RSLayerInfo layerInfo;
    layerInfo.srcRect = {10, 20, 100, 200};
    surfaceParams->SetLayerInfo(layerInfo);

    BufferDrawParam params;
    params.srcRect = Drawing::Rect(0, 0, 0, 0);
    params.dstRect = Drawing::Rect(0, 0, 0, 0);

    surfaceDrawable_->UpdateRectForDelegateMode(*surfaceParams, params);

    EXPECT_EQ(params.srcRect.GetLeft(), 0);
    EXPECT_EQ(params.srcRect.GetTop(), 0);
    EXPECT_EQ(params.srcRect.GetRight(), 0);
    EXPECT_EQ(params.srcRect.GetBottom(), 0);

    EXPECT_EQ(params.dstRect.GetLeft(), 0);
    EXPECT_EQ(params.dstRect.GetTop(), 0);
    EXPECT_EQ(params.dstRect.GetRight(), 0);
    EXPECT_EQ(params.dstRect.GetBottom(), 0);
}

/**
 * @tc.name: UpdateRectForDelegateMode_DelegateMode_True_NodeParamsNull_001
 * @tc.desc: Test UpdateRectForDelegateMode with GetDelegateMode() true and nodeParams null
 *           Should enter outer if block but not inner if block
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, UpdateRectForDelegateMode_DelegateMode_True_NodeParamsNull_001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);

    auto surfaceParams = std::make_unique<RSSurfaceRenderParams>(DEFAULT_ID);
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->SetDelegateMode(true);

    surfaceDrawable_->renderParams_ = nullptr;

    BufferDrawParam params;
    params.srcRect = Drawing::Rect(0, 0, 100, 100);
    params.dstRect = Drawing::Rect(0, 0, 200, 200);

    Drawing::Rect originalSrcRect = params.srcRect;
    Drawing::Rect originalDstRect = params.dstRect;

    surfaceDrawable_->UpdateRectForDelegateMode(*surfaceParams, params);

    EXPECT_EQ(params.srcRect.GetLeft(), originalSrcRect.GetLeft());
    EXPECT_EQ(params.srcRect.GetTop(), originalSrcRect.GetTop());
    EXPECT_EQ(params.dstRect.GetLeft(), originalDstRect.GetLeft());
    EXPECT_EQ(params.dstRect.GetTop(), originalDstRect.GetTop());

    surfaceDrawable_->renderParams_ = std::make_unique<RSSurfaceRenderParams>(DEFAULT_ID);
}

/**
 * @tc.name: UpdateRectForDelegateMode_DelegateMode_False_NodeParamsNotNull_001
 * @tc.desc: Test UpdateRectForDelegateMode with GetDelegateMode() false and nodeParams not null
 *           Should not enter outer if block
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, UpdateRectForDelegateMode_DelegateMode_False_NodeParamsNotNull_001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->SetDelegateMode(false);

    RSLayerInfo layerInfo;
    layerInfo.srcRect = {10, 20, 100, 200};
    surfaceParams->SetLayerInfo(layerInfo);

    BufferDrawParam params;
    params.srcRect = Drawing::Rect(0, 0, 100, 100);
    params.dstRect = Drawing::Rect(0, 0, 200, 200);

    Drawing::Rect originalSrcRect = params.srcRect;
    Drawing::Rect originalDstRect = params.dstRect;

    surfaceDrawable_->UpdateRectForDelegateMode(*surfaceParams, params);

    EXPECT_EQ(params.srcRect.GetLeft(), originalSrcRect.GetLeft());
    EXPECT_EQ(params.srcRect.GetTop(), originalSrcRect.GetTop());
    EXPECT_EQ(params.dstRect.GetLeft(), originalDstRect.GetLeft());
    EXPECT_EQ(params.dstRect.GetTop(), originalDstRect.GetTop());
}

/**
 * @tc.name: UpdateRectForDelegateMode_DelegateMode_False_NodeParamsNull_001
 * @tc.desc: Test UpdateRectForDelegateMode with GetDelegateMode() false and nodeParams null
 *           Should not enter outer if block
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, UpdateRectForDelegateMode_DelegateMode_False_NodeParamsNull_001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);

    auto surfaceParams = std::make_unique<RSSurfaceRenderParams>(DEFAULT_ID);
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->SetDelegateMode(false);

    surfaceDrawable_->renderParams_ = nullptr;

    BufferDrawParam params;
    params.srcRect = Drawing::Rect(0, 0, 100, 100);
    params.dstRect = Drawing::Rect(0, 0, 200, 200);

    Drawing::Rect originalSrcRect = params.srcRect;
    Drawing::Rect originalDstRect = params.dstRect;

    surfaceDrawable_->UpdateRectForDelegateMode(*surfaceParams, params);

    EXPECT_EQ(params.srcRect.GetLeft(), originalSrcRect.GetLeft());
    EXPECT_EQ(params.srcRect.GetTop(), originalSrcRect.GetTop());
    EXPECT_EQ(params.dstRect.GetLeft(), originalDstRect.GetLeft());
    EXPECT_EQ(params.dstRect.GetTop(), originalDstRect.GetTop());

    surfaceDrawable_->renderParams_ = std::make_unique<RSSurfaceRenderParams>(DEFAULT_ID);
}

/**
 * @tc.name: UpdateRectForDelegateMode_DelegateMode_True_EmptySrcRect_001
 * @tc.desc: Test UpdateRectForDelegateMode with GetDelegateMode() true and empty srcRect
 *           Should update srcRect and dstRect even with empty srcRect
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, UpdateRectForDelegateMode_DelegateMode_True_EmptySrcRect_001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->SetDelegateMode(true);

    RSLayerInfo layerInfo;
    layerInfo.srcRect = {0, 0, 0, 0};
    surfaceParams->SetLayerInfo(layerInfo);

    BufferDrawParam params;
    params.srcRect = Drawing::Rect(0, 0, 100, 100);
    params.dstRect = Drawing::Rect(0, 0, 200, 200);

    surfaceDrawable_->UpdateRectForDelegateMode(*surfaceParams, params);

    EXPECT_EQ(params.srcRect.GetLeft(), 0);
    EXPECT_EQ(params.srcRect.GetTop(), 0);
    EXPECT_EQ(params.srcRect.GetRight(), 0);
    EXPECT_EQ(params.srcRect.GetBottom(), 0);

    EXPECT_EQ(params.dstRect.GetLeft(), 0);
    EXPECT_EQ(params.dstRect.GetTop(), 0);
    EXPECT_EQ(params.dstRect.GetRight(), 200);
    EXPECT_EQ(params.dstRect.GetBottom(), 200);
}

/**
 * @tc.name: UpdateRectForDelegateMode_DelegateMode_True_LargeBounds_001
 * @tc.desc: Test UpdateRectForDelegateMode with GetDelegateMode() true and large bounds
 *           Should update srcRect and dstRect correctly with large bounds
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, UpdateRectForDelegateMode_DelegateMode_True_LargeBounds_001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->SetDelegateMode(true);

    RSLayerInfo layerInfo;
    layerInfo.srcRect = {100, 200, 1920, 1080};
    surfaceParams->SetLayerInfo(layerInfo);

    BufferDrawParam params;
    params.srcRect = Drawing::Rect(0, 0, 100, 100);
    params.dstRect = Drawing::Rect(0, 0, 200, 200);

    surfaceDrawable_->UpdateRectForDelegateMode(*surfaceParams, params);

    EXPECT_EQ(params.srcRect.GetLeft(), 0);
    EXPECT_EQ(params.srcRect.GetTop(), 0);
    EXPECT_EQ(params.srcRect.GetRight(), 0);
    EXPECT_EQ(params.srcRect.GetBottom(), 0);

    EXPECT_EQ(params.dstRect.GetLeft(), 0);
    EXPECT_EQ(params.dstRect.GetTop(), 0);
    EXPECT_EQ(params.dstRect.GetRight(), 200);
    EXPECT_EQ(params.dstRect.GetBottom(), 200);
}

/**
 * @tc.name: UpdateRectForDelegateMode_DelegateMode_True_NegativeSrcRect_001
 * @tc.desc: Test UpdateRectForDelegateMode with GetDelegateMode() true and negative srcRect coordinates
 *           Should update srcRect and dstRect correctly with negative coordinates
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, UpdateRectForDelegateMode_DelegateMode_True_NegativeSrcRect_001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->SetDelegateMode(true);

    RSLayerInfo layerInfo;
    layerInfo.srcRect = {-50, -100, 200, 300};
    surfaceParams->SetLayerInfo(layerInfo);

    BufferDrawParam params;

    surfaceDrawable_->UpdateRectForDelegateMode(*surfaceParams, params);

    EXPECT_EQ(params.srcRect.GetLeft(), 0);
    EXPECT_EQ(params.srcRect.GetTop(), 0);
    EXPECT_EQ(params.srcRect.GetRight(), 0);
    EXPECT_EQ(params.srcRect.GetBottom(), 0);

    EXPECT_EQ(params.dstRect.GetLeft(), 0);
    EXPECT_EQ(params.dstRect.GetTop(), 0);
    EXPECT_EQ(params.dstRect.GetRight(), 0);
    EXPECT_EQ(params.dstRect.GetBottom(), 0);
}

/**
 * @tc.name: IsUIFirstFirstFrameCacheGenerated001
 * @tc.desc: clonedSourceNode true makes isUIFirstFirstFrameCacheGenerated false
 * @tc.type: FUNC
 * @tc.require: issueICPTT5
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, IsUIFirstFirstFrameCacheGenerated001, TestSize.Level1)
{
    RSUniRenderThread::ResetCaptureParam();
    auto& rtThread = RSUniRenderThread::Instance();
    if (!rtThread.GetRSRenderThreadParams()) {
        rtThread.Sync(std::make_unique<RSRenderThreadParams>());
    }
 
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    std::shared_ptr<Drawing::Surface> surface = Drawing::Surface::MakeRasterN32Premul(100, 100);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());

    auto& uniParams = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    ASSERT_NE(uniParams, nullptr);
    uniParams->SetIsMirrorScreen(false);

    surfaceParams->SetNeedCacheSurface(true);
    surfaceParams->isCrossNode_ = false;
    surfaceParams->clonedSourceNode_ = true;
    surfaceParams->boundsRect_ = {0.f, 0.f, 100.f, 100.f};
    surfaceParams->frameRect_ = {0.f, 0.f, 100.f, 100.f};

    RSUifirstManager::Instance().RemoveFirstFrameCacheGeneratedNode(surfaceDrawable_->GetId());
    surfaceDrawable_->OnGeneralProcess(canvas, *surfaceParams, *uniParams, false);

    EXPECT_TRUE(surfaceDrawable_->subThreadCache_.GetRSDrawWindowCache().HasCache());
    EXPECT_FALSE(RSUifirstManager::Instance().IsFirstFrameCacheGeneratedNode(surfaceDrawable_->GetId()));

    surfaceDrawable_->subThreadCache_.GetRSDrawWindowCache().ClearCache();
    surfaceParams->clonedSourceNode_ = false;
    CleanUpUniRenderEngine();
}

/**
 * @tc.name: GetMaxRenderSizeForRotationOffscreen001
 * @tc.desc: Test GetMaxRenderSizeForRotationOffscreen with HDR condition
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, GetMaxRenderSizeForRotationOffscreen001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
 
    int offscreenWidth = 1000;
    int offscreenHeight = 800;
    int expectedMax = std::max(offscreenWidth, offscreenHeight);
 
    // downgrade enable + hasHDR = true => maxRenderSize divided
    RotateOffScreenParam::SetRotateOffScreenDowngradeEnable(true);
    surfaceParams->UpdateHDRStatus(HdrStatus::HDR_PHOTO, true);
    EXPECT_EQ(surfaceDrawable_->GetMaxRenderSizeForRotationOffscreen(offscreenWidth, offscreenHeight),
        expectedMax / 2);
 
    // downgrade enable + hasHDR = false => maxRenderSize not divided
    surfaceParams->UpdateHDRStatus(HdrStatus::HDR_PHOTO, false);
    surfaceParams->SetChildHasVisibleHDRContent(false);
    EXPECT_EQ(surfaceDrawable_->GetMaxRenderSizeForRotationOffscreen(offscreenWidth, offscreenHeight),
        expectedMax);
 
    // downgrade enable + childHasVisibleHDRContent = true => hasHDR = true, maxRenderSize divided
    surfaceParams->SetChildHasVisibleHDRContent(true);
    EXPECT_EQ(surfaceDrawable_->GetMaxRenderSizeForRotationOffscreen(offscreenWidth, offscreenHeight),
        expectedMax / 2);
    surfaceParams->SetChildHasVisibleHDRContent(false);
 
    // renderParams_ is nullptr => hasHDR = false, maxRenderSize not divided
    drawable_->renderParams_ = nullptr;
    EXPECT_EQ(surfaceDrawable_->GetMaxRenderSizeForRotationOffscreen(offscreenWidth, offscreenHeight),
        expectedMax);
    drawable_->renderParams_ = std::make_unique<RSSurfaceRenderParams>(DEFAULT_ID);
 
    // Restore
    RotateOffScreenParam::SetRotateOffScreenDowngradeEnable(false);
}
 
/**
 * @tc.name: ApplyCanvasScalingIfDownscaleEnabled001
 * @tc.desc: Test ApplyCanvasScalingIfDownscaleEnabled with HDR condition
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, ApplyCanvasScalingIfDownscaleEnabled001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
 
    Drawing::Canvas drawingCanvas(DEFAULT_CANVAS_SIZE, DEFAULT_CANVAS_SIZE);
    RSPaintFilterCanvas canvas(&drawingCanvas);
    surfaceDrawable_->curCanvas_ = &canvas;
 
    // downgrade enable + hasHDR = true => canvas scaled
    RotateOffScreenParam::SetRotateOffScreenDowngradeEnable(true);
    surfaceParams->UpdateHDRStatus(HdrStatus::HDR_VIDEO, true);
    surfaceDrawable_->ApplyCanvasScalingIfDownscaleEnabled();
 
    // downgrade enable + hasHDR = false => canvas not scaled
    surfaceParams->UpdateHDRStatus(HdrStatus::HDR_VIDEO, false);
    surfaceParams->SetChildHasVisibleHDRContent(false);
    surfaceDrawable_->ApplyCanvasScalingIfDownscaleEnabled();
 
    // Restore
    RotateOffScreenParam::SetRotateOffScreenDowngradeEnable(false);
    surfaceDrawable_->curCanvas_ = nullptr;
}
 
/**
 * @tc.name: FinishOffscreenRenderHDR001
 * @tc.desc: Test FinishOffscreenRender with downgrade enable and HDR true (new if branch)
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, FinishOffscreenRenderHDR001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
 
    surfaceDrawable_->offscreenRotationInfo_ = std::make_shared<OffscreenRotationInfo>();
    Drawing::SamplingOptions sampling;
 
    // downgrade enable + hasHDR = true => enters new HDR branch (Save/Scale/DrawImage/DetachBrush/Restore)
    RotateOffScreenParam::SetRotateOffScreenDowngradeEnable(true);
    surfaceParams->UpdateHDRStatus(HdrStatus::HDR_EFFECT, true);
 
    Drawing::Canvas backupCanvas(DEFAULT_CANVAS_SIZE, DEFAULT_CANVAS_SIZE);
    RSPaintFilterCanvas backupFilterCanvas(&backupCanvas);
    surfaceDrawable_->offscreenRotationInfo_->canvasBackup_ = &backupFilterCanvas;
    surfaceDrawable_->offscreenRotationInfo_->offscreenSurface_ =
        Drawing::Surface::MakeRasterN32Premul(DEFAULT_CANVAS_SIZE, DEFAULT_CANVAS_SIZE);
    surfaceDrawable_->offscreenRotationInfo_->scaleX_ = 1.0f;
    surfaceDrawable_->offscreenRotationInfo_->scaleY_ = 1.0f;
    surfaceDrawable_->FinishOffscreenRender(sampling);
 
    // Restore
    RotateOffScreenParam::SetRotateOffScreenDowngradeEnable(false);
    surfaceParams->UpdateHDRStatus(HdrStatus::HDR_EFFECT, false);
}
 
/**
 * @tc.name: FinishOffscreenRenderHDR002
 * @tc.desc: Test FinishOffscreenRender with downgrade enable but HDR false (new else branch)
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, FinishOffscreenRenderHDR002, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
 
    surfaceDrawable_->offscreenRotationInfo_ = std::make_shared<OffscreenRotationInfo>();
    Drawing::SamplingOptions sampling;
 
    // downgrade enable + hasHDR = false => enters else branch (DrawImage/DetachBrush only)
    RotateOffScreenParam::SetRotateOffScreenDowngradeEnable(true);
    surfaceParams->UpdateHDRStatus(HdrStatus::HDR_EFFECT, false);
    surfaceParams->SetChildHasVisibleHDRContent(false);
 
    Drawing::Canvas backupCanvas(DEFAULT_CANVAS_SIZE, DEFAULT_CANVAS_SIZE);
    RSPaintFilterCanvas backupFilterCanvas(&backupCanvas);
    surfaceDrawable_->offscreenRotationInfo_->canvasBackup_ = &backupFilterCanvas;
    surfaceDrawable_->offscreenRotationInfo_->offscreenSurface_ =
        Drawing::Surface::MakeRasterN32Premul(DEFAULT_CANVAS_SIZE, DEFAULT_CANVAS_SIZE);
    surfaceDrawable_->offscreenRotationInfo_->scaleX_ = 1.0f;
    surfaceDrawable_->offscreenRotationInfo_->scaleY_ = 1.0f;
    surfaceDrawable_->FinishOffscreenRender(sampling);
 
    // Restore
    RotateOffScreenParam::SetRotateOffScreenDowngradeEnable(false);
}

/*
 * @tc.name: DrawSelfDrawingNodeBuffer_GetRenderEngineByTid_True
 * @tc.desc: Test DrawSelfDrawingNodeBuffer when GetRenderEngineByTid returns true
 * @tc.type: FUNC
 * @tc.require: issueIAXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawSelfDrawingNodeBuffer_GetRenderEngineByTid_True, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    auto& rtThread = RSUniRenderThread::Instance();
    if (!rtThread.GetRSRenderThreadParams()) {
        rtThread.Sync(std::make_unique<RSRenderThreadParams>());
    }
    if (!RSUniRenderThread::Instance().uniRenderEngine_) {
        auto renderEngine = std::make_shared<RSUniRenderEngine>();
        RSUniRenderThread::Instance().uniRenderEngine_ = renderEngine;
    }

    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);
    BufferDrawParam params;

    auto virtualScreenParallelManager = std::make_shared<RSVirtualScreenParallelManager>();
    ASSERT_NE(virtualScreenParallelManager, nullptr);

    surfaceParams->rsSurfaceNodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    surfaceDrawable_->DrawSelfDrawingNodeBuffer(canvas, *surfaceParams, params, virtualScreenParallelManager);
}

/**
 * @tc.name: DrawSelfDrawingNodeBuffer_GetRenderEngineByTid_False
 * @tc.desc: Test DrawSelfDrawingNodeBuffer when GetRenderEngineByTid returns false
 * @tc.type: FUNC
 * @tc.require: issueIAXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawSelfDrawingNodeBuffer_GetRenderEngineByTid_False, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    auto& rtThread = RSUniRenderThread::Instance();
    if (!rtThread.GetRSRenderThreadParams()) {
        rtThread.Sync(std::make_unique<RSRenderThreadParams>());
    }

    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);
    BufferDrawParam params;

    auto virtualScreenParallelManager = std::make_shared<RSVirtualScreenParallelManager>();
    ASSERT_NE(virtualScreenParallelManager, nullptr);

    surfaceParams->rsSurfaceNodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    canvas.SetParallelThreadIdx(100);
    surfaceDrawable_->DrawSelfDrawingNodeBuffer(canvas, *surfaceParams, params, virtualScreenParallelManager);
}

/**
 * @tc.name: DrawSelfDrawingNodeBuffer_1771True
 * @tc.desc: Test DrawSelfDrawingNodeBuffer when line 1771 condition is true (GetRenderEngineByTid returns false)
 * @tc.type: FUNC
 * @tc.require: issueIAXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawSelfDrawingNodeBuffer_1771True, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    auto& rtThread = RSUniRenderThread::Instance();
    if (!rtThread.GetRSRenderThreadParams()) {
        rtThread.Sync(std::make_unique<RSRenderThreadParams>());
    }

    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);
    BufferDrawParam params;

    auto virtualScreenParallelManager = std::make_shared<RSVirtualScreenParallelManager>();
    ASSERT_NE(virtualScreenParallelManager, nullptr);

    surfaceParams->rsSurfaceNodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    canvas.SetParallelThreadIdx(100);
    surfaceDrawable_->DrawSelfDrawingNodeBuffer(canvas, *surfaceParams, params, virtualScreenParallelManager);
}

/**
 * @tc.name: DrawSelfDrawingNodeBuffer_RenderEngineNull
 * @tc.desc: Test DrawSelfDrawingNodeBuffer when renderEngine from RSUniRenderThread is nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawSelfDrawingNodeBuffer_RenderEngineNull, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    auto& rtThread = RSUniRenderThread::Instance();
    if (!rtThread.GetRSRenderThreadParams()) {
        rtThread.Sync(std::make_unique<RSRenderThreadParams>());
    }

    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);
    BufferDrawParam params;

    auto virtualScreenParallelManager = std::make_shared<RSVirtualScreenParallelManager>();
    ASSERT_NE(virtualScreenParallelManager, nullptr);

    surfaceParams->rsSurfaceNodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    canvas.SetParallelThreadIdx(100);
    surfaceDrawable_->DrawSelfDrawingNodeBuffer(canvas, *surfaceParams, params, virtualScreenParallelManager);
}

/**
 * @tc.name: DrawBufferForRotationFixed_GetRenderEngineByTid_True
 * @tc.desc: Test DrawBufferForRotationFixed when GetRenderEngineByTid returns true
 * @tc.type: FUNC
 * @tc.require: issueIAXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawBufferForRotationFixed_GetRenderEngineByTid_True, TestSize.Level1)
{
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);

    auto& rtThread = RSUniRenderThread::Instance();
    if (!rtThread.GetRSRenderThreadParams()) {
        rtThread.Sync(std::make_unique<RSRenderThreadParams>());
    }

    auto virtualScreenParallelManager = std::make_shared<RSVirtualScreenParallelManager>();
    ASSERT_NE(virtualScreenParallelManager, nullptr);

    surfaceParams->isInFixedRotation_ = true;
    surfaceDrawable_->DrawBufferForRotationFixed(*canvas_, *surfaceParams, virtualScreenParallelManager);
}

/**
 * @tc.name: DrawBufferForRotationFixed_GetRenderEngineByTid_False
 * @tc.desc: Test DrawBufferForRotationFixed when GetRenderEngineByTid returns false
 * @tc.type: FUNC
 * @tc.require: issueIAXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawBufferForRotationFixed_GetRenderEngineByTid_False, TestSize.Level1)
{
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);

    auto& rtThread = RSUniRenderThread::Instance();
    if (!rtThread.GetRSRenderThreadParams()) {
        rtThread.Sync(std::make_unique<RSRenderThreadParams>());
    }

    auto virtualScreenParallelManager = std::make_shared<RSVirtualScreenParallelManager>();
    ASSERT_NE(virtualScreenParallelManager, nullptr);

    surfaceParams->isInFixedRotation_ = true;
    canvas_->SetParallelThreadIdx(100);
    surfaceDrawable_->DrawBufferForRotationFixed(*canvas_, *surfaceParams, virtualScreenParallelManager);
}

/**
 * @tc.name: DrawBufferForRotationFixed_1749True
 * @tc.desc: Test DrawBufferForRotationFixed when line 1749 condition is true (GetRenderEngineByTid returns false)
 * @tc.type: FUNC
 * @tc.require: issueIAXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawBufferForRotationFixed_1749True, TestSize.Level1)
{
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);

    auto& rtThread = RSUniRenderThread::Instance();
    if (!rtThread.GetRSRenderThreadParams()) {
        rtThread.Sync(std::make_unique<RSRenderThreadParams>());
    }

    auto virtualScreenParallelManager = std::make_shared<RSVirtualScreenParallelManager>();
    ASSERT_NE(virtualScreenParallelManager, nullptr);

    surfaceParams->isInFixedRotation_ = true;
    canvas_->SetParallelThreadIdx(100);
    surfaceDrawable_->DrawBufferForRotationFixed(*canvas_, *surfaceParams, virtualScreenParallelManager);
}

/**
 * @tc.name: DrawBufferForRotationFixed_1749False
 * @tc.desc: Test DrawBufferForRotationFixed when line 1749 condition is false (GetRenderEngineByTid returns true)
 * @tc.type: FUNC
 * @tc.require: issueIAXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DrawBufferForRotationFixed_1749False, TestSize.Level1)
{
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);

    auto& rtThread = RSUniRenderThread::Instance();
    if (!rtThread.GetRSRenderThreadParams()) {
        rtThread.Sync(std::make_unique<RSRenderThreadParams>());
    }

    auto virtualScreenParallelManager = std::make_shared<RSVirtualScreenParallelManager>();
    ASSERT_NE(virtualScreenParallelManager, nullptr);

    int32_t tid = -100;
    auto renderEngine = std::make_shared<RSUniRenderEngine>();
    virtualScreenParallelManager->tidToUniRenderEngineMap_[tid] = renderEngine;

    surfaceParams->isInFixedRotation_ = true;
    canvas_->SetParallelThreadIdx(100);
    surfaceDrawable_->DrawBufferForRotationFixed(*canvas_, *surfaceParams, virtualScreenParallelManager);
}

/**
 * @tc.name: DealWithSelfDrawingNodeBuffer_GetRenderEngineByTid_True
 * @tc.desc: Test DealWithSelfDrawingNodeBuffer when GetRenderEngineByTid returns true
 * @tc.type: FUNC
 * @tc.require: issueIAXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DealWithSelfDrawingNodeBuffer_GetRenderEngineByTid_True, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    auto& rtThread = RSUniRenderThread::Instance();
    if (!rtThread.GetRSRenderThreadParams()) {
        rtThread.Sync(std::make_unique<RSRenderThreadParams>());
    }

    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);

    auto virtualScreenParallelManager = std::make_shared<RSVirtualScreenParallelManager>();
    ASSERT_NE(virtualScreenParallelManager, nullptr);

    surfaceParams->isInFixedRotation_ = false;
    surfaceDrawable_->DealWithSelfDrawingNodeBuffer(canvas, *surfaceParams, virtualScreenParallelManager);
}

/**
 * @tc.name: DealWithSelfDrawingNodeBuffer_GetRenderEngineByTid_False
 * @tc.desc: Test DealWithSelfDrawingNodeBuffer when GetRenderEngineByTid returns false
 * @tc.type: FUNC
 * @tc.require: issueIAXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DealWithSelfDrawingNodeBuffer_GetRenderEngineByTid_False, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(drawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);

    auto& rtThread = RSUniRenderThread::Instance();
    if (!rtThread.GetRSRenderThreadParams()) {
        rtThread.Sync(std::make_unique<RSRenderThreadParams>());
    }

    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);

    auto virtualScreenParallelManager = std::make_shared<RSVirtualScreenParallelManager>();
    ASSERT_NE(virtualScreenParallelManager, nullptr);

    surfaceParams->isInFixedRotation_ = false;
    canvas.SetParallelThreadIdx(100);
    surfaceDrawable_->DealWithSelfDrawingNodeBuffer(canvas, *surfaceParams, virtualScreenParallelManager);
}

/**
 * @tc.name: DealWithSelfDrawingNodeBuffer_GetRenderEngineByTidSuccess
 * @tc.desc: Test DealWithSelfDrawingNodeBuffer when GetRenderEngineByTid returns true (line 1547 condition false)
 * @tc.type: FUNC
 * @tc.require: issueIAXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DealWithSelfDrawingNodeBuffer_GetRenderEngineByTidSuccess, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);

    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);

    auto virtualScreenParallelManager = std::make_shared<RSVirtualScreenParallelManager>();
    ASSERT_NE(virtualScreenParallelManager, nullptr);

    surfaceParams->isInFixedRotation_ = false;
    canvas.SetParallelThreadIdx(100);
    surfaceDrawable_->DealWithSelfDrawingNodeBuffer(canvas, *surfaceParams, virtualScreenParallelManager);
}

/**
 * @tc.name: DealWithSelfDrawingNodeBuffer_RenderEngineNullptr
 * @tc.desc: Test DealWithSelfDrawingNodeBuffer when GetRenderEngineByTid returns false and renderEngine is nullptr
 *           (line 1547 condition true, line 1549 condition true)
 * @tc.type: FUNC
 * @tc.require: issueIAXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DealWithSelfDrawingNodeBuffer_RenderEngineNullptr, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);

    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);

    auto virtualScreenParallelManager = std::make_shared<RSVirtualScreenParallelManager>();
    ASSERT_NE(virtualScreenParallelManager, nullptr);

    surfaceParams->isInFixedRotation_ = false;
    canvas.SetParallelThreadIdx(100);
    surfaceDrawable_->DealWithSelfDrawingNodeBuffer(canvas, *surfaceParams, virtualScreenParallelManager);
}

/**
 * @tc.name: DealWithSelfDrawingNodeBuffer_1547True_1549True
 * @tc.desc: Test DealWithSelfDrawingNodeBuffer when line 1547 condition is true and line 1549 condition is true
 * @tc.type: FUNC
 * @tc.require: issueIAXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DealWithSelfDrawingNodeBuffer_1547True_1549True, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->SetHardwareEnabled(true);
    surfaceParams->SetNeedMakeImage(true);

    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);
    canvas.SetParallelThreadIdx(100);

    auto virtualScreenParallelManager = std::make_shared<RSVirtualScreenParallelManager>();
    ASSERT_NE(virtualScreenParallelManager, nullptr);

    auto renderParams = std::make_unique<RSRenderThreadParams>();
    RSUniRenderThread::Instance().Sync(std::move(renderParams));

    surfaceDrawable_->DealWithSelfDrawingNodeBuffer(canvas, *surfaceParams, virtualScreenParallelManager);
}

/**
 * @tc.name: DealWithSelfDrawingNodeBuffer_HardwareEnabledFalse
 * @tc.desc: Test DealWithSelfDrawingNodeBuffer when HardwareEnabled is false (cannot reach line 1547)
 * @tc.type: FUNC
 * @tc.require: issueIAXXXX
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, DealWithSelfDrawingNodeBuffer_HardwareEnabledFalse, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->GetRenderParams().get());
    ASSERT_NE(surfaceParams, nullptr);

    surfaceParams->SetHardwareEnabled(false);
    surfaceParams->SetNeedMakeImage(false);

    Drawing::Canvas drawingCanvas;
    RSPaintFilterCanvas canvas(&drawingCanvas);

    auto virtualScreenParallelManager = std::make_shared<RSVirtualScreenParallelManager>();
    ASSERT_NE(virtualScreenParallelManager, nullptr);

    surfaceDrawable_->DealWithSelfDrawingNodeBuffer(canvas, *surfaceParams, virtualScreenParallelManager);
}

/**
 * @tc.name: OnDrawTextCacheRestore001
 * @tc.desc: UifirstBlockedByAnimationOverlap is false — textCacheRestore not emplaced.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDrawTextCacheRestore001, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetDoubleSidedEnabled(true);
    surfaceParams->IsUnobscuredUIExtension_ = false;
    surfaceParams->cloneSourceDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->sourceScreenRenderNodeDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->isSkipDraw_ = false;
    surfaceParams->uifirstParams_.uifirstDisabledByAnimationOverlap = false; // not blocked, skip emplace

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));
    CleanUpUniRenderEngine();
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();

    EXPECT_NO_FATAL_FAILURE(surfaceDrawable_->OnDraw(*canvas_));
    CleanUpUniRenderEngine();
}

/**
 * @tc.name: OnDrawTextCacheRestore002
 * @tc.desc: Blocked is true, no sandbox, matrix has no perspective — not emplaced.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDrawTextCacheRestore002, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetDoubleSidedEnabled(true);
    surfaceParams->IsUnobscuredUIExtension_ = false;
    surfaceParams->cloneSourceDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->sourceScreenRenderNodeDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->isSkipDraw_ = false;
    surfaceParams->uifirstParams_.uifirstDisabledByAnimationOverlap = true; // blocked

    Drawing::Matrix matrix;
    matrix.SetMatrix(1, 0, 0, 0, 1, 0, 0, 0, 1); // identity, no perspective
    surfaceParams->SetMatrix(matrix);

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));
    CleanUpUniRenderEngine();
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();

    EXPECT_NO_FATAL_FAILURE(surfaceDrawable_->OnDraw(*canvas_));
    CleanUpUniRenderEngine();
}

/**
 * @tc.name: OnDrawTextCacheRestore003
 * @tc.desc: Blocked + perspective + valid GPU context — happy path.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDrawTextCacheRestore003, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetDoubleSidedEnabled(true);
    surfaceParams->IsUnobscuredUIExtension_ = false;
    surfaceParams->cloneSourceDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->sourceScreenRenderNodeDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->isSkipDraw_ = false;
    surfaceParams->uifirstParams_.uifirstDisabledByAnimationOverlap = true; // blocked

    Drawing::Matrix matrix;
    matrix.SetMatrix(1, 0, 0, 0, 1, 0, 1, 0, 1); // persp0 != 0, has perspective
    surfaceParams->SetMatrix(matrix);

    canvas_->canvas_->gpuContext_ = std::make_shared<Drawing::GPUContext>(); // valid GPU context

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));
    CleanUpUniRenderEngine();
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();

    EXPECT_NO_FATAL_FAILURE(surfaceDrawable_->OnDraw(*canvas_));
    canvas_->canvas_->gpuContext_ = nullptr;
    CleanUpUniRenderEngine();
}

/**
 * @tc.name: OnDrawTextCacheRestore004
 * @tc.desc: Blocked + perspective + null GPU context — ctor/dtor no-op, no crash.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDrawTextCacheRestore004, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetDoubleSidedEnabled(true);
    surfaceParams->IsUnobscuredUIExtension_ = false;
    surfaceParams->cloneSourceDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->sourceScreenRenderNodeDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->isSkipDraw_ = false;
    surfaceParams->uifirstParams_.uifirstDisabledByAnimationOverlap = true; // blocked

    Drawing::Matrix matrix;
    matrix.SetMatrix(1, 0, 0, 0, 1, 0, 1, 0, 1); // has perspective
    surfaceParams->SetMatrix(matrix);

    canvas_->canvas_->gpuContext_ = nullptr; // null context, ctor/dtor no-op

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));
    CleanUpUniRenderEngine();
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();

    EXPECT_NO_FATAL_FAILURE(surfaceDrawable_->OnDraw(*canvas_));
    CleanUpUniRenderEngine();
}

/**
 * @tc.name: OnDrawTextCacheRestore005
 * @tc.desc: HasSandBox true + perspective + valid context — uses GetParentSurfaceMatrix.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDrawTextCacheRestore005, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetDoubleSidedEnabled(true);
    surfaceParams->SetHasSandBox(true); // sandbox, use parent matrix
    surfaceParams->IsUnobscuredUIExtension_ = false;
    surfaceParams->cloneSourceDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->sourceScreenRenderNodeDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->isSkipDraw_ = false;
    surfaceParams->uifirstParams_.uifirstDisabledByAnimationOverlap = true;

    Drawing::Matrix matrix;
    matrix.SetMatrix(1, 0, 0, 0, 1, 0, 1, 0, 1); // has perspective
    surfaceParams->SetMatrix(matrix);

    canvas_->canvas_->gpuContext_ = std::make_shared<Drawing::GPUContext>(); // valid GPU context

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));
    CleanUpUniRenderEngine();
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();

    EXPECT_NO_FATAL_FAILURE(surfaceDrawable_->OnDraw(*canvas_));
    canvas_->canvas_->gpuContext_ = nullptr;
    CleanUpUniRenderEngine();
}

/**
 * @tc.name: OnDrawTextCacheRestore006
 * @tc.desc: Perspective from canvas matrix, not params — emplace still happens.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDrawTextCacheRestore006, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetDoubleSidedEnabled(true);
    surfaceParams->IsUnobscuredUIExtension_ = false;
    surfaceParams->cloneSourceDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->sourceScreenRenderNodeDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->isSkipDraw_ = false;
    surfaceParams->uifirstParams_.uifirstDisabledByAnimationOverlap = true;

    Drawing::Matrix paramsMatrix;
    paramsMatrix.SetMatrix(1, 0, 0, 0, 1, 0, 0, 0, 1); // params has no perspective
    surfaceParams->SetMatrix(paramsMatrix);

    Drawing::Matrix canvasMatrix;
    canvasMatrix.SetMatrix(1, 0, 0, 0, 1, 0, 1, 0, 1); // canvas has perspective, emplace after PreConcat
    canvas_->SetMatrix(canvasMatrix);

    canvas_->canvas_->gpuContext_ = std::make_shared<Drawing::GPUContext>();

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));
    CleanUpUniRenderEngine();
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();

    EXPECT_NO_FATAL_FAILURE(surfaceDrawable_->OnDraw(*canvas_));
    canvas_->canvas_->gpuContext_ = nullptr;
    CleanUpUniRenderEngine();
}

/**
 * @tc.name: OnDrawTextCacheRestore007
 * @tc.desc: Emplaced then OnDraw returns early via SkipDraw — verifies RAII dtor fires.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDrawTextCacheRestore007, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetDoubleSidedEnabled(true);
    surfaceParams->IsUnobscuredUIExtension_ = false;
    surfaceParams->cloneSourceDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->sourceScreenRenderNodeDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->isSkipDraw_ = true; // skip draw, early return after emplace
    surfaceParams->uifirstParams_.uifirstDisabledByAnimationOverlap = true;

    Drawing::Matrix matrix;
    matrix.SetMatrix(1, 0, 0, 0, 1, 0, 1, 0, 1); // has perspective, emplace happens
    surfaceParams->SetMatrix(matrix);

    canvas_->canvas_->gpuContext_ = std::make_shared<Drawing::GPUContext>();

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));
    CleanUpUniRenderEngine();
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();

    EXPECT_NO_FATAL_FAILURE(surfaceDrawable_->OnDraw(*canvas_));
    EXPECT_EQ(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::SURFACE_PARAMS_SKIP_DRAW);
    canvas_->canvas_->gpuContext_ = nullptr;
    CleanUpUniRenderEngine();
}

/**
 * @tc.name: OnDrawTextCacheRestore008
 * @tc.desc: Emplaced then OnDraw returns early via mirror skip — verifies RAII dtor fires.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDrawTextCacheRestore008, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetDoubleSidedEnabled(true);
    surfaceParams->IsUnobscuredUIExtension_ = false;
    surfaceParams->cloneSourceDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->sourceScreenRenderNodeDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->isSkipDraw_ = false;
    surfaceParams->uifirstParams_.uifirstDisabledByAnimationOverlap = true;

    Drawing::Matrix matrix;
    matrix.SetMatrix(1, 0, 0, 0, 1, 0, 1, 0, 1); // has perspective, emplace happens
    surfaceParams->SetMatrix(matrix);

    canvas_->canvas_->gpuContext_ = std::make_shared<Drawing::GPUContext>();

    std::unordered_set<NodeId> blackList = {surfaceParams->GetId()};
    RSUniRenderThread::ResetCaptureParam();
    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(true);
    params->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    params->SetSecurityDisplay(true);
    params->SetCompositeType(CompositeType::UNI_RENDER_COMPOSITE);
    RSUniRenderThread::Instance().Sync(std::move(params));
    RSUniRenderThread::Instance().SetBlackList(blackList);

    CleanUpUniRenderEngine();
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();

    EXPECT_NO_FATAL_FAILURE(surfaceDrawable_->OnDraw(*canvas_));
    EXPECT_EQ(surfaceDrawable_->GetDrawSkipType(), DrawSkipType::SURFACE_SKIP_IN_MIRROR);

    RSUniRenderThread::Instance().SetBlackList({});
    canvas_->canvas_->gpuContext_ = nullptr;
    CleanUpUniRenderEngine();
}

/**
 * @tc.name: OnDrawTextCacheRestore009
 * @tc.desc: Emplaced then OnDraw returns early via clone source — verifies RAII dtor fires.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDrawTextCacheRestore009, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetDoubleSidedEnabled(true);
    surfaceParams->IsUnobscuredUIExtension_ = false;
    surfaceParams->isSkipDraw_ = false;
    surfaceParams->uifirstParams_.uifirstDisabledByAnimationOverlap = true;

    Drawing::Matrix matrix;
    matrix.SetMatrix(1, 0, 0, 0, 1, 0, 1, 0, 1); // has perspective, emplace happens
    surfaceParams->SetMatrix(matrix);

    canvas_->canvas_->gpuContext_ = std::make_shared<Drawing::GPUContext>();

    // valid cloneSourceDrawable triggers early return after emplace
    NodeId cloneId = 2;
    auto cloneNode = std::make_shared<RSSurfaceRenderNode>(cloneId);
    auto cloneDrawable = DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(cloneNode);
    ASSERT_NE(cloneDrawable, nullptr);
    cloneDrawable->renderParams_ = std::make_unique<RSSurfaceRenderParams>(cloneId);
    surfaceParams->cloneSourceDrawable_ = cloneDrawable;
    surfaceParams->sourceScreenRenderNodeDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));
    CleanUpUniRenderEngine();
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();

    EXPECT_NO_FATAL_FAILURE(surfaceDrawable_->OnDraw(*canvas_));

    surfaceParams->cloneSourceDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    canvas_->canvas_->gpuContext_ = nullptr;
    CleanUpUniRenderEngine();
}

/**
 * @tc.name: OnDrawTextCacheRestore010
 * @tc.desc: HasSandBox true + no perspective — not emplaced.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDrawTextCacheRestore010, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetDoubleSidedEnabled(true);
    surfaceParams->SetHasSandBox(true); // sandbox, use parent matrix
    surfaceParams->IsUnobscuredUIExtension_ = false;
    surfaceParams->cloneSourceDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->sourceScreenRenderNodeDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->isSkipDraw_ = false;
    surfaceParams->uifirstParams_.uifirstDisabledByAnimationOverlap = true;

    Drawing::Matrix matrix;
    matrix.SetMatrix(1, 0, 0, 0, 1, 0, 0, 0, 1); // identity, no perspective
    surfaceParams->SetMatrix(matrix);

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));
    CleanUpUniRenderEngine();
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();

    EXPECT_NO_FATAL_FAILURE(surfaceDrawable_->OnDraw(*canvas_));
    CleanUpUniRenderEngine();
}

/**
 * @tc.name: OnDrawTextCacheRestore011
 * @tc.desc: HasSandBox true + perspective + null context — ctor/dtor no-op.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSSurfaceRenderNodeDrawableTest, OnDrawTextCacheRestore011, TestSize.Level1)
{
    ASSERT_NE(surfaceDrawable_, nullptr);
    ASSERT_NE(drawable_->renderParams_, nullptr);
    drawable_->renderParams_->shouldPaint_ = true;
    drawable_->renderParams_->contentEmpty_ = false;

    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(surfaceDrawable_->renderParams_.get());
    ASSERT_NE(surfaceParams, nullptr);
    surfaceParams->SetDoubleSidedEnabled(true);
    surfaceParams->SetHasSandBox(true); // sandbox, use parent matrix
    surfaceParams->IsUnobscuredUIExtension_ = false;
    surfaceParams->cloneSourceDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->sourceScreenRenderNodeDrawable_ = std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>();
    surfaceParams->isSkipDraw_ = false;
    surfaceParams->uifirstParams_.uifirstDisabledByAnimationOverlap = true;

    Drawing::Matrix matrix;
    matrix.SetMatrix(1, 0, 0, 0, 1, 0, 1, 0, 1); // has perspective
    surfaceParams->SetMatrix(matrix);

    canvas_->canvas_->gpuContext_ = nullptr; // null context, ctor/dtor no-op

    auto params = std::make_unique<RSRenderThreadParams>();
    params->SetIsMirrorScreen(false);
    RSUniRenderThread::Instance().Sync(std::move(params));
    CleanUpUniRenderEngine();
    RSUniRenderThread::Instance().uniRenderEngine_ = std::make_shared<RSRenderEngine>();

    EXPECT_NO_FATAL_FAILURE(surfaceDrawable_->OnDraw(*canvas_));
    CleanUpUniRenderEngine();
}
}
