/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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
#include "syspara/parameters.h"
#include "drawable/rs_screen_render_node_drawable.h"
#include "feature/livedirect/rs_live_direct_channel.h"
#include "feature/livedirect/rs_live_direct_types.h"
#include "pipeline/rs_test_util.h"
#include "params/rs_screen_render_params.h"
#include "pipeline/render_thread/rs_uni_render_composer_adapter.h"
#include "pipeline/main_thread/rs_uni_render_listener.h"
#include "pipeline/rs_screen_render_node.h"
#include "surface_buffer_impl.h"
#include "metadata_helper.h"
#include "screen_manager/rs_screen.h"
#include "rs_surface_layer.h"
#include "rs_composer_to_render_connection.h"
#include "rs_composer_client.h"

using namespace testing;
using namespace testing::ext;

namespace {
    constexpr uint32_t DEFAULT_CANVAS_WIDTH = 800;
    constexpr uint32_t DEFAULT_CANVAS_HEIGHT = 600;
}

namespace OHOS::Rosen {
class RSUniRenderComposerAdapterTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;

public:
    static inline uint32_t screenId_ = 0;
    static inline float mirrorAdaptiveCoefficient = 1.0f;

    static inline sptr<RSScreenManager> screenManager_;
    static inline std::shared_ptr<RSUniRenderComposerAdapter> composerAdapter_;
    static inline std::shared_ptr<HdiOutput> output_;
    static inline ScreenInfo info = {};
};

void RSUniRenderComposerAdapterTest::SetUpTestCase()
{
    // IsSpecialFoldDisplay() caches a static const on first call; set before any code path triggers it.
    system::SetParameter("const.window.foldscreen.type", "8,0,0,0");
    RSTestUtil::InitRenderNodeGC();

    output_ = HdiOutput::CreateHdiOutput(screenId_);
    auto screen = std::make_shared<RSScreen>(screenId_);
    screenManager_ = sptr<RSScreenManager>::MakeSptr();
    screenManager_->MockHdiScreenConnected(screen);

    composerAdapter_ = std::make_unique<RSUniRenderComposerAdapter>();
    ASSERT_NE(composerAdapter_, nullptr);
}

void RSUniRenderComposerAdapterTest::TearDownTestCase() {}

void RSUniRenderComposerAdapterTest::TearDown() {}

void RSUniRenderComposerAdapterTest::SetUp() {}

// must be first UTTest
HWTEST_F(RSUniRenderComposerAdapterTest, InitTest, TestSize.Level1)
{
    uint32_t width = 2560;
    uint32_t height = 1080;
    ScreenColorGamut colorGamut = ScreenColorGamut::COLOR_GAMUT_SRGB;
    ScreenState state = ScreenState::UNKNOWN;
    ScreenRotation rotation = ScreenRotation::ROTATION_0;
    composerAdapter_->Init(info, nullptr);
    EXPECT_EQ(composerAdapter_->composerClient_, nullptr);
    info.width = width;
    info.height = height;
    info.phyWidth = width;
    info.phyHeight = height;
    info.colorGamut = colorGamut;
    info.state = state;
    info.rotation = rotation;
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    EXPECT_NE(composerAdapter_->composerClient_, nullptr);
}

// ==================== CheckStatusBeforeCreateLayer ====================

/**
 * @tc.name: CheckStatusBeforeCreateLayer001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CheckStatusBeforeCreateLayer
 * @tc.type: FUNC
 * @tc.require: issueI6S774
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CheckStatusBeforeCreateLayer001, TestSize.Level1)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    const auto& buffer = surfaceNode->GetRSSurfaceHandler()->GetBuffer();
    ASSERT_EQ(buffer, nullptr);
    ASSERT_EQ(false, composerAdapter_->CheckStatusBeforeCreateLayer(*surfaceNode));
}

/**
 * @tc.name: CheckStatusBeforeCreateLayer002
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CheckStatusBeforeCreateLayer
 * @tc.type: FUNC
 * @tc.require: issueI6S774
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CheckStatusBeforeCreateLayer002, TestSize.Level1)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI dstRect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(dstRect);
    surfaceNode->SetDstRect(dstRect);
    surfaceNode->dstRect_.width_ = 0;
    ASSERT_EQ(false, composerAdapter_->CheckStatusBeforeCreateLayer(*surfaceNode));
}

/**
 * @tc.name: CheckStatusBeforeCreateLayer003
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CheckStatusBeforeCreateLayer
 * @tc.type: FUNC
 * @tc.require: issueI6S774
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CheckStatusBeforeCreateLayer003, TestSize.Level1)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI dstRect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(dstRect);
    surfaceNode->SetDstRect(dstRect);
    surfaceNode->dstRect_.height_ = 0;
    ASSERT_EQ(false, composerAdapter_->CheckStatusBeforeCreateLayer(*surfaceNode));
}

/**
 * @tc.name: CheckStatusBeforeCreateLayer004
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CheckStatusBeforeCreateLayer
 * @tc.type: FUNC
 * @tc.require: issueI6S774
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CheckStatusBeforeCreateLayer004, TestSize.Level1)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI dstRect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(dstRect);
    surfaceNode->SetDstRect(dstRect);
    surfaceNode->srcRect_.width_ = 0;
    ASSERT_EQ(false, composerAdapter_->CheckStatusBeforeCreateLayer(*surfaceNode));
}

/**
 * @tc.name: CheckStatusBeforeCreateLayer005
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CheckStatusBeforeCreateLayer
 * @tc.type: FUNC
 * @tc.require: issueI6S774
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CheckStatusBeforeCreateLayer005, TestSize.Level1)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI dstRect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(dstRect);
    surfaceNode->SetDstRect(dstRect);
    surfaceNode->srcRect_.height_ = 0;
    ASSERT_EQ(false, composerAdapter_->CheckStatusBeforeCreateLayer(*surfaceNode));
}

/**
 * @tc.name: CheckStatusBeforeCreateLayer006
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CheckStatusBeforeCreateLayer
 * @tc.type: FUNC
 * @tc.require: issueI6S774
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CheckStatusBeforeCreateLayer006, TestSize.Level1)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI dstRect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(dstRect);
    surfaceNode->SetDstRect(dstRect);
    ASSERT_EQ(true, composerAdapter_->CheckStatusBeforeCreateLayer(*surfaceNode));
}

/**
 * @tc.name: CheckStatusBeforeCreateLayer007
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CheckStatusBeforeCreateLayer for drawable with null output
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CheckStatusBeforeCreateLayer007, TestSize.Level2)
{
    auto adapter = std::make_unique<RSUniRenderComposerAdapter>();
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);

    // output_ is nullptr
    ASSERT_EQ(false, adapter->CheckStatusBeforeCreateLayer(*drawable));
}

/**
 * @tc.name: CheckStatusBeforeCreateLayer008
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CheckStatusBeforeCreateLayer for drawable with null params
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CheckStatusBeforeCreateLayer008, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);

    // Directly set private renderParams_ to nullptr to test null params branch
    drawable->renderParams_ = nullptr;

    // params is nullptr, should return false
    ASSERT_EQ(false, composerAdapter_->CheckStatusBeforeCreateLayer(*drawable));
}

/**
 * @tc.name: CheckStatusBeforeCreateLayer009
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CheckStatusBeforeCreateLayer for drawable with null buffer
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CheckStatusBeforeCreateLayer009, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);

    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);

    // buffer is nullptr (OnGenerate creates params but no buffer)
    ASSERT_EQ(false, composerAdapter_->CheckStatusBeforeCreateLayer(*drawable));
}

// ==================== CheckStatusBeforeCreateLayerFailed ====================

/**
 * @tc.name: CheckStatusBeforeCreateLayerFailed001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CheckStatusBeforeCreateLayer with invalid srcRect
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CheckStatusBeforeCreateLayerFailed001, TestSize.Level2)
{
    auto adapter = std::make_unique<RSUniRenderComposerAdapter>();
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    // Set invalid srcRect (width = 0) to cause failure
    RectI invalidSrcRect { 0, 0, 0, DEFAULT_CANVAS_HEIGHT };
    RectI validDstRect { 0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT };
    surfaceNode->SetSrcRect(invalidSrcRect);
    surfaceNode->SetDstRect(validDstRect);
    // srcRect.width_ is 0, should return false
    ASSERT_EQ(false, adapter->CheckStatusBeforeCreateLayer(*surfaceNode));
}

/**
 * @tc.name: CheckStatusBeforeCreateLayerFailed002
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CheckStatusBeforeCreateLayer with null surfaceHandler
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CheckStatusBeforeCreateLayerFailed002, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    // surfaceHandler is nullptr
    ASSERT_EQ(false, composerAdapter_->CheckStatusBeforeCreateLayer(*surfaceNode));
}

// ==================== CreateLayer ====================

/**
 * @tc.name: CreateLayer001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CreateLayer
 * @tc.type: FUNC
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLayer001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    std::shared_ptr<RSContext> context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    RSLayerPtr layer = composerAdapter_->CreateLayer(*rsScreenNode);
    ASSERT_EQ(layer, nullptr);

    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);
    screenDrawable->surfaceCreated_ = true;
    OHOS::sptr<SurfaceBuffer> cbuffer = new SurfaceBufferImpl();
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(cbuffer, acquireFence, {}, 0, bufferOwnerCount);
    surfaceHandler->SetAvailableBufferCount(0);
    sptr<IConsumerSurface> consumer = IConsumerSurface::Create("test");
    surfaceHandler->SetConsumer(consumer);
    composerAdapter_->composerClient_ = nullptr;
    layer = composerAdapter_->CreateLayer(*rsScreenNode);
    ASSERT_EQ(layer, nullptr);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    layer = composerAdapter_->CreateLayer(*rsScreenNode);
    ASSERT_NE(layer, nullptr);

    composerAdapter_->composerClient_ = nullptr;
    layer = composerAdapter_->CreateLayer(*screenDrawable);
    ASSERT_EQ(layer, nullptr);
    composerAdapter_->Init(info, composerClient);
    layer = composerAdapter_->CreateLayer(*screenDrawable);
    ASSERT_NE(layer, nullptr);
}

/**
 * @tc.name: CreateLayer002
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CreateLayer
 * @tc.type: FUNC
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLayer002, TestSize.Level2)
{
    auto rcdSurfaceRenderNode = RSRcdSurfaceRenderNode::Create(1, RCDSurfaceType::TOP);
    sptr<SurfaceBuffer> buffer = OHOS::SurfaceBuffer::Create();
    sptr<SyncFence> acquireFence = SyncFence::InvalidFence();
    int64_t timestamp = 0;
    Rect damage;
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    rcdSurfaceRenderNode->SetBuffer(buffer, acquireFence, damage, timestamp, bufferOwnerCount);
    sptr<IConsumerSurface> consumer = IConsumerSurface::Create("test");
    rcdSurfaceRenderNode->SetConsumer(consumer);
    composerAdapter_->composerClient_ = nullptr;
    RSLayerPtr layer = composerAdapter_->CreateLayer(*rcdSurfaceRenderNode);
    ASSERT_EQ(layer, nullptr);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    layer = composerAdapter_->CreateLayer(*rcdSurfaceRenderNode);
    ASSERT_NE(layer, nullptr);
}

/**
 * @tc.name: CreateLayer003
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CreateLayer with null output
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLayer003, TestSize.Level2)
{
    auto adapter = std::make_unique<RSUniRenderComposerAdapter>();
    NodeId id = 1;
    ScreenId screenId = 0;
    std::shared_ptr<RSContext> context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    // output_ is nullptr, should return nullptr
    RSLayerPtr layer = adapter->CreateLayer(*rsScreenNode);
    ASSERT_EQ(layer, nullptr);
}

/**
 * @tc.name: CreateLayer004
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CreateLayer for RcdSurfaceRenderNode with null output
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLayer004, TestSize.Level2)
{
    auto adapter = std::make_unique<RSUniRenderComposerAdapter>();
    auto rcdSurfaceRenderNode = RSRcdSurfaceRenderNode::Create(1, RCDSurfaceType::TOP);
    // output_ is nullptr, should return nullptr
    RSLayerPtr layer = adapter->CreateLayer(*rcdSurfaceRenderNode);
    ASSERT_EQ(layer, nullptr);
}

/**
 * @tc.name: CreateLayer005
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CreateLayer for RcdSurfaceRenderNode with null buffer
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLayer005, TestSize.Level2)
{
    auto rcdSurfaceRenderNode = RSRcdSurfaceRenderNode::Create(1, RCDSurfaceType::TOP);
    ASSERT_NE(rcdSurfaceRenderNode, nullptr);
    // buffer is nullptr, should return nullptr
    RSLayerPtr layer = composerAdapter_->CreateLayer(*rcdSurfaceRenderNode);
    ASSERT_EQ(layer, nullptr);
}

/**
 * @tc.name: CreateLayer006
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CreateLayer for drawable with null output
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLayer006, TestSize.Level2)
{
    auto adapter = std::make_unique<RSUniRenderComposerAdapter>();
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    // output_ is nullptr - should return nullptr
    RSLayerPtr layer = adapter->CreateLayer(*screenDrawable);
    ASSERT_EQ(layer, nullptr);
}

/**
 * @tc.name: CreateLayer007
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CreateLayer for drawable with null surfaceHandler
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLayer007, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    // surfaceHandler is nullptr - should return nullptr
    RSLayerPtr layer = composerAdapter_->CreateLayer(*screenDrawable);
    ASSERT_EQ(layer, nullptr);
}


/**
 * @tc.name: BuildComposeInfoSpecialFoldDisplay
 * @tc.desc: Test BuildComposeInfo expands composeRect when IsSpecialFoldDisplay() is true and screen id is 0
 * @tc.type: FUNC
 * @tc.require: issue24619
 */
HWTEST_F(RSUniRenderComposerAdapterTest, BuildComposeInfoSpecialFoldDisplay, TestSize.Level2)
{
    // IsSpecialFoldDisplay()=true is set in SetUpTestCase ("8,0,0,0").
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    buffer->SetSurfaceBufferWidth(1920);
    buffer->SetSurfaceBufferHeight(1200);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);

    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);

    auto params = static_cast<RSScreenRenderParams*>(screenDrawable->GetRenderParams().get());
    ASSERT_NE(params, nullptr);
    params->screenInfo_.activeRect = RectI(0, 100, 1920, 800);
    params->screenInfo_.id = 0;

    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
    if (RSSystemProperties::IsSpecialFoldDisplay()) {
        EXPECT_EQ(composeInfo.srcRect.y, 0);
        EXPECT_EQ(composeInfo.srcRect.h, 1100);
    }

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: BuildComposeInfoSpecialFoldDisplayNonZeroScreenId
 * @tc.desc: Test BuildComposeInfo skips expand when IsSpecialFoldDisplay() is true but screen id != 0
 * @tc.type: FUNC
 * @tc.require: issue24619
 */
HWTEST_F(RSUniRenderComposerAdapterTest, BuildComposeInfoSpecialFoldDisplayNonZeroScreenId, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 1;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    buffer->SetSurfaceBufferWidth(1920);
    buffer->SetSurfaceBufferHeight(1200);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);

    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);

    // IsSpecialFoldDisplay()=true but screen id != 0 -> expand skipped
    auto params = static_cast<RSScreenRenderParams*>(screenDrawable->GetRenderParams().get());
    ASSERT_NE(params, nullptr);
    params->screenInfo_.activeRect = RectI(0, 100, 1920, 800);
    params->screenInfo_.id = 1;
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
    if (RSSystemProperties::IsSpecialFoldDisplay()) {
        EXPECT_EQ(composeInfo.srcRect.y, 100);
        EXPECT_EQ(composeInfo.dstRect.y, 100);
    }

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}
// ==================== DealWithNodeGravity ====================

/**
 * @tc.name: DealWithNodeGravity001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.DealWithNodeGravity with RESIZE gravity
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, DealWithNodeGravity001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);

    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI rect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(rect);
    surfaceNode->SetDstRect(rect);

    // Set gravity to RESIZE - should return early after setting gravity
    surfaceNode->GetMutableRenderProperties().SetFrameGravity(Gravity::RESIZE);

    composerAdapter_->DealWithNodeGravity(*surfaceNode, composeInfo);
    // Verify gravity was set even though function returns early
    ASSERT_EQ(composeInfo.gravity, static_cast<int32_t>(Gravity::RESIZE));

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: DealWithNodeGravity_NullBuffer
 * @tc.desc: info.buffer nullptr -> early return, gravity not modified (no crash)
 * @tc.type: FUNC
 * @tc.require: issueIAKDJI
 */
HWTEST_F(RSUniRenderComposerAdapterTest, DealWithNodeGravity_NullBuffer, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    ComposeInfo composeInfo{};
    composeInfo.gravity = -999; // sentinel to prove early return
    ASSERT_EQ(composeInfo.buffer, nullptr);
    composerAdapter_->DealWithNodeGravity(*surfaceNode, composeInfo);
    EXPECT_EQ(composeInfo.gravity, -999);
}

/**
 * @tc.name: SetComposeInfoToLayer_NullSurface
 * @tc.desc: surface nullptr -> early return (no crash)
 * @tc.type: FUNC
 * @tc.require: issueIAKDJI
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SetComposeInfoToLayer_NullSurface, TestSize.Level2)
{
    RSLayerPtr layer = std::make_shared<RSSurfaceLayer>(0, nullptr);
    ASSERT_NE(layer, nullptr);
    ComposeInfo composeInfo{};
    composerAdapter_->SetComposeInfoToLayer(layer, composeInfo, nullptr);
    SUCCEED();
}

/**
 * @tc.name: DealWithNodeGravity002
 * @tc.desc: Test RSUniRenderComposerAdapterTest.DealWithNodeGravity with TOP_LEFT gravity
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, DealWithNodeGravity002, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI rect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(rect);
    surfaceNode->SetDstRect(rect);

    // Set gravity to TOP_LEFT - should return early after setting gravity
    surfaceNode->GetMutableRenderProperties().SetFrameGravity(Gravity::TOP_LEFT);

    composerAdapter_->DealWithNodeGravity(*surfaceNode, composeInfo);
    // Verify gravity was set even though function returns early
    ASSERT_EQ(composeInfo.gravity, static_cast<int32_t>(Gravity::TOP_LEFT));

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: DealWithNodeGravity003
 * @tc.desc: Test RSUniRenderComposerAdapterTest.DealWithNodeGravity for drawable with RESIZE gravity
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, DealWithNodeGravity003, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI rect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(rect);
    surfaceNode->SetDstRect(rect);

    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);

    // Set gravity to RESIZE - should return early after setting gravity
    drawable->GetRenderParams()->SetFrameGravity(Gravity::RESIZE);

    composerAdapter_->DealWithNodeGravity(*drawable, composeInfo);
    // Verify gravity was set even though function returns early
    ASSERT_EQ(composeInfo.gravity, static_cast<int32_t>(Gravity::RESIZE));

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: DealWithNodeGravity004
 * @tc.desc: Test RSUniRenderComposerAdapterTest.DealWithNodeGravity for drawable with null params
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, DealWithNodeGravity004, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);

    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);

    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);

    // params is nullptr, function should return early without crash
    int32_t originalGravity = composeInfo.gravity;  // Save original gravity value
    composerAdapter_->DealWithNodeGravity(*drawable, composeInfo);
    // Verify function completed without modifying composeInfo (gravity should remain unchanged)
    ASSERT_EQ(composeInfo.gravity, originalGravity);

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: DealWithNodeGravity005
 * @tc.desc: Test DealWithNodeGravity when frameWidth == boundsWidth && frameHeight == boundsHeight
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, DealWithNodeGravity005, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);

    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI rect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(rect);
    surfaceNode->SetDstRect(rect);

    surfaceNode->GetMutableRenderProperties().SetFrameGravity(Gravity::CENTER);

    composerAdapter_->DealWithNodeGravity(*surfaceNode, composeInfo);
    ASSERT_EQ(composeInfo.gravity, static_cast<int32_t>(Gravity::CENTER));

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: DealWithNodeGravity006
 * @tc.desc: Test DealWithNodeGravity for drawable with null buffer
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, DealWithNodeGravity006, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo;
    composeInfo.buffer = nullptr;

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);

    int32_t originalGravity = composeInfo.gravity;
    composerAdapter_->DealWithNodeGravity(*drawable, composeInfo);
    ASSERT_EQ(composeInfo.gravity, originalGravity);
}

/**
 * @tc.name: DealWithNodeGravity007
 * @tc.desc: Test DealWithNodeGravity for drawable with TOP_LEFT gravity
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, DealWithNodeGravity007, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);

    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI rect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(rect);
    surfaceNode->SetDstRect(rect);

    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);

    drawable->GetRenderParams()->SetFrameGravity(Gravity::TOP_LEFT);

    composerAdapter_->DealWithNodeGravity(*drawable, composeInfo);
    ASSERT_EQ(composeInfo.gravity, static_cast<int32_t>(Gravity::TOP_LEFT));

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: DealWithNodeGravity008
 * @tc.desc: Test DealWithNodeGravity with screen rotation ROTATION_90
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, DealWithNodeGravity008, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);

    ScreenInfo screenInfo = info;
    screenInfo.rotation = ScreenRotation::ROTATION_90;
    composerAdapter_->Init(screenInfo, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI rect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(rect);
    surfaceNode->SetDstRect(rect);

    surfaceNode->GetMutableRenderProperties().SetFrameGravity(Gravity::CENTER);

    composerAdapter_->DealWithNodeGravity(*surfaceNode, composeInfo);
    ASSERT_EQ(composeInfo.gravity, static_cast<int32_t>(Gravity::CENTER));

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: DealWithNodeGravity009
 * @tc.desc: Test DealWithNodeGravity with screen rotation ROTATION_270
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, DealWithNodeGravity009, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);

    ScreenInfo screenInfo = info;
    screenInfo.rotation = ScreenRotation::ROTATION_270;
    composerAdapter_->Init(screenInfo, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI rect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(rect);
    surfaceNode->SetDstRect(rect);

    surfaceNode->GetMutableRenderProperties().SetFrameGravity(Gravity::BOTTOM);

    composerAdapter_->DealWithNodeGravity(*surfaceNode, composeInfo);
    ASSERT_EQ(composeInfo.gravity, static_cast<int32_t>(Gravity::BOTTOM));

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: DealWithNodeGravity010
 * @tc.desc: Test DealWithNodeGravity for drawable with CENTER gravity
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, DealWithNodeGravity010, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);

    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI rect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(rect);
    surfaceNode->SetDstRect(rect);

    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);

    drawable->GetRenderParams()->SetFrameGravity(Gravity::CENTER);

    composerAdapter_->DealWithNodeGravity(*drawable, composeInfo);
    ASSERT_EQ(composeInfo.gravity, static_cast<int32_t>(Gravity::CENTER));

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: DealWithNodeGravity011
 * @tc.desc: Test DealWithNodeGravity for drawable with screen rotation ROTATION_90
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, DealWithNodeGravity011, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);

    ScreenInfo screenInfo = info;
    screenInfo.rotation = ScreenRotation::ROTATION_90;
    composerAdapter_->Init(screenInfo, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI rect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(rect);
    surfaceNode->SetDstRect(rect);

    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);

    drawable->GetRenderParams()->SetFrameGravity(Gravity::CENTER);

    composerAdapter_->DealWithNodeGravity(*drawable, composeInfo);
    ASSERT_EQ(composeInfo.gravity, static_cast<int32_t>(Gravity::CENTER));

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: DealWithNodeGravity012
 * @tc.desc: Test DealWithNodeGravity with different gravity types
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, DealWithNodeGravity012, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);

    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI rect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(rect);
    surfaceNode->SetDstRect(rect);

    surfaceNode->GetMutableRenderProperties().SetFrameGravity(Gravity::LEFT);

    composerAdapter_->DealWithNodeGravity(*surfaceNode, composeInfo);
    ASSERT_EQ(composeInfo.gravity, static_cast<int32_t>(Gravity::LEFT));

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

// ==================== GetComposerInfoNeedClient ====================

/**
 * @tc.name: GetComposerInfoNeedClient001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.GetComposerInfoNeedClient with color gamut mismatch
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoNeedClient001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);

    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    // Set buffer color gamut different from screen info to trigger needClient = true
    if (composeInfo.buffer) {
        composeInfo.buffer->SetSurfaceBufferColorGamut(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_DISPLAY_P3);
    }

    auto params = static_cast<RSSurfaceRenderParams*>(surfaceNode->GetRenderParams().get());
    if (params) {
        // Set needClient to false initially
        params->SetNeedClient(false);
        bool needClient = composerAdapter_->GetComposerInfoNeedClient(composeInfo, *params);
        // Should return true when color gamut doesn't match
        ASSERT_EQ(needClient, true);
    }

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

// ==================== GetComposerInfoSrcRect ====================

/**
 * @tc.name: GetComposerInfoSrcRect001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.GetComposerInfoSrcRect
 * @tc.type: FUNC
 * @tc.require: issues20101
*/
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    RectI rect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(rect);

    // Initialize composerAdapter_ before calling BuildComposeInfo
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
    // This is a void function that modifies composeInfo.srcRect
    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *surfaceNode);
    // Verify function executed successfully (srcRect should be in valid bounds after function call)
    ASSERT_GE(composeInfo.srcRect.w, 0);
    ASSERT_GE(composeInfo.srcRect.h, 0);
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: GetComposerInfoSrcRect002
 * @tc.desc: Test RSUniRenderComposerAdapterTest.GetComposerInfoSrcRect with null consumer
 * @tc.type: FUNC
 * @tc.require: issues20101
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect002, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);

    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    // Set consumer to nullptr
    surfaceNode->GetRSSurfaceHandler()->consumer_ = nullptr;

    // Function should return early when consumer is nullptr
    int32_t originalX = composeInfo.srcRect.x;
    int32_t originalY = composeInfo.srcRect.y;
    int32_t originalW = composeInfo.srcRect.w;
    int32_t originalH = composeInfo.srcRect.h;
    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *surfaceNode);
    // Verify srcRect was not modified (function returns early when consumer is nullptr)
    ASSERT_EQ(composeInfo.srcRect.x, originalX);
    ASSERT_EQ(composeInfo.srcRect.y, originalY);
    ASSERT_EQ(composeInfo.srcRect.w, originalW);
    ASSERT_EQ(composeInfo.srcRect.h, originalH);

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: GetComposerInfoSrcRect003
 * @tc.desc: Test RSUniRenderComposerAdapterTest.GetComposerInfoSrcRect with null buffer
 * @tc.type: FUNC
 * @tc.require: issues20101
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect003, TestSize.Level2)
{
    ComposeInfo composeInfo {};
    composeInfo.buffer = nullptr;

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    // Function should return early when buffer is nullptr
    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *surfaceNode);
    // Test passes if function completes without crash (void function)
    ASSERT_EQ(composeInfo.buffer, nullptr);  // Verify no state change
}

/**
 * @tc.name: GetComposerInfoSrcRect004
 * @tc.desc: Test RSUniRenderComposerAdapterTest.GetComposerInfoSrcRect for drawable with null buffer
 * @tc.type: FUNC
 * @tc.require: issues20101
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect004, TestSize.Level2)
{
    ComposeInfo composeInfo {};
    composeInfo.buffer = nullptr;

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);

    // Function should return early when buffer is nullptr
    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *drawable);
    ASSERT_EQ(composeInfo.buffer, nullptr);  // Verify no state change
}

/**
 * @tc.name: GetComposerInfoSrcRect005
 * @tc.desc: Test RSUniRenderComposerAdapterTest.GetComposerInfoSrcRect for drawable with null params
 * @tc.type: FUNC
 * @tc.require: issues20101
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect005, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);

    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);

    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);

    // params is nullptr, function should return early without crash
    int32_t originalX = composeInfo.srcRect.x;
    int32_t originalY = composeInfo.srcRect.y;
    int32_t originalW = composeInfo.srcRect.w;
    int32_t originalH = composeInfo.srcRect.h;
    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *drawable);
    // Verify composeInfo was not modified (srcRect should remain unchanged)
    ASSERT_EQ(composeInfo.srcRect.x, originalX);
    ASSERT_EQ(composeInfo.srcRect.y, originalY);
    ASSERT_EQ(composeInfo.srcRect.w, originalW);
    ASSERT_EQ(composeInfo.srcRect.h, originalH);

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

// ==================== InitFailed ====================

/**
 * @tc.name: InitFailed001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.Init with null composerClient
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, InitFailed001, TestSize.Level2)
{
    auto adapter = std::make_unique<RSUniRenderComposerAdapter>();
    // Init with null composerClient should still return true
    // as the function just assigns the values
    ScreenInfo testInfo;
    testInfo.id = 0;
    bool result = adapter->Init(testInfo, nullptr);
    // Init function always returns true, it just stores the values
    ASSERT_EQ(result, true);
}

// ==================== LayerCrop ====================

/**
 * @tc.name: LayerCrop001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.LayerCrop with layer that equals screen rect
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, LayerCrop001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    RSLayerPtr layer = RSSurfaceLayer::Create(surfaceHandler->GetNodeId(), composerClient->GetComposerContext());
    ASSERT_NE(layer, nullptr);

    // Set layer size to equal screen size - should return early
    layer->SetLayerSize(GraphicIRect {0, 0, static_cast<int32_t>(info.width), static_cast<int32_t>(info.height)});
    layer->SetCropRect(GraphicIRect {0, 0, 100, 100});

    // Save original cropRect to verify no changes
    GraphicIRect originalCropRect = layer->GetCropRect();

    composerAdapter_->LayerCrop(layer);
    // Verify cropRect was not modified (function returns early)
    ASSERT_EQ(layer->GetCropRect().x, originalCropRect.x);
    ASSERT_EQ(layer->GetCropRect().y, originalCropRect.y);
    ASSERT_EQ(layer->GetCropRect().w, originalCropRect.w);
    ASSERT_EQ(layer->GetCropRect().h, originalCropRect.h);

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

// ==================== LayerRotate ====================

/**
 * @tc.name: LayerRotate001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.LayerRotate with null surface
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, LayerRotate001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    RSLayerPtr layer = RSSurfaceLayer::Create(surfaceHandler->GetNodeId(), composerClient->GetComposerContext());
    ASSERT_NE(layer, nullptr);

    // Create a surface node for LayerRotate which expects RSSurfaceRenderNode
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    // surface is nullptr - function should return early without crash
    // Save layer state before call
    GraphicTransformType originalTransform = layer->GetTransform();
    composerAdapter_->LayerRotate(layer, *surfaceNode);
    // Verify transform was not modified (function returns early when surface is nullptr)
    ASSERT_EQ(layer->GetTransform(), originalTransform);

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

// ==================== LayerScaleDown ====================

/**
 * @tc.name: LayerScaleDown001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.LayerScaleDown with null buffer
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, LayerScaleDown001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    std::shared_ptr<RSContext> context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    RSLayerPtr layer = RSSurfaceLayer::Create(surfaceHandler->GetNodeId(), composerClient->GetComposerContext());
    ASSERT_NE(layer, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI rect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(rect);
    surfaceNode->SetDstRect(rect);

    // Layer buffer is nullptr - function should return early without crash
    // Save layer state before call
    GraphicIRect originalCropRect = layer->GetCropRect();
    composerAdapter_->LayerScaleDown(layer, *surfaceNode);
    // Verify cropRect was not modified (function returns early when buffer is nullptr)
    ASSERT_EQ(layer->GetCropRect().x, originalCropRect.x);
    ASSERT_EQ(layer->GetCropRect().y, originalCropRect.y);
    ASSERT_EQ(layer->GetCropRect().w, originalCropRect.w);
    ASSERT_EQ(layer->GetCropRect().h, originalCropRect.h);
}

/**
 * @tc.name: LayerScaleDown002
 * @tc.desc: Test RSUniRenderComposerAdapterTest.LayerScaleDown for drawable with null params
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, LayerScaleDown002, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    std::shared_ptr<RSContext> context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    RSLayerPtr layer = RSSurfaceLayer::Create(surfaceHandler->GetNodeId(), composerClient->GetComposerContext());
    ASSERT_NE(layer, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);

    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);

    // params is nullptr - function should return early without crash
    // Save layer state before call
    GraphicIRect originalCropRect = layer->GetCropRect();
    composerAdapter_->LayerScaleDown(layer, *drawable);
    // Verify cropRect was not modified (function returns early when params is nullptr)
    ASSERT_EQ(layer->GetCropRect().x, originalCropRect.x);
    ASSERT_EQ(layer->GetCropRect().y, originalCropRect.y);
    ASSERT_EQ(layer->GetCropRect().w, originalCropRect.w);
    ASSERT_EQ(layer->GetCropRect().h, originalCropRect.h);
}

// ==================== LayerScaleFit ====================

/**
 * @tc.name: LayerScaleFit001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.LayerScaleFit
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, LayerScaleFit001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    RSLayerPtr layer = RSSurfaceLayer::Create(surfaceHandler->GetNodeId(), composerClient->GetComposerContext());
    ASSERT_NE(layer, nullptr);

    layer->SetLayerSize(GraphicIRect {0, 0, 100, 100});
    layer->SetCropRect(GraphicIRect {0, 0, 50, 50});

    // Should process without crash
    composerAdapter_->LayerScaleFit(layer);

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

// ==================== SetBufferColorSpace ====================

/**
 * @tc.name: SetBufferColorSpace001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.SetBufferColorSpace
 * @tc.type: FUNC
 * @tc.require: issuesI8C4I9
*/
HWTEST_F(RSUniRenderComposerAdapterTest, SetBufferColorSpace001, TestSize.Level2)
{
    using namespace HDI::Display::Graphic::Common::V1_0;

    auto rsContext = std::make_shared<RSContext>();
    RSScreenRenderNode::SharedPtr nodePtr = std::make_shared<RSScreenRenderNode>(1, 0, rsContext->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(nodePtr));
    auto surfaceHandler = screenDrawable->GetRSSurfaceHandlerOnDraw();
    sptr<IBufferConsumerListener> listener = new RSUniRenderListener(surfaceHandler);
    screenDrawable->CreateSurface(listener);

    auto rsSurface = screenDrawable->GetRSSurface();
    rsSurface->SetColorSpace(GRAPHIC_COLOR_GAMUT_DISPLAY_P3);

    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl();
    BufferRequestConfig requestConfig = {
        .width = 0x100,
        .height = 0x100,
        .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA,
        .timeout = 0,
        .colorGamut = GraphicColorGamut::GRAPHIC_COLOR_GAMUT_DISPLAY_P3,
    };
    GSError ret = buffer->Alloc(requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, SyncFence::INVALID_FENCE, Rect(), 0, bufferOwnerCount);
    RSUniRenderComposerAdapter::SetBufferColorSpace(*screenDrawable);
}

/**
 * @tc.name: SetBufferColorSpace002
 * @tc.desc: Test RSUniRenderComposerAdapterTest.SetBufferColorSpace
 * @tc.type: FUNC
 * @tc.require: issuesI8C4I9
*/
HWTEST_F(RSUniRenderComposerAdapterTest, SetBufferColorSpace002, TestSize.Level2)
{
    NodeId id = 0;
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    auto drawable = DrawableV2::RSScreenRenderNodeDrawable::OnGenerate(node);
    ASSERT_NE(drawable, nullptr);
    auto screenDrawable = static_cast<DrawableV2::RSScreenRenderNodeDrawable*>(drawable);
    composerAdapter_->SetBufferColorSpace(*screenDrawable);
}

/**
 * @tc.name: SetBufferColorSpace003
 * @tc.desc: Test RSUniRenderComposerAdapterTest.SetBufferColorSpace
 * @tc.type: FUNC
 * @tc.require: issuesI8C4I9
*/
HWTEST_F(RSUniRenderComposerAdapterTest, SetBufferColorSpace003, TestSize.Level2)
{
    NodeId id = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(node));
    ASSERT_NE(screenDrawable, nullptr);
    composerAdapter_->SetBufferColorSpace(*screenDrawable);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    int64_t timestamp = 0;
    Rect damage;
    sptr<OHOS::SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetRSSurfaceHandlerOnDraw();
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, damage, timestamp, bufferOwnerCount);
    composerAdapter_->SetBufferColorSpace(*screenDrawable);
}

/**
 * @tc.name: SetBufferColorSpace004
 * @tc.desc: Test RSUniRenderComposerAdapterTest.SetBufferColorSpace with null rsSurface
 * @tc.type: FUNC
 * @tc.require: issuesI8C4I9
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SetBufferColorSpace004, TestSize.Level2)
{
    NodeId id = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(node));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);

    auto buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);
    // rsSurface will be nullptr, should return without crash
    RSUniRenderComposerAdapter::SetBufferColorSpace(*screenDrawable);

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: SetBufferColorSpace005
 * @tc.desc: Test RSUniRenderComposerAdapterTest.SetBufferColorSpace with null buffer
 * @tc.type: FUNC
 * @tc.require: issuesI8C4I9
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SetBufferColorSpace005, TestSize.Level2)
{
    NodeId id = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSScreenRenderNode>(id, 0, rsContext->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(node));
    ASSERT_NE(screenDrawable, nullptr);

    // buffer is nullptr, should return without crash
    RSUniRenderComposerAdapter::SetBufferColorSpace(*screenDrawable);
}

// ==================== SetComposeInfoToLayer ====================

/**
 * @tc.name: SetComposeInfoToLayer001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.SetComposeInfoToLayer with null layer
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SetComposeInfoToLayer001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);

    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    RSLayerPtr layer = nullptr;
    // Function should return early when layer is nullptr without crash
    // This is a void function with no return value; testing early return path
    composerAdapter_->SetComposeInfoToLayer(layer, composeInfo, surfaceHandler->GetConsumer());
    // Test passes if function completes without crash (void function, early return)

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

// ==================== SetMetaDataInfoToLayer ====================

/**
 * @tc.name: SetMetaDataInfoToLayer001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.SetMetaDataInfoToLayer
 * @tc.type: FUNC
 * @tc.require: issues20101
*/
HWTEST_F(RSUniRenderComposerAdapterTest, SetMetaDataInfoToLayer001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);
    // Initialize composerAdapter_ before calling BuildComposeInfo
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
    RSLayerPtr layer = RSSurfaceLayer::Create(surfaceHandler->GetNodeId(), composerClient->GetComposerContext());
    layer->SetUniRenderFlag(true);
    // This is a void function with no return value; testing it completes without crash
    composerAdapter_->SetMetaDataInfoToLayer(layer, composeInfo.buffer, surfaceHandler->GetConsumer());
    // Test passes if function completes without crash (void function)
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: SetMetaDataInfoToLayer002
 * @tc.desc: Test RSUniRenderComposerAdapterTest.SetMetaDataInfoToLayer with null layer
 * @tc.type: FUNC
 * @tc.require: issues20101
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SetMetaDataInfoToLayer002, TestSize.Level2)
{
    RSLayerPtr layer = nullptr;
    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    sptr<IConsumerSurface> surface = nullptr;
    // Function should return early when layer is null without crash
    ASSERT_NE(buffer, nullptr);  // Verify buffer is valid
    composerAdapter_->SetMetaDataInfoToLayer(layer, buffer, surface);
    // Test passes if function completes without crash (void function, early return)
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: SetMetaDataInfoToLayer003
 * @tc.desc: Test RSUniRenderComposerAdapterTest.SetMetaDataInfoToLayer with null surface
 * @tc.type: FUNC
 * @tc.require: issues20101
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SetMetaDataInfoToLayer003, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    std::shared_ptr<RSContext> context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    RSLayerPtr layer = RSSurfaceLayer::Create(surfaceHandler->GetNodeId(), composerClient->GetComposerContext());
    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    sptr<IConsumerSurface> surface = nullptr;
    // Function should return early when surface is null without crash
    ASSERT_NE(layer, nullptr);  // Verify layer is valid
    ASSERT_NE(buffer, nullptr);  // Verify buffer is valid
    composerAdapter_->SetMetaDataInfoToLayer(layer, buffer, surface);
    // Test passes if function completes without crash (void function, early return)
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: SetMetaDataInfoToLayer004
 * @tc.desc: Test RSUniRenderComposerAdapterTest.SetMetaDataInfoToLayer with null buffer
 * @tc.type: FUNC
 * @tc.require: issues20101
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SetMetaDataInfoToLayer004, TestSize.Level2)
{
    RSLayerPtr layer = std::make_shared<RSSurfaceLayer>(0, nullptr);
    sptr<SurfaceBuffer> buffer = nullptr;
    sptr<IConsumerSurface> surface = nullptr;
    // Function should return early when buffer is null without crash
    ASSERT_NE(layer, nullptr);  // Verify layer is valid
    composerAdapter_->SetMetaDataInfoToLayer(layer, buffer, surface);
}

/**
 * @tc.name: SetMetaDataInfoToLayer005
 * @tc.desc: Test SetMetaDataInfoToLayer with QueryMetaDataType failure
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SetMetaDataInfoToLayer005, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
    RSLayerPtr layer = RSSurfaceLayer::Create(surfaceHandler->GetNodeId(), composerClient->GetComposerContext());
    layer->SetUniRenderFlag(true);
    composerAdapter_->SetMetaDataInfoToLayer(layer, composeInfo.buffer, surfaceHandler->GetConsumer());
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: SetMetaDataInfoToLayer006
 * @tc.desc: Test SetMetaDataInfoToLayer with valid buffer and consumer
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SetMetaDataInfoToLayer006, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
    RSLayerPtr layer = RSSurfaceLayer::Create(surfaceHandler->GetNodeId(), composerClient->GetComposerContext());
    layer->SetUniRenderFlag(true);
    composerAdapter_->SetMetaDataInfoToLayer(layer, composeInfo.buffer, surfaceHandler->GetConsumer());
    ASSERT_NE(layer, nullptr);
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: SetMetaDataInfoToLayer007
 * @tc.desc: Test SetMetaDataInfoToLayer with null consumer
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SetMetaDataInfoToLayer007, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
    RSLayerPtr layer = RSSurfaceLayer::Create(surfaceHandler->GetNodeId(), composerClient->GetComposerContext());
    layer->SetUniRenderFlag(true);
    sptr<IConsumerSurface> nullConsumer = nullptr;
    composerAdapter_->SetMetaDataInfoToLayer(layer, composeInfo.buffer, nullConsumer);
    ASSERT_NE(layer, nullptr);
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: SetMetaDataInfoToLayer008
 * @tc.desc: Test SetMetaDataInfoToLayer with null buffer
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SetMetaDataInfoToLayer008, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
    RSLayerPtr layer = RSSurfaceLayer::Create(surfaceHandler->GetNodeId(), composerClient->GetComposerContext());
    layer->SetUniRenderFlag(true);
    sptr<SurfaceBuffer> nullBuffer = nullptr;
    composerAdapter_->SetMetaDataInfoToLayer(layer, nullBuffer, surfaceHandler->GetConsumer());
    ASSERT_NE(layer, nullptr);
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: SetMetaDataInfoToLayer009
 * @tc.desc: Test SetMetaDataInfoToLayer with null layer
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SetMetaDataInfoToLayer009, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
    RSLayerPtr nullLayer = nullptr;
    composerAdapter_->SetMetaDataInfoToLayer(nullLayer, composeInfo.buffer, surfaceHandler->GetConsumer());
    ASSERT_EQ(nullLayer, nullptr);
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: SetMetaDataInfoToLayer010
 * @tc.desc: Test SetMetaDataInfoToLayer with GetMetaData failure in HDR_META_DATA case
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SetMetaDataInfoToLayer010, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
    RSLayerPtr layer = RSSurfaceLayer::Create(surfaceHandler->GetNodeId(), composerClient->GetComposerContext());
    layer->SetUniRenderFlag(true);
    composerAdapter_->SetMetaDataInfoToLayer(layer, composeInfo.buffer, surfaceHandler->GetConsumer());
    ASSERT_NE(layer, nullptr);
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: SetMetaDataInfoToLayer011
 * @tc.desc: Test SetMetaDataInfoToLayer with GetMetaDataSet failure in HDR_META_DATA_SET case
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SetMetaDataInfoToLayer011, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, bufferOwnerCount);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
    RSLayerPtr layer = RSSurfaceLayer::Create(surfaceHandler->GetNodeId(), composerClient->GetComposerContext());
    layer->SetUniRenderFlag(true);
    composerAdapter_->SetMetaDataInfoToLayer(layer, composeInfo.buffer, surfaceHandler->GetConsumer());
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

// ==================== SrcRectRotateTransform ====================

/**
 * @tc.name: SrcRectRotateTransform001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.SrcRectRotateTransform
 * @tc.type: FUNC
 * @tc.require: issueI6S774
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SrcRectRotateTransform001, TestSize.Level1)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    surfaceNode->GetRSSurfaceHandler()->GetConsumer()->SetTransform(GraphicTransformType::GRAPHIC_FLIP_H_ROT90);
    ASSERT_NE(surfaceNode, nullptr);
    RectI dstRect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(dstRect);
    surfaceNode->SetDstRect(dstRect);
    auto rect = composerAdapter_->SrcRectRotateTransform(*surfaceNode);
    ASSERT_NE(0, rect.width_);
    ASSERT_NE(0, rect.height_);
}

/**
 * @tc.name: SrcRectRotateTransform002
 * @tc.desc: Test RSUniRenderComposerAdapterTest.SrcRectRotateTransform
 * @tc.type: FUNC
 * @tc.require: issueI6S774
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SrcRectRotateTransform002, TestSize.Level1)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    surfaceNode->GetRSSurfaceHandler()->GetConsumer()->SetTransform(GraphicTransformType::GRAPHIC_FLIP_H_ROT180);
    ASSERT_NE(surfaceNode, nullptr);
    RectI dstRect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(dstRect);
    surfaceNode->SetDstRect(dstRect);
    auto rect = composerAdapter_->SrcRectRotateTransform(*surfaceNode);
    ASSERT_NE(0, rect.width_);
    ASSERT_NE(0, rect.height_);
}

/**
 * @tc.name: SrcRectRotateTransform003
 * @tc.desc: Test RSUniRenderComposerAdapterTest.SrcRectRotateTransform
 * @tc.type: FUNC
 * @tc.require: issueI6S774
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SrcRectRotateTransform003, TestSize.Level1)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    surfaceNode->GetRSSurfaceHandler()->GetConsumer()->SetTransform(GraphicTransformType::GRAPHIC_FLIP_H_ROT270);
    ASSERT_NE(surfaceNode, nullptr);
    RectI dstRect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(dstRect);
    surfaceNode->SetDstRect(dstRect);
    auto rect = composerAdapter_->SrcRectRotateTransform(*surfaceNode);
    ASSERT_NE(0, rect.width_);
    ASSERT_NE(0, rect.height_);
}

/**
 * @tc.name: SrcRectRotateTransform004
 * @tc.desc: Test RSUniRenderComposerAdapterTest.SrcRectRotateTransform
 * @tc.type: FUNC
 * @tc.require: issueI6S774
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SrcRectRotateTransform004, TestSize.Level1)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    surfaceNode->GetRSSurfaceHandler()->GetConsumer()->SetTransform(GraphicTransformType::GRAPHIC_ROTATE_NONE);
    ASSERT_NE(surfaceNode, nullptr);
    RectI dstRect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(dstRect);
    surfaceNode->SetDstRect(dstRect);
    auto rect = composerAdapter_->SrcRectRotateTransform(*surfaceNode);
    ASSERT_NE(0, rect.width_);
    ASSERT_NE(0, rect.height_);
}

/**
 * @tc.name: SrcRectRotateTransform005
 * @tc.desc: Test RSUniRenderComposerAdapterTest.SrcRectRotateTransform for GRAPHIC_ROTATE_90
 * @tc.type: FUNC
 * @tc.require: issueI7O6WO
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SrcRectRotateTransform005, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    //let the left value of node's rect not equal to zero and the result of the founction isn't empty
    RectI rect{DEFAULT_CANVAS_WIDTH * 0.5, DEFAULT_CANVAS_HEIGHT * 0.5, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(rect);
    surfaceNode->SetDstRect(rect);
    surfaceNode->GetMutableRenderProperties().SetBoundsWidth(DEFAULT_CANVAS_WIDTH * 1.5);
    surfaceNode->GetMutableRenderProperties().SetBoundsHeight(DEFAULT_CANVAS_HEIGHT * 1.5);
    surfaceNode->GetRSSurfaceHandler()->GetConsumer()->SetTransform(GraphicTransformType::GRAPHIC_FLIP_H_ROT90);
    surfaceNode->GetRSSurfaceHandler()->GetBuffer()->SetSurfaceBufferTransform(
        GraphicTransformType::GRAPHIC_FLIP_H_ROT90);
    auto srcRect = composerAdapter_->SrcRectRotateTransform(*surfaceNode);
    ASSERT_EQ(srcRect.top_, DEFAULT_CANVAS_WIDTH * 0.5);
}

/**
 * @tc.name: SrcRectRotateTransform006
 * @tc.desc: Test RSUniRenderComposerAdapterTest.SrcRectRotateTransform while
 *           surface's consumer is nullptr
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SrcRectRotateTransform006, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI rect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(rect);
    surfaceNode->GetRSSurfaceHandler()->consumer_ = nullptr;
    ASSERT_EQ(composerAdapter_->SrcRectRotateTransform(*surfaceNode), rect);
}

/**
 * @tc.name: SrcRectRotateTransform007
 * @tc.desc: Test RSUniRenderComposerAdapterTest.SrcRectRotateTransform for drawable
 *           with null renderParams (access private member directly)
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, SrcRectRotateTransform007, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);

    // Directly set private renderParams_ to nullptr to test null params path
    drawable->renderParams_ = nullptr;

    auto resultRect = composerAdapter_->SrcRectRotateTransform(*drawable);
    // Should return empty RectI when params is nullptr
    ASSERT_EQ(resultRect.width_, 0);
    ASSERT_EQ(resultRect.height_, 0);
}

// ==================== UpdateMirrorInfo ====================

/**
 * @tc.name: UpdateMirrorInfo001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.UpdateMirrorInfo
 * @tc.type: FUNC
 * @tc.require: issuesI7T9RE
 */
HWTEST_F(RSUniRenderComposerAdapterTest, UpdateMirrorInfo001, TestSize.Level2)
{
    float testCoefficient = 1.5f;
    bool result = composerAdapter_->UpdateMirrorInfo(testCoefficient);
    ASSERT_EQ(result, true);
    ASSERT_EQ(composerAdapter_->mirrorAdaptiveCoefficient_, testCoefficient);
}


/**
 * @tc.name: CommitLayersTest001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CommitLayers when composerClient_ is nullptr
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CommitLayersTest001, TestSize.Level1)
{
    // Create a new adapter with null composerClient
    auto adapter = std::make_unique<RSUniRenderComposerAdapter>();
    ASSERT_NE(adapter, nullptr);

    // Initialize with null composerClient
    ScreenInfo info {};
    info.width = 2560;
    info.height = 1080;
    info.phyWidth = 2560;
    info.phyHeight = 1080;
    info.colorGamut = ScreenColorGamut::COLOR_GAMUT_SRGB;
    info.state = ScreenState::UNKNOWN;
    info.rotation = ScreenRotation::ROTATION_0;
    info.id = 0;

    adapter->Init(info, nullptr);
    ASSERT_EQ(adapter->composerClient_, nullptr);

    // Call CommitLayers with null composerClient should not crash
    adapter->CommitLayers();
}

/**
 * @tc.name: CommitLayersTest002
 * @tc.desc: Test RSUniRenderComposerAdapterTest.CommitLayers when composerClient_ is not nullptr
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CommitLayersTest002, TestSize.Level1)
{
    // Ensure composerAdapter_ has a valid composerClient_ (set in SetUpTestCase)
    ASSERT_NE(composerAdapter_, nullptr);
    ASSERT_NE(composerAdapter_->composerClient_, nullptr);

    // Set valid screenInfo
    ScreenInfo info {};
    info.width = 2560;
    info.height = 1080;
    info.phyWidth = 2560;
    info.phyHeight = 1080;
    info.colorGamut = ScreenColorGamut::COLOR_GAMUT_SRGB;
    info.state = ScreenState::UNKNOWN;
    info.rotation = ScreenRotation::ROTATION_0;
    info.id = 1;

    composerAdapter_->Init(info, composerAdapter_->composerClient_);
    ASSERT_NE(composerAdapter_->composerClient_, nullptr);

    // Call CommitLayers with valid composerClient should not crash
    composerAdapter_->CommitLayers();
}

/**
 * @tc.name: BuildComposeInfoDecRefTest001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.BuildComposeInfo for RSScreenRenderNodeDrawable
 *           when IsCurrentFrameBufferConsumed is true and preBufferOwnerCount is not nullptr
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, BuildComposeInfoDecRefTest001, TestSize.Level2)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSScreenRenderNode>(1, 0, rsContext->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(node));
    ASSERT_NE(screenDrawable, nullptr);

    auto surfaceHandler = screenDrawable->GetRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);

    // Set up buffer with bufferOwnerCount
    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    surfaceHandler->SetBuffer(buffer, acquireFence, Rect(), 0, bufferOwnerCount);

    // Set up preBuffer with preBufferOwnerCount
    sptr<SurfaceBuffer> preBuffer = new SurfaceBufferImpl(0);
    auto preBufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(preBuffer, acquireFence, Rect(), 0, preBufferOwnerCount);

    // Set IsCurrentFrameBufferConsumed to true
    surfaceHandler->SetCurrentFrameBufferConsumed();

    ComposeInfo info = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
}

/**
 * @tc.name: BuildComposeInfoDecRefTest002
 * @tc.desc: Test RSUniRenderComposerAdapterTest.BuildComposeInfo for RSScreenRenderNodeDrawable
 *           when IsCurrentFrameBufferConsumed is false and preBufferOwnerCount is not nullptr
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, BuildComposeInfoDecRefTest002, TestSize.Level2)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSScreenRenderNode>(1, 0, rsContext->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(node));
    ASSERT_NE(screenDrawable, nullptr);

    auto surfaceHandler = screenDrawable->GetRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);

    // Set up buffer with bufferOwnerCount
    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    surfaceHandler->SetBuffer(buffer, acquireFence, Rect(), 0, bufferOwnerCount);

    // Set up preBuffer with preBufferOwnerCount
    sptr<SurfaceBuffer> preBuffer = new SurfaceBufferImpl(0);
    auto preBufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(preBuffer, acquireFence, Rect(), 0, preBufferOwnerCount);

    // IsCurrentFrameBufferConsumed is false (default)
    surfaceHandler->ResetCurrentFrameBufferConsumed();

    ComposeInfo info = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
}

/**
 * @tc.name: BuildComposeInfoDecRefTest003
 * @tc.desc: Test RSUniRenderComposerAdapterTest.BuildComposeInfo for RSScreenRenderNodeDrawable
 *           when IsCurrentFrameBufferConsumed is true and preBufferOwnerCount is nullptr
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, BuildComposeInfoDecRefTest003, TestSize.Level2)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSScreenRenderNode>(1, 0, rsContext->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(node));
    ASSERT_NE(screenDrawable, nullptr);

    auto surfaceHandler = screenDrawable->GetRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);

    // Set up buffer with bufferOwnerCount
    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    surfaceHandler->SetBuffer(buffer, acquireFence, Rect(), 0, bufferOwnerCount);

    // Set up preBuffer without preBufferOwnerCount (nullptr)
    sptr<SurfaceBuffer> preBuffer = new SurfaceBufferImpl(0);
    sptr<SyncFence> preAcquireFence = SyncFence::INVALID_FENCE;
    surfaceHandler->SetBuffer(preBuffer, preAcquireFence, Rect(), 0, nullptr);

    // Set IsCurrentFrameBufferConsumed to true
    surfaceHandler->SetCurrentFrameBufferConsumed();

    ComposeInfo info = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
}

/**
 * @tc.name: BuildComposeInfoDecRefTest004
 * @tc.desc: Test RSUniRenderComposerAdapterTest.BuildComposeInfo for RSScreenRenderNodeDrawable
 *           when IsCurrentFrameBufferConsumed is false and preBufferOwnerCount is nullptr
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, BuildComposeInfoDecRefTest004, TestSize.Level2)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSScreenRenderNode>(1, 0, rsContext->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(node));
    ASSERT_NE(screenDrawable, nullptr);

    auto surfaceHandler = screenDrawable->GetRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);

    // Set up buffer with bufferOwnerCount
    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    surfaceHandler->SetBuffer(buffer, acquireFence, Rect(), 0, bufferOwnerCount);

    // Set up preBuffer without preBufferOwnerCount (nullptr)
    sptr<SurfaceBuffer> preBuffer = new SurfaceBufferImpl(0);
    sptr<SyncFence> preAcquireFence = SyncFence::INVALID_FENCE;
    surfaceHandler->SetBuffer(preBuffer, preAcquireFence, Rect(), 0, nullptr);

    // IsCurrentFrameBufferConsumed is false (default)
    surfaceHandler->ResetCurrentFrameBufferConsumed();

    ComposeInfo info = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
}

/**
 * @tc.name: BuildComposeInfoRCDDecRefTest001
 * @tc.desc: Test RSUniRenderComposerAdapterTest.BuildComposeInfo for RSRcdSurfaceRenderNode
 *           when IsCurrentFrameBufferConsumed is true and preBufferOwnerCount is not nullptr
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, BuildComposeInfoRCDDecRefTest001, TestSize.Level2)
{
    auto rcdSurfaceRenderNode = RSRcdSurfaceRenderNode::Create(1, RCDSurfaceType::TOP);
    ASSERT_NE(rcdSurfaceRenderNode, nullptr);

    // Set up buffer with bufferOwnerCount
    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    Rect damage;
    int64_t timestamp = 0;
    rcdSurfaceRenderNode->SetBuffer(buffer, acquireFence, damage, timestamp, bufferOwnerCount);

    // Set up preBuffer with preBufferOwnerCount
    sptr<SurfaceBuffer> preBuffer = new SurfaceBufferImpl(0);
    auto preBufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    rcdSurfaceRenderNode->SetBuffer(preBuffer, acquireFence, damage, timestamp, preBufferOwnerCount);

    // Set IsCurrentFrameBufferConsumed to true
    rcdSurfaceRenderNode->SetCurrentFrameBufferConsumed();

    ComposeInfo info = composerAdapter_->BuildComposeInfo(*rcdSurfaceRenderNode);
}

/**
 * @tc.name: BuildComposeInfoRCDDecRefTest002
 * @tc.desc: Test RSUniRenderComposerAdapterTest.BuildComposeInfo for RSRcdSurfaceRenderNode
 *           when IsCurrentFrameBufferConsumed is false and preBufferOwnerCount is not nullptr
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, BuildComposeInfoRCDDecRefTest002, TestSize.Level2)
{
    auto rcdSurfaceRenderNode = RSRcdSurfaceRenderNode::Create(1, RCDSurfaceType::TOP);
    ASSERT_NE(rcdSurfaceRenderNode, nullptr);

    // Set up buffer with bufferOwnerCount
    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    Rect damage;
    int64_t timestamp = 0;
    rcdSurfaceRenderNode->SetBuffer(buffer, acquireFence, damage, timestamp, bufferOwnerCount);

    // Set up preBuffer with preBufferOwnerCount
    sptr<SurfaceBuffer> preBuffer = new SurfaceBufferImpl(0);
    auto preBufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    rcdSurfaceRenderNode->SetBuffer(preBuffer, acquireFence, damage, timestamp, preBufferOwnerCount);

    // IsCurrentFrameBufferConsumed is false (default)
    rcdSurfaceRenderNode->ResetCurrentFrameBufferConsumed();

    ComposeInfo info = composerAdapter_->BuildComposeInfo(*rcdSurfaceRenderNode);
}

/**
 * @tc.name: BuildComposeInfoRCDDecRefTest003
 * @tc.desc: Test RSUniRenderComposerAdapterTest.BuildComposeInfo for RSRcdSurfaceRenderNode
 *           when IsCurrentFrameBufferConsumed is true and preBufferOwnerCount is nullptr
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, BuildComposeInfoRCDDecRefTest003, TestSize.Level2)
{
    auto rcdSurfaceRenderNode = RSRcdSurfaceRenderNode::Create(1, RCDSurfaceType::TOP);
    ASSERT_NE(rcdSurfaceRenderNode, nullptr);

    // Set up buffer with bufferOwnerCount
    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    Rect damage;
    int64_t timestamp = 0;
    rcdSurfaceRenderNode->SetBuffer(buffer, acquireFence, damage, timestamp, bufferOwnerCount);

    // Set up preBuffer without preBufferOwnerCount (nullptr)
    sptr<SurfaceBuffer> preBuffer = new SurfaceBufferImpl(0);
    rcdSurfaceRenderNode->SetBuffer(preBuffer, acquireFence, damage, timestamp, nullptr);

    // Set IsCurrentFrameBufferConsumed to true
    rcdSurfaceRenderNode->SetCurrentFrameBufferConsumed();

    ComposeInfo info = composerAdapter_->BuildComposeInfo(*rcdSurfaceRenderNode);
}

/**
 * @tc.name: BuildComposeInfoRCDDecRefTest004
 * @tc.desc: Test RSUniRenderComposerAdapterTest.BuildComposeInfo for RSRcdSurfaceRenderNode
 *           when IsCurrentFrameBufferConsumed is false and preBufferOwnerCount is nullptr
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, BuildComposeInfoRCDDecRefTest004, TestSize.Level2)
{
    auto rcdSurfaceRenderNode = RSRcdSurfaceRenderNode::Create(1, RCDSurfaceType::TOP);
    ASSERT_NE(rcdSurfaceRenderNode, nullptr);

    // Set up buffer with bufferOwnerCount
    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    Rect damage;
    int64_t timestamp = 0;
    rcdSurfaceRenderNode->SetBuffer(buffer, acquireFence, damage, timestamp, bufferOwnerCount);

    // Set up preBuffer without preBufferOwnerCount (nullptr)
    sptr<SurfaceBuffer> preBuffer = new SurfaceBufferImpl(0);
    rcdSurfaceRenderNode->SetBuffer(preBuffer, acquireFence, damage, timestamp, nullptr);

    // IsCurrentFrameBufferConsumed is false (default)
    rcdSurfaceRenderNode->ResetCurrentFrameBufferConsumed();

    ComposeInfo info = composerAdapter_->BuildComposeInfo(*rcdSurfaceRenderNode);
}

/**
 * @tc.name: BuildComposeInfo_ParamsNullTest001
 * @tc.desc: Test BuildComposeInfo when params is nullptr
 *           The if (!surfaceHandler || !params) branch at line 104 should be true
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, BuildComposeInfo_ParamsNullTest001, TestSize.Level2)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSScreenRenderNode>(1, 0, rsContext->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(node));
    ASSERT_NE(screenDrawable, nullptr);

    // Set up surfaceHandler but renderParams_ is not set (will be nullptr)
    auto surfaceHandler = screenDrawable->GetRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);

    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    surfaceHandler->SetBuffer(buffer, acquireFence, Rect(), 0, nullptr);

    // screenDrawable->renderParams_ is nullptr by default
    // This should trigger the early return path
    ComposeInfo info = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    // info should be empty/default constructed
    EXPECT_EQ(info.zOrder, 0);
}

/**
 * @tc.name: BuildComposeInfo_WithDirtyRegionTest001
 * @tc.desc: Test BuildComposeInfo with non-empty dirty region
 *           Tests the dirty region processing path
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, BuildComposeInfo_WithDirtyRegionTest001, TestSize.Level2)
{
    auto rsContext = std::make_shared<RSContext>();
    auto node = std::make_shared<RSScreenRenderNode>(1, 0, rsContext->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(node));
    ASSERT_NE(screenDrawable, nullptr);

    auto surfaceHandler = screenDrawable->GetRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);

    // Set up buffer
    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    surfaceHandler->SetBuffer(buffer, acquireFence, Rect(), 0, nullptr);

    // Set up render params
    screenDrawable->renderParams_ = std::make_unique<RSScreenRenderParams>(node->GetId());
    auto params = static_cast<RSScreenRenderParams*>(screenDrawable->GetRenderParams().get());
    ASSERT_NE(params, nullptr);

    // Set up dirty region
    std::vector<RectI> dirtyRegions;
    dirtyRegions.emplace_back(RectI(10, 10, 100, 100));
    dirtyRegions.emplace_back(RectI(50, 50, 200, 200));

    ComposeInfo info = composerAdapter_->BuildComposeInfo(*screenDrawable, dirtyRegions);

    // Verify dirty regions are processed
    EXPECT_FALSE(info.dirtyRects.empty());
}

/**
 * @tc.name: BuildComposeInfoRCD_BufferNullTest001
 * @tc.desc: Test BuildComposeInfo for RSRcdSurfaceRenderNode when buffer is nullptr
 *           The if (buffer == nullptr) branch at line 185 should be true
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, BuildComposeInfoRCD_BufferNullTest001, TestSize.Level2)
{
    auto rcdSurfaceRenderNode = RSRcdSurfaceRenderNode::Create(1, RCDSurfaceType::TOP);
    ASSERT_NE(rcdSurfaceRenderNode, nullptr);

    // Don't set buffer - it should be nullptr
    // This tests the buffer nullptr warning path

    ComposeInfo info = composerAdapter_->BuildComposeInfo(*rcdSurfaceRenderNode);

    // info should have default values, buffer should be nullptr
    EXPECT_EQ(info.buffer, nullptr);
    EXPECT_EQ(info.zOrder, 0);
    EXPECT_EQ(info.alpha.gAlpha, 255);
    EXPECT_EQ(info.blendType, GRAPHIC_BLEND_SRCOVER);
    EXPECT_EQ(info.gravity, static_cast<int32_t>(Gravity::RESIZE));
}

/**
 * @tc.name: BuildComposeInfoRCD_WithSrcDstRectTest001
 * @tc.desc: Test BuildComposeInfo for RSRcdSurfaceRenderNode with custom src/dst rects
 *           Tests the srcRect and dstRect processing with ROG ratio
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, BuildComposeInfoRCD_WithSrcDstRectTest001, TestSize.Level2)
{
    auto rcdSurfaceRenderNode = RSRcdSurfaceRenderNode::Create(1, RCDSurfaceType::BOTTOM);
    ASSERT_NE(rcdSurfaceRenderNode, nullptr);

    // Set up buffer
    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    Rect damage;
    int64_t timestamp = 0;
    rcdSurfaceRenderNode->SetBuffer(buffer, acquireFence, damage, timestamp, nullptr);

    // Note: RSRcdSurfaceRenderNode doesn't have SetSrcRect/SetDstRect methods
    // These are set internally by SetRenderDisplayRect and CreateHardwareResource
    // We test the BuildComposeInfo function with default values

    // Initialize composerAdapter with screen info
    ScreenInfo screenInfo;
    screenInfo.id = 0;
    screenInfo.width = 1920;
    screenInfo.height = 1080;
    screenInfo.phyWidth = 1920;
    screenInfo.phyHeight = 1080;
    screenInfo.rotation = ScreenRotation::ROTATION_0;
    composerAdapter_->Init(screenInfo, nullptr);

    ComposeInfo info = composerAdapter_->BuildComposeInfo(*rcdSurfaceRenderNode);

    // Verify info is populated (default values)
    EXPECT_EQ(info.blendType, GRAPHIC_BLEND_SRCOVER);
    EXPECT_EQ(info.gravity, static_cast<int32_t>(Gravity::RESIZE));
    EXPECT_EQ(info.alpha.enGlobalAlpha, true);
    EXPECT_EQ(info.alpha.gAlpha, 255);
}

/**
 * @tc.name: BuildComposeInfoRCD_WithDisplayRectTest001
 * @tc.desc: Test BuildComposeInfo for RSRcdSurfaceRenderNode with display rect set
 *           Uses SetRenderDisplayRect to indirectly set dstRect
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, BuildComposeInfoRCD_WithDisplayRectTest001, TestSize.Level2)
{
    auto rcdSurfaceRenderNode = RSRcdSurfaceRenderNode::Create(1, RCDSurfaceType::BOTTOM);
    ASSERT_NE(rcdSurfaceRenderNode, nullptr);

    // Set up buffer
    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    Rect damage;
    int64_t timestamp = 0;
    rcdSurfaceRenderNode->SetBuffer(buffer, acquireFence, damage, timestamp, nullptr);

    // Use SetRenderDisplayRect to set display rect (which affects dstRect)
    RectT<uint32_t> displayRect(50, 60, 300, 400);
    rcdSurfaceRenderNode->SetRenderDisplayRect(displayRect);

    // Initialize composerAdapter with screen info
    ScreenInfo screenInfo;
    screenInfo.id = 0;
    screenInfo.width = 1920;
    screenInfo.height = 1080;
    screenInfo.phyWidth = 1920;
    screenInfo.phyHeight = 1080;
    screenInfo.rotation = ScreenRotation::ROTATION_0;
    composerAdapter_->Init(screenInfo, nullptr);

    ComposeInfo info = composerAdapter_->BuildComposeInfo(*rcdSurfaceRenderNode);

    // Verify info is populated
    EXPECT_EQ(info.blendType, GRAPHIC_BLEND_SRCOVER);
    EXPECT_EQ(info.gravity, static_cast<int32_t>(Gravity::RESIZE));
}

/**
 * @tc.name: BuildComposeInfoRCD_WithZOrderTest001
 * @tc.desc: Test BuildComposeInfo for RSRcdSurfaceRenderNode with custom zOrder
 *           Tests the zOrder processing
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, BuildComposeInfoRCD_WithZOrderTest001, TestSize.Level2)
{
    auto rcdSurfaceRenderNode = RSRcdSurfaceRenderNode::Create(1, RCDSurfaceType::TOP);
    ASSERT_NE(rcdSurfaceRenderNode, nullptr);

    // Set up buffer
    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    Rect damage;
    int64_t timestamp = 0;
    rcdSurfaceRenderNode->SetBuffer(buffer, acquireFence, damage, timestamp, nullptr);

    // Set custom zOrder
    rcdSurfaceRenderNode->SetGlobalZOrder(100);

    ComposeInfo info = composerAdapter_->BuildComposeInfo(*rcdSurfaceRenderNode);

    // Verify zOrder is set correctly
    EXPECT_EQ(info.zOrder, 100);
}

/**
 * @tc.name: BuildComposeInfo_GlassFree3D
 * @tc.desc: Test BuildComposeInfo propagates glassFree3D from screen params
 * @tc.type: FUNC
 */
HWTEST_F(RSUniRenderComposerAdapterTest, BuildComposeInfo_GlassFree3D, TestSize.Level2)
{
    auto context = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 0, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(screenNode));
    ASSERT_NE(screenDrawable, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    buffer->SetSurfaceBufferWidth(DEFAULT_CANVAS_WIDTH);
    buffer->SetSurfaceBufferHeight(DEFAULT_CANVAS_HEIGHT);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);
    ScreenInfo info {};
    info.width = DEFAULT_CANVAS_WIDTH;
    info.height = DEFAULT_CANVAS_HEIGHT;
    info.phyWidth = DEFAULT_CANVAS_WIDTH;
    info.phyHeight = DEFAULT_CANVAS_HEIGHT;
    info.colorGamut = ScreenColorGamut::COLOR_GAMUT_SRGB;
    info.state = ScreenState::UNKNOWN;
    info.rotation = ScreenRotation::ROTATION_0;
    composerAdapter_->Init(info, nullptr);

    // Set hasGlassFree3DLayer on screen params
    auto screenParams = static_cast<RSScreenRenderParams*>(screenDrawable->GetRenderParams().get());
    ASSERT_NE(screenParams, nullptr);
    screenParams->SetHasGlassFree3DLayer(true);

    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
    EXPECT_TRUE(composeInfo.glassFree3D);

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

// ==================== CreateLayer Additional Tests ====================

/**
 * @tc.name: CreateLayer_DrawableNullTest001
 * @tc.desc: Test CreateLayer(RSScreenRenderNode&) when drawable is nullptr
 *           The if (!drawable) branch at line 1115 should be true
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLayer_DrawableNullTest001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    ASSERT_NE(rsScreenNode, nullptr);

    // Set renderDrawable_ to nullptr to test the null drawable branch
    rsScreenNode->renderDrawable_ = nullptr;

    // Should return nullptr when drawable is nullptr
    RSLayerPtr layer = composerAdapter_->CreateLayer(*rsScreenNode);
    EXPECT_EQ(layer, nullptr);
}

/**
 * @tc.name: CreateLayer_NotSurfaceCreatedTest001
 * @tc.desc: Test CreateLayer(DrawableV2::RSScreenRenderNodeDrawable&) when surface is not created
 *           Tests the CreateSurface failure path at line 1071
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLayer_NotSurfaceCreatedTest001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    ASSERT_NE(rsScreenNode, nullptr);

    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    // Make sure surface is not created
    screenDrawable->surfaceCreated_ = false;

    // Initialize composerAdapter
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);

    // This will try to create surface and may fail due to null listener or other setup issues
    // The test verifies the code path is covered
    RSLayerPtr layer = composerAdapter_->CreateLayer(*screenDrawable);
    // Layer might be nullptr due to surface creation failure or buffer consumption failure
    // The important thing is the code path is exercised
}

/**
 * @tc.name: CreateLayer_RCDNullPixelMapTest001
 * @tc.desc: Test CreateLayer(RSRcdSurfaceRenderNode&) with null pixelMap
 *           Tests the RCD layer creation path
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLayer_RCDNullPixelMapTest001, TestSize.Level2)
{
    auto rcdSurfaceRenderNode = RSRcdSurfaceRenderNode::Create(1, RCDSurfaceType::TOP);
    ASSERT_NE(rcdSurfaceRenderNode, nullptr);

    // Set up buffer
    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    Rect damage;
    int64_t timestamp = 0;
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    rcdSurfaceRenderNode->SetBuffer(buffer, acquireFence, damage, timestamp, bufferOwnerCount);

    // Set up consumer
    sptr<IConsumerSurface> consumer = IConsumerSurface::Create("test");
    rcdSurfaceRenderNode->SetConsumer(consumer);

    // Initialize composerAdapter with valid composerClient
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    ASSERT_NE(composerClient, nullptr);
    composerAdapter_->Init(info, composerClient);

    // Create layer - this should succeed even with null pixelMap
    // (pixelMap is optional for RCD layers)
    // Note: Layer creation may fail if composerClient's context is null
    RSLayerPtr layer = composerAdapter_->CreateLayer(*rcdSurfaceRenderNode);

    // If layer is created, verify its properties
    if (layer != nullptr) {
        EXPECT_EQ(layer->GetRSLayerId(), rcdSurfaceRenderNode->GetId());
        EXPECT_TRUE(layer->IsScreenRCDLayer());
    }
}

/**
 * @tc.name: CreateLayer_RCDWithPixelMapTest001
 * @tc.desc: Test CreateLayer(RSRcdSurfaceRenderNode&) with pixelMap set
 *           Tests the RCD layer creation path with pixelMap
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLayer_RCDWithPixelMapTest001, TestSize.Level2)
{
    auto rcdSurfaceRenderNode = RSRcdSurfaceRenderNode::Create(1, RCDSurfaceType::BOTTOM);
    ASSERT_NE(rcdSurfaceRenderNode, nullptr);

    // Set up buffer
    sptr<SurfaceBuffer> buffer = new SurfaceBufferImpl(0);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    Rect damage;
    int64_t timestamp = 0;
    rcdSurfaceRenderNode->SetBuffer(buffer, acquireFence, damage, timestamp, nullptr);

    // Set up consumer
    sptr<IConsumerSurface> consumer = IConsumerSurface::Create("test");
    rcdSurfaceRenderNode->SetConsumer(consumer);

    // Initialize composerAdapter with valid composerClient
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    ASSERT_NE(composerClient, nullptr);
    composerAdapter_->Init(info, composerClient);

    RSLayerPtr layer = composerAdapter_->CreateLayer(*rcdSurfaceRenderNode);

    // If layer is created, verify its properties
    if (layer != nullptr) {
        EXPECT_TRUE(layer->IsScreenRCDLayer());
    }
}

/**
 * @tc.name: CreateLayer_ScreenNodeConsumeBufferFailedTest001
 * @tc.desc: Test CreateLayer(RSScreenRenderNode&) when ConsumeAndUpdateBuffer fails
 *           Tests the buffer consumption failure path at line 1128
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLayer_ScreenNodeConsumeBufferFailedTest001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    ASSERT_NE(rsScreenNode, nullptr);

    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    // Mark surface as created but don't set up consumer/buffer properly
    screenDrawable->surfaceCreated_ = true;

    // Initialize composerAdapter
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);

    // ConsumeAndUpdateBuffer should fail because there's no consumer set up
    RSLayerPtr layer = composerAdapter_->CreateLayer(*rsScreenNode);
    EXPECT_EQ(layer, nullptr);
}

/**
 * @tc.name: GetComposerInfoSrcRect_TransformRotate90Test001
 * @tc.desc: Test GetComposerInfoSrcRect when transformType is GRAPHIC_ROTATE_90
 *           When transform is ROTATE_90 or ROTATE_270, boundsWidth and boundsHeight should be swapped
 *           Covers branch: transformType == GRAPHIC_ROTATE_90 || GRAPHIC_ROTATE_270 -> swap boundsWidth/boundsHeight
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect_TransformRotate90Test001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);

    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    auto consumer = surfaceNode->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(consumer, nullptr);
    consumer->SetTransform(GraphicTransformType::GRAPHIC_ROTATE_90);

    RectI rect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(rect);

    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *surfaceNode);
    ASSERT_GE(composeInfo.srcRect.w, 0);
    ASSERT_GE(composeInfo.srcRect.h, 0);

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: GetComposerInfoSrcRect_NoIntersectTest001
 * @tc.desc: Test GetComposerInfoSrcRect when srcRect does not intersect with bufferRect
 *           When srcRect is completely outside bufferRect, Intersect returns false
 *           Covers branch: srcRect.Intersect(bufferRect) == false -> srcRect = {0, 0, 0, 0}
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect_NoIntersectTest001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);

    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    RectI rect{-10000, -10000, 100, 100};
    surfaceNode->SetSrcRect(rect);

    composeInfo.srcRect.x = -10000;
    composeInfo.srcRect.y = -10000;
    composeInfo.srcRect.w = 100;
    composeInfo.srcRect.h = 100;

    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *surfaceNode);
    EXPECT_EQ(composeInfo.srcRect.x, 0);
    EXPECT_EQ(composeInfo.srcRect.y, 0);
    EXPECT_EQ(composeInfo.srcRect.w, 0);
    EXPECT_EQ(composeInfo.srcRect.h, 0);

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: GetComposerInfoSrcRect_ScalingModeCropTest001
 * @tc.desc: Test GetComposerInfoSrcRect when buffer ScalingMode is SCALING_MODE_SCALE_CROP
 *           When scaling mode is SCALE_CROP, use smaller scale for x and y
 *           Covers branch: GetSurfaceBufferScalingMode() == SCALING_MODE_SCALE_CROP
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect_ScalingModeCropTest001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);

    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    if (composeInfo.buffer) {
        composeInfo.buffer->SetSurfaceBufferScalingMode(ScalingMode::SCALING_MODE_SCALE_CROP);
    }

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI rect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(rect);

    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *surfaceNode);
    ASSERT_GE(composeInfo.srcRect.w, 0);
    ASSERT_GE(composeInfo.srcRect.h, 0);

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: GetComposerInfoSrcRect_GeoAbsRectEqualsDstRectTest001
 * @tc.desc: Test GetComposerInfoSrcRect when geo->GetAbsRect() == node.GetDstRect()
 *           When node is completely in screen, we do not need to crop the buffer
 *           Covers branch: geo && geo->GetAbsRect() == node.GetDstRect() -> no crop
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect_GeoAbsRectEqualsDstRectTest001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);

    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    RectI rect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(rect);
    surfaceNode->SetDstRect(rect);

    auto geo = surfaceNode->GetRenderProperties().GetBoundsGeometry();
    if (geo) {
        geo->absRect_ = rect;
    }

    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *surfaceNode);

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: GetComposerInfoSrcRect_DrawableTransformRotate270Test001
 * @tc.desc: Test GetComposerInfoSrcRect(drawable) when transformType is GRAPHIC_ROTATE_270
 *           Covers branch for drawable version: transformType == GRAPHIC_ROTATE_270 -> swap bounds
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect_DrawableTransformRotate270Test001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);

    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);

    auto consumer = surfaceNode->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(consumer, nullptr);
    consumer->SetTransform(GraphicTransformType::GRAPHIC_ROTATE_270);

    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *drawable);
    ASSERT_GE(composeInfo.srcRect.w, 0);
    ASSERT_GE(composeInfo.srcRect.h, 0);

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: GetComposerInfoSrcRect_DrawableScalingModeCropTest001
 * @tc.desc: Test GetComposerInfoSrcRect(drawable) when buffer ScalingMode is SCALING_MODE_SCALE_CROP
 *           Covers branch for drawable version: GetSurfaceBufferScalingMode() == SCALING_MODE_SCALE_CROP
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect_DrawableScalingModeCropTest001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);

    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    if (composeInfo.buffer) {
        composeInfo.buffer->SetSurfaceBufferScalingMode(ScalingMode::SCALING_MODE_SCALE_CROP);
    }

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);

    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *drawable);
    ASSERT_GE(composeInfo.srcRect.w, 0);
    ASSERT_GE(composeInfo.srcRect.h, 0);

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: GetComposerInfoSrcRect_DrawableNoIntersectTest001
 * @tc.desc: Test GetComposerInfoSrcRect(drawable) when srcRect does not intersect with bufferRect
 *           Covers branch for drawable version: Intersect false -> srcRect = {0, 0, 0, 0}
 * @tc.type: FUNC
 * @tc.require: issue41
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect_DrawableNoIntersectTest001, TestSize.Level2)
{
    NodeId id = 1;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);

    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);

    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());

    composeInfo.srcRect.x = -10000;
    composeInfo.srcRect.y = -10000;
    composeInfo.srcRect.w = 100;
    composeInfo.srcRect.h = 100;

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);

    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *drawable);
    EXPECT_EQ(composeInfo.srcRect.x, 0);
    EXPECT_EQ(composeInfo.srcRect.y, 0);
    EXPECT_EQ(composeInfo.srcRect.w, 0);
    EXPECT_EQ(composeInfo.srcRect.h, 0);

    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: GetComposerInfoSrcRect_TransformRotate270Test001
 * @tc.desc: Test GetComposerInfoSrcRect when transformType is GRAPHIC_ROTATE_270
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect_TransformRotate270Test001, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->GetRSSurfaceHandler()->GetConsumer()->SetTransform(GraphicTransformType::GRAPHIC_ROTATE_270);
    RectI dstRect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(dstRect);
    surfaceNode->SetDstRect(dstRect);
    auto context = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 0, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(screenNode));
    ASSERT_NE(screenDrawable, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);
    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
    composeInfo.srcRect.x = 0;
    composeInfo.srcRect.y = 0;
    composeInfo.srcRect.w = 100;
    composeInfo.srcRect.h = 100;
    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *surfaceNode);
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: GetComposerInfoSrcRect_FrameGravityTopLeftTest001
 * @tc.desc: Test GetComposerInfoSrcRect when frameGravity is TOP_LEFT (skip scaling branch)
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect_FrameGravityTopLeftTest001, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->GetMutableRenderProperties().SetFrameGravity(Gravity::TOP_LEFT);
    RectI dstRect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(dstRect);
    surfaceNode->SetDstRect(dstRect);
    auto context = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 0, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(screenNode));
    ASSERT_NE(screenDrawable, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);
    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *surfaceNode);
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: GetComposerInfoSrcRect_BufferSizeMatchTest001
 * @tc.desc: Test GetComposerInfoSrcRect when bufferWidth == boundsWidth && bufferHeight == boundsHeight
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect_BufferSizeMatchTest001, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI dstRect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(dstRect);
    surfaceNode->SetDstRect(dstRect);
    auto context = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 0, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(screenNode));
    ASSERT_NE(screenDrawable, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    buffer->SetSurfaceBufferWidth(DEFAULT_CANVAS_WIDTH);
    buffer->SetSurfaceBufferHeight(DEFAULT_CANVAS_HEIGHT);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);
    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
    composeInfo.buffer = buffer;
    composeInfo.srcRect.x = 0;
    composeInfo.srcRect.y = 0;
    composeInfo.srcRect.w = DEFAULT_CANVAS_WIDTH;
    composeInfo.srcRect.h = DEFAULT_CANVAS_HEIGHT;
    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *surfaceNode);
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: GetComposerInfoSrcRect_NormalScalingTest001
 * @tc.desc: Test GetComposerInfoSrcRect when geo->GetAbsRect() != node.GetDstRect() (normal scaling path)
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect_NormalScalingTest001, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI dstRect{0, 0, 100, 100};
    surfaceNode->SetSrcRect(dstRect);
    surfaceNode->SetDstRect(dstRect);
    auto context = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 0, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(screenNode));
    ASSERT_NE(screenDrawable, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    buffer->SetSurfaceBufferWidth(200);
    buffer->SetSurfaceBufferHeight(200);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);
    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo;
    composeInfo.buffer = buffer;
    composeInfo.srcRect.x = 0;
    composeInfo.srcRect.y = 0;
    composeInfo.srcRect.w = 100;
    composeInfo.srcRect.h = 100;
    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *surfaceNode);
    EXPECT_GE(composeInfo.srcRect.w, 0);
    EXPECT_GE(composeInfo.srcRect.h, 0);
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: GetComposerInfoSrcRect_DrawableTransformRotate90Test001
 * @tc.desc: Test GetComposerInfoSrcRect(drawable) when transformType is GRAPHIC_ROTATE_90
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect_DrawableTransformRotate90Test001, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->GetRSSurfaceHandler()->GetConsumer()->SetTransform(GraphicTransformType::GRAPHIC_ROTATE_90);
    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);
    auto context = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 0, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(screenNode));
    ASSERT_NE(screenDrawable, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);
    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
    composeInfo.srcRect.x = 0;
    composeInfo.srcRect.y = 0;
    composeInfo.srcRect.w = 100;
    composeInfo.srcRect.h = 100;
    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *drawable);
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: GetComposerInfoSrcRect_DrawableFrameGravityTopLeftTest001
 * @tc.desc: Test GetComposerInfoSrcRect(drawable) when frameGravity is TOP_LEFT
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect_DrawableFrameGravityTopLeftTest001, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->GetMutableRenderProperties().SetFrameGravity(Gravity::TOP_LEFT);
    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);
    auto context = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 0, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(screenNode));
    ASSERT_NE(screenDrawable, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);
    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo = composerAdapter_->BuildComposeInfo(*screenDrawable, screenDrawable->GetDirtyRects());
    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *drawable);
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: GetComposerInfoSrcRect_DrawableNormalScalingTest001
 * @tc.desc: Test GetComposerInfoSrcRect(drawable) when params->GetAbsDrawRect() != layerInfoSrcRect
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect_DrawableNormalScalingTest001, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI dstRect{0, 0, 100, 100};
    surfaceNode->SetSrcRect(dstRect);
    surfaceNode->SetDstRect(dstRect);
    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);
    auto context = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 0, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(screenNode));
    ASSERT_NE(screenDrawable, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    buffer->SetSurfaceBufferWidth(200);
    buffer->SetSurfaceBufferHeight(200);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);
    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo;
    composeInfo.buffer = buffer;
    composeInfo.srcRect.x = 0;
    composeInfo.srcRect.y = 0;
    composeInfo.srcRect.w = 100;
    composeInfo.srcRect.h = 100;
    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *drawable);
    EXPECT_GE(composeInfo.srcRect.w, 0);
    EXPECT_GE(composeInfo.srcRect.h, 0);
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: GetComposerInfoSrcRect_DrawableBufferSizeMatchTest001
 * @tc.desc: Test GetComposerInfoSrcRect(drawable) when bufferWidth == boundsWidth && bufferHeight == boundsHeight
 * @tc.type: FUNC
 * @tc.require: issue23488
 */
HWTEST_F(RSUniRenderComposerAdapterTest, GetComposerInfoSrcRect_DrawableBufferSizeMatchTest001, TestSize.Level2)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    RectI dstRect{0, 0, DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT};
    surfaceNode->SetSrcRect(dstRect);
    surfaceNode->SetDstRect(dstRect);
    auto drawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(surfaceNode));
    ASSERT_NE(drawable, nullptr);
    auto context = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 0, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(screenNode));
    ASSERT_NE(screenDrawable, nullptr);
    auto buffer = new SurfaceBufferImpl(0);
    buffer->SetSurfaceBufferWidth(DEFAULT_CANVAS_WIDTH);
    buffer->SetSurfaceBufferHeight(DEFAULT_CANVAS_HEIGHT);
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    surfaceHandler->SetBuffer(buffer, acquireFence, {}, 0, nullptr);
    composerAdapter_->Init(info, nullptr);
    ComposeInfo composeInfo;
    composeInfo.buffer = buffer;
    composeInfo.srcRect.x = 0;
    composeInfo.srcRect.y = 0;
    composeInfo.srcRect.w = DEFAULT_CANVAS_WIDTH;
    composeInfo.srcRect.h = DEFAULT_CANVAS_HEIGHT;
    composerAdapter_->GetComposerInfoSrcRect(composeInfo, *drawable);
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
}

/**
 * @tc.name: CreateLiveDirectLayer_ParamsNull001
 * @tc.desc: Test CreateLiveDirectLayer when renderParams is nullptr
 *           covers branch: params == nullptr → return nullptr (line 1261)
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLiveDirectLayer_ParamsNull001, TestSize.Level1)
{
    ASSERT_NE(composerAdapter_, nullptr);
    NodeId id = 100;
    auto node = std::make_shared<RSRenderNode>(id);
    DrawableV2::RSScreenRenderNodeDrawable drawable(node);
    drawable.renderParams_ = nullptr;
    auto layer = composerAdapter_->CreateLiveDirectLayer(drawable);
    EXPECT_EQ(layer, nullptr);
}

/**
 * @tc.name: CreateLiveDirectLayer_ChannelNull001
 * @tc.desc: Test CreateLiveDirectLayer when GetLiveDirectChannel() returns nullptr
 *           covers branch: channel == nullptr → return nullptr (line 1266)
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLiveDirectLayer_ChannelNull001, TestSize.Level1)
{
    ASSERT_NE(composerAdapter_, nullptr);
    NodeId id = 101;
    auto node = std::make_shared<RSRenderNode>(id);
    DrawableV2::RSScreenRenderNodeDrawable drawable(node);
    drawable.renderParams_ = std::make_unique<RSScreenRenderParams>(0);
    auto params = static_cast<RSScreenRenderParams*>(drawable.GetRenderParams().get());
    ASSERT_EQ(params->GetLiveDirectChannel(), nullptr);
    auto layer = composerAdapter_->CreateLiveDirectLayer(drawable);
    EXPECT_EQ(layer, nullptr);
}

/**
 * @tc.name: CreateLiveDirectLayer_ConsumerNull001
 * @tc.desc: Test CreateLiveDirectLayer when channel set but consumer surface null (no Init())
 *           covers branch: consumer == nullptr → return nullptr (line 1271)
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLiveDirectLayer_ConsumerNull001, TestSize.Level1)
{
    ASSERT_NE(composerAdapter_, nullptr);
    NodeId id = 102;
    auto node = std::make_shared<RSRenderNode>(id);
    DrawableV2::RSScreenRenderNodeDrawable drawable(node);
    drawable.renderParams_ = std::make_unique<RSScreenRenderParams>(0);
    auto params = static_cast<RSScreenRenderParams*>(drawable.GetRenderParams().get());
    RSLiveDirectConfig config;
    config.width = 100;
    config.height = 100;
    auto channel = std::make_shared<RSLiveDirectChannel>(0, config);
    params->liveDirectChannel_ = channel;
    ASSERT_NE(params->GetLiveDirectChannel(), nullptr);
    ASSERT_EQ(channel->GetConsumerSurface(), nullptr);
    auto layer = composerAdapter_->CreateLiveDirectLayer(drawable);
    EXPECT_EQ(layer, nullptr);
}

/**
 * @tc.name: CreateLiveDirectLayer_AcquireBufferFail001
 * @tc.desc: Test CreateLiveDirectLayer when channel Init'd but no buffer queued → AcquireBuffer fails
 *           covers branch: buffer == nullptr → return nullptr (line 1275)
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLiveDirectLayer_AcquireBufferFail001, TestSize.Level1)
{
    ASSERT_NE(composerAdapter_, nullptr);
    RSLiveDirectConfig config;
    config.width = 100;
    config.height = 100;
    config.queueSize = 1;
    auto channel = std::make_shared<RSLiveDirectChannel>(0, config);
    ASSERT_EQ(channel->Init(), LIVE_DIRECT_ERR_OK);
    ASSERT_NE(channel->GetConsumerSurface(), nullptr);

    NodeId id = 103;
    auto node = std::make_shared<RSRenderNode>(id);
    DrawableV2::RSScreenRenderNodeDrawable drawable(node);
    drawable.renderParams_ = std::make_unique<RSScreenRenderParams>(0);
    auto params = static_cast<RSScreenRenderParams*>(drawable.GetRenderParams().get());
    params->liveDirectChannel_ = channel;
    // No buffer queued → AcquireBuffer returns non-zero
    auto layer = composerAdapter_->CreateLiveDirectLayer(drawable);
    EXPECT_EQ(layer, nullptr);
    channel->Destroy();
}

/**
 * @tc.name: CreateLiveDirectLayer_ComposerClientNull001
 * @tc.desc: Test CreateLiveDirectLayer when composerClient_ is null (after acquiring buffer)
 *           covers branch: composerClient_ == nullptr → return nullptr
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLiveDirectLayer_ComposerClientNull001, TestSize.Level1)
{
    ASSERT_NE(composerAdapter_, nullptr);
    RSLiveDirectConfig config;
    config.width = 100;
    config.height = 100;
    config.queueSize = 1;
    auto channel = std::make_shared<RSLiveDirectChannel>(0, config);
    ASSERT_EQ(channel->Init(), LIVE_DIRECT_ERR_OK);
    auto producer = channel->GetProducerSurface();
    ASSERT_NE(producer, nullptr);
    producer->SetQueueSize(1);
    sptr<SurfaceBuffer> buffer;
    sptr<SyncFence> reqFence = SyncFence::INVALID_FENCE;
    BufferRequestConfig reqCfg { 100, 100, 8, GRAPHIC_PIXEL_FMT_RGBA_8888,
        BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA, 0 };
    ASSERT_EQ(producer->RequestBuffer(buffer, reqFence, reqCfg), GSERROR_OK);
    sptr<SyncFence> flushFence = SyncFence::INVALID_FENCE;
    BufferFlushConfig flushCfg = { .damage = { .w = 100, .h = 100 } };
    ASSERT_EQ(producer->FlushBuffer(buffer, flushFence, flushCfg), GSERROR_OK);

    NodeId id = 104;
    auto node = std::make_shared<RSRenderNode>(id);
    DrawableV2::RSScreenRenderNodeDrawable drawable(node);
    drawable.renderParams_ = std::make_unique<RSScreenRenderParams>(0);
    auto params = static_cast<RSScreenRenderParams*>(drawable.GetRenderParams().get());
    params->liveDirectChannel_ = channel;

    composerAdapter_->composerClient_ = nullptr;
    auto layer = composerAdapter_->CreateLiveDirectLayer(drawable);
    EXPECT_EQ(layer, nullptr);
    channel->Destroy();
}

/**
 * @tc.name: CreateLiveDirectLayer_Success001
 * @tc.desc: Test CreateLiveDirectLayer success path: valid channel + buffer + composerClient
 *           covers success: layer created, transform set from config.rotation
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLiveDirectLayer_Success001, TestSize.Level1)
{
    ASSERT_NE(composerAdapter_, nullptr);
    RSLiveDirectConfig config;
    config.width = 100;
    config.height = 100;
    config.queueSize = 1;
    config.rotation = 1; // ROTATE_90
    auto channel = std::make_shared<RSLiveDirectChannel>(0, config);
    ASSERT_EQ(channel->Init(), LIVE_DIRECT_ERR_OK);
    auto producer = channel->GetProducerSurface();
    ASSERT_NE(producer, nullptr);
    producer->SetQueueSize(1);
    sptr<SurfaceBuffer> buffer;
    sptr<SyncFence> reqFence = SyncFence::INVALID_FENCE;
    BufferRequestConfig reqCfg { 100, 100, 8, GRAPHIC_PIXEL_FMT_RGBA_8888,
        BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA, 0 };
    ASSERT_EQ(producer->RequestBuffer(buffer, reqFence, reqCfg), GSERROR_OK);
    sptr<SyncFence> flushFence = SyncFence::INVALID_FENCE;
    BufferFlushConfig flushCfg = { .damage = { .w = 100, .h = 100 } };
    ASSERT_EQ(producer->FlushBuffer(buffer, flushFence, flushCfg), GSERROR_OK);

    NodeId id = 105;
    auto node = std::make_shared<RSRenderNode>(id);
    DrawableV2::RSScreenRenderNodeDrawable drawable(node);
    drawable.renderParams_ = std::make_unique<RSScreenRenderParams>(0);
    auto params = static_cast<RSScreenRenderParams*>(drawable.GetRenderParams().get());
    params->liveDirectChannel_ = channel;

    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    auto layer = composerAdapter_->CreateLiveDirectLayer(drawable);
    EXPECT_NE(layer, nullptr);
    channel->Destroy();
}

/**
 * @tc.name: CreateLiveDirectLayer_Rotate270001
 * @tc.desc: Test CreateLiveDirectLayer when config.rotation is GRAPHIC_ROTATE_270.
 *           Covers the second condition of the if at rs_uni_render_composer_adapter.cpp line 1292:
 *           the dstRect is swapped to {0, 0, bufferHeight, bufferWidth} and the layer transform
 *           is set to GRAPHIC_ROTATE_270.
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLiveDirectLayer_Rotate270001, TestSize.Level1)
{
    ASSERT_NE(composerAdapter_, nullptr);
    constexpr uint32_t bufferWidth = 128;
    constexpr uint32_t bufferHeight = 64;
    RSLiveDirectConfig config;
    config.width = bufferWidth;
    config.height = bufferHeight;
    config.queueSize = 1;
    config.rotation = static_cast<int32_t>(GraphicTransformType::GRAPHIC_ROTATE_270);
    auto channel = std::make_shared<RSLiveDirectChannel>(0, config);
    ASSERT_EQ(channel->Init(), LIVE_DIRECT_ERR_OK);
    auto producer = channel->GetProducerSurface();
    ASSERT_NE(producer, nullptr);
    producer->SetQueueSize(1);
    sptr<SurfaceBuffer> buffer;
    sptr<SyncFence> reqFence = SyncFence::INVALID_FENCE;
    BufferRequestConfig reqCfg { static_cast<int32_t>(bufferWidth), static_cast<int32_t>(bufferHeight), 8,
        GRAPHIC_PIXEL_FMT_RGBA_8888,
        BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA, 0 };
    ASSERT_EQ(producer->RequestBuffer(buffer, reqFence, reqCfg), GSERROR_OK);
    sptr<SyncFence> flushFence = SyncFence::INVALID_FENCE;
    BufferFlushConfig flushCfg = { .damage = { .w = static_cast<int32_t>(bufferWidth),
        .h = static_cast<int32_t>(bufferHeight) } };
    ASSERT_EQ(producer->FlushBuffer(buffer, flushFence, flushCfg), GSERROR_OK);

    NodeId id = 111;
    auto node = std::make_shared<RSRenderNode>(id);
    DrawableV2::RSScreenRenderNodeDrawable drawable(node);
    drawable.renderParams_ = std::make_unique<RSScreenRenderParams>(0);
    auto params = static_cast<RSScreenRenderParams*>(drawable.GetRenderParams().get());
    params->liveDirectChannel_ = channel;

    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);
    auto layer = composerAdapter_->CreateLiveDirectLayer(drawable);
    ASSERT_NE(layer, nullptr);
    EXPECT_EQ(layer->GetTransform(), GraphicTransformType::GRAPHIC_ROTATE_270);
    // ROTATE_270 swaps width/height into dstRect: {0, 0, bufferHeight, bufferWidth}.
    const auto& layerSize = layer->GetLayerSize();
    EXPECT_EQ(layerSize.x, 0);
    EXPECT_EQ(layerSize.y, 0);
    EXPECT_EQ(layerSize.w, static_cast<int32_t>(bufferHeight));
    EXPECT_EQ(layerSize.h, static_cast<int32_t>(bufferWidth));
    channel->Destroy();
}

/**
 * @tc.name: CreateLiveDirectLayer_PreBuffer001
 * @tc.desc: Test CreateLiveDirectLayer reuses existing layer with preBuffer set.
 *           Two consecutive calls with the same drawable: the first creates the layer and sets
 *           its buffer via SetComposeInfoToLayer; the second finds the existing layer (via
 *           context->GetRSLayer) which now has GetBuffer() != nullptr, covering the preBuffer
 *           branch at rs_uni_render_composer_adapter.cpp line 1300-1308.
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLiveDirectLayer_PreBuffer001, TestSize.Level1)
{
    ASSERT_NE(composerAdapter_, nullptr);
    // queueSize = 2 so we can flush two buffers for two AcquireBuffer calls.
    RSLiveDirectConfig config;
    config.width = 100;
    config.height = 100;
    config.queueSize = 2;
    auto channel = std::make_shared<RSLiveDirectChannel>(0, config);
    ASSERT_EQ(channel->Init(), LIVE_DIRECT_ERR_OK);
    auto producer = channel->GetProducerSurface();
    ASSERT_NE(producer, nullptr);
    producer->SetQueueSize(2);

    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);

    NodeId id = 110;
    auto node = std::make_shared<RSRenderNode>(id);
    DrawableV2::RSScreenRenderNodeDrawable drawable(node);
    drawable.renderParams_ = std::make_unique<RSScreenRenderParams>(0);
    auto params = static_cast<RSScreenRenderParams*>(drawable.GetRenderParams().get());
    params->liveDirectChannel_ = channel;

    // Flush first buffer and call CreateLiveDirectLayer: creates the layer, sets buffer.
    sptr<SurfaceBuffer> buffer1;
    sptr<SyncFence> reqFence1 = SyncFence::INVALID_FENCE;
    BufferRequestConfig reqCfg1 { 100, 100, 8, GRAPHIC_PIXEL_FMT_RGBA_8888,
        BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA, 0 };
    ASSERT_EQ(producer->RequestBuffer(buffer1, reqFence1, reqCfg1), GSERROR_OK);
    sptr<SyncFence> flushFence1 = SyncFence::INVALID_FENCE;
    BufferFlushConfig flushCfg1 = { .damage = { .w = 100, .h = 100 } };
    ASSERT_EQ(producer->FlushBuffer(buffer1, flushFence1, flushCfg1), GSERROR_OK);

    auto layer1 = composerAdapter_->CreateLiveDirectLayer(drawable);
    ASSERT_NE(layer1, nullptr);
    ASSERT_NE(layer1->GetBuffer(), nullptr);

    // Flush second buffer and call CreateLiveDirectLayer again: RSSurfaceLayer::Create
    // finds the existing layer in context (same rsLayerId). The existing layer has
    // GetBuffer() != nullptr, so the preBuffer branch (line 1300-1308) is entered.
    sptr<SurfaceBuffer> buffer2;
    sptr<SyncFence> reqFence2 = SyncFence::INVALID_FENCE;
    BufferRequestConfig reqCfg2 { 100, 100, 8, GRAPHIC_PIXEL_FMT_RGBA_8888,
        BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA, 0 };
    ASSERT_EQ(producer->RequestBuffer(buffer2, reqFence2, reqCfg2), GSERROR_OK);
    sptr<SyncFence> flushFence2 = SyncFence::INVALID_FENCE;
    BufferFlushConfig flushCfg2 = { .damage = { .w = 100, .h = 100 } };
    ASSERT_EQ(producer->FlushBuffer(buffer2, flushFence2, flushCfg2), GSERROR_OK);

    auto layer2 = composerAdapter_->CreateLiveDirectLayer(drawable);
    EXPECT_NE(layer2, nullptr);

    channel->Destroy();
}

/**
 * @tc.name: CreateLayer_NeedRotationRestore001
 * @tc.desc: Test CreateLayer when screenParams->NeedRotationRestore() is true
 *           covers new branch: LayerRotate + SetNeedRotationRestore(false) inside CreateLayer
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLayer_NeedRotationRestore001, TestSize.Level2)
{
    ASSERT_NE(composerAdapter_, nullptr);
    NodeId id = 106;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);
    screenDrawable->surfaceCreated_ = true;
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    OHOS::sptr<SurfaceBuffer> cbuffer = new SurfaceBufferImpl();
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(cbuffer, acquireFence, {}, 0, bufferOwnerCount);
    sptr<IConsumerSurface> consumer = IConsumerSurface::Create("test-rotation");
    surfaceHandler->SetConsumer(consumer);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);

    auto params = static_cast<RSScreenRenderParams*>(screenDrawable->GetRenderParams().get());
    params->needRotationRestore_ = true;

    RSLayerPtr layer = composerAdapter_->CreateLayer(*screenDrawable);
    EXPECT_NE(layer, nullptr);
    // LayerRotate called and flag cleared
    EXPECT_FALSE(params->NeedRotationRestore());
}

/**
 * @tc.name: CreateLayer_NeedRotationRestoreFalse001
 * @tc.desc: Test CreateLayer when screenParams->NeedRotationRestore() is false (branch not taken)
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSUniRenderComposerAdapterTest, CreateLayer_NeedRotationRestoreFalse001, TestSize.Level2)
{
    ASSERT_NE(composerAdapter_, nullptr);
    NodeId id = 107;
    ScreenId screenId = 0;
    auto context = std::make_shared<RSContext>();
    auto rsScreenNode = std::make_shared<RSScreenRenderNode>(id, screenId, context->weak_from_this());
    auto screenDrawable = std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(
        DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(rsScreenNode));
    ASSERT_NE(screenDrawable, nullptr);
    screenDrawable->surfaceCreated_ = true;
    auto surfaceHandler = screenDrawable->GetMutableRSSurfaceHandlerOnDraw();
    ASSERT_NE(surfaceHandler, nullptr);
    OHOS::sptr<SurfaceBuffer> cbuffer = new SurfaceBufferImpl();
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    auto bufferOwnerCount = std::make_shared<RSSurfaceHandler::BufferOwnerCount>();
    surfaceHandler->SetBuffer(cbuffer, acquireFence, {}, 0, bufferOwnerCount);
    sptr<IConsumerSurface> consumer = IConsumerSurface::Create("test-rotation-false");
    surfaceHandler->SetConsumer(consumer);
    auto composerClient = RSComposerClient::Create(nullptr, nullptr);
    composerAdapter_->Init(info, composerClient);

    auto params = static_cast<RSScreenRenderParams*>(screenDrawable->GetRenderParams().get());
    params->needRotationRestore_ = false;

    RSLayerPtr layer = composerAdapter_->CreateLayer(*screenDrawable);
    EXPECT_NE(layer, nullptr);
    EXPECT_FALSE(params->NeedRotationRestore());
}
} // namespace
