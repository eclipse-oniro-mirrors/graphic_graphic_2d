/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#ifdef RS_MODIFIERS_DRAW_ENABLE
#include "modifier_render_thread/rs_canvas_modifiers_draw_agent.h"
#include "image/gpu_context.h"
#include "platform/drawing/rs_surface.h"
#include "platform/ohos/backend/rs_surface_ohos_vulkan.h"
#include "iconsumer_surface.h"
#endif
#include "modifier_ng/rs_render_modifier_ng.h"
#include "ui/rs_canvas_drawing_node.h"
#include "command/rs_canvas_drawing_node_command.h"
#include "common/rs_obj_geometry.h"
#include "pipeline/rs_canvas_drawing_render_node.h"
#include "pipeline/rs_node_map.h"
#include "pipeline/rs_render_thread.h"
#include "platform/common/rs_log.h"
#include "transaction/rs_render_service_client.h"
#include "transaction/rs_transaction_proxy.h"
#include "pipeline/rs_canvas_render_node.h"
#include "pipeline/rs_screen_render_node.h"
#include "transaction/rs_interfaces.h"
#include "ui/rs_ui_context.h"
#include "ui/rs_ui_context_manager.h"
#include "ui/rs_ui_director.h"
#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
#include <ffrt.h>
#include "ui/rs_canvas_callback_router.h"
#endif

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RSCanvasDrawingNodeTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    std::shared_ptr<RSUIDirector> CreateRSUIDirector() const
    {
        auto screenId = RSInterfaces::GetInstance().GetDefaultScreenId();
        sptr<IRemoteObject> connectToRender = RSInterfaces::GetInstance().GetConnectToRenderToken(screenId);
        auto rsUIContext = RSUIContextManager::MutableInstance().CreateRSUIContext(connectToRender);
        std::shared_ptr<RSUIDirector> rsUiDirector = OHOS::Rosen::RSUIDirector::Create(connectToRender, rsUIContext);
        return rsUiDirector;
    }
};

void RSCanvasDrawingNodeTest::SetUpTestCase() {}
void RSCanvasDrawingNodeTest::TearDownTestCase() {}
void RSCanvasDrawingNodeTest::SetUp() {}
void RSCanvasDrawingNodeTest::TearDown() {}

/**
 * @tc.name: CreateTest
 * @tc.desc:
 * @tc.type:FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, CreateTest, TestSize.Level1)
{
    bool isRenderServiceNode = true;
    RSCanvasDrawingNode::SharedPtr canvasNode = RSCanvasDrawingNode::Create(isRenderServiceNode);
    ASSERT_NE(canvasNode, nullptr);
    canvasNode = nullptr;
#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
    RSCanvasDrawingNode::preAllocateDmaCcm_ = false;
    canvasNode = RSCanvasDrawingNode::Create(isRenderServiceNode);
    ASSERT_NE(canvasNode, nullptr);
    ASSERT_EQ(RSCanvasDrawingNode::preAllocateDmaCcm_, false);
    canvasNode = nullptr;

    RSCanvasDrawingNode::preAllocateDmaCcm_ = true;
    canvasNode = RSCanvasDrawingNode::Create(isRenderServiceNode);
    canvasNode->resetSurfaceIndex_ = 1;
    canvasNode->id_ = ((NodeId)1 << 32) | 1;
    ASSERT_NE(canvasNode, nullptr);
    ASSERT_EQ(RSCanvasDrawingNode::preAllocateDmaCcm_, !RSSystemProperties::GetHybridRenderCanvasEnabled());
#endif
}

/**
 * @tc.name: ResetSurfaceTest
 * @tc.desc: test results of ResetSurface
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, ResetSurfaceTest, TestSize.Level1)
{
    bool isRenderServiceNode = true;
    int width = 1;
    int height = 1;
#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
    RSCanvasDrawingNode::preAllocateDmaCcm_ = false;
    auto node = RSCanvasDrawingNode::Create(isRenderServiceNode);
    bool ret = node->ResetSurface(width, height);
    EXPECT_EQ(ret, true);
#endif
    RSCanvasDrawingNode::SharedPtr canvasNode = RSCanvasDrawingNode::Create(isRenderServiceNode);
    bool res = canvasNode->ResetSurface(width, height);
    EXPECT_EQ(res, true);

    delete RSTransactionProxy::instance_;
    RSTransactionProxy::instance_ = nullptr;
    res = canvasNode->ResetSurface(width, height);
    RSTransactionProxy::instance_ = new RSTransactionProxy();
    EXPECT_EQ(res, false);
    RSTransactionProxy::instance_ = new RSTransactionProxy();
#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
    canvasNode->isNeverOnTree_ = false;
    res = canvasNode->ResetSurface(width, height);
    EXPECT_EQ(res, true);
#endif
}

/**
 * @tc.name: CreateTextureExportRenderNodeInRTTest
 * @tc.desc: test results of CreateRenderNodeForTextureExportSwitch
 * @tc.type: FUNC
 * @tc.require: issueI9KDPI
 */
HWTEST_F(RSCanvasDrawingNodeTest, CreateTextureExportRenderNodeInRTTest, TestSize.Level1)
{
    bool isRenderServiceNode = true;
    RSCanvasDrawingNode::SharedPtr canvasNode = RSCanvasDrawingNode::Create(isRenderServiceNode);
    canvasNode->CreateRenderNodeForTextureExportSwitch();
    EXPECT_NE(RSTransactionProxy::GetInstance(), nullptr);

    delete RSTransactionProxy::instance_;
    RSTransactionProxy::instance_ = nullptr;
    canvasNode->CreateRenderNodeForTextureExportSwitch();
    EXPECT_EQ(RSTransactionProxy::GetInstance(), nullptr);
    RSTransactionProxy::instance_ = new RSTransactionProxy();
}

/**
 * @tc.name: GetBitmapTest
 * @tc.desc: test results of GetBitmap
 * @tc.type: FUNC
 * @tc.require: issueI9KDPI
 */
HWTEST_F(RSCanvasDrawingNodeTest, GetBitmapTest, TestSize.Level1)
{
    bool isRenderServiceNode = true;
    auto drawingNode = std::make_shared<RSCanvasDrawingNode>(isRenderServiceNode);
    Drawing::Bitmap bitmap;
    std::shared_ptr<Drawing::DrawCmdList> drawCmdList;
    Drawing::Rect rect;
    bool res = drawingNode->GetBitmap(bitmap, drawCmdList, &rect);
    EXPECT_EQ(res, false);

    RSSystemProperties::GetUniRenderEnabled();
    RSSystemProperties::isUniRenderEnabled_ = true;
    drawingNode->GetBitmap(bitmap, drawCmdList, &rect);
    ASSERT_TRUE(RSSystemProperties::isUniRenderEnabled_);

    drawCmdList = std::make_shared<Drawing::DrawCmdList>();
    res = drawingNode->GetBitmap(bitmap, drawCmdList, &rect);
    EXPECT_EQ(res, false);
}

/**
 * @tc.name: GetBitmapInvalidBitmapTest
 * @tc.desc: Test GetBitmap returns false when bitmap is not valid in non-renderservice path
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, GetBitmapInvalidBitmapTest, TestSize.Level1)
{
    auto drawingNode = std::make_shared<RSCanvasDrawingNode>(false);
    Drawing::Bitmap bitmap;
    std::shared_ptr<Drawing::DrawCmdList> drawCmdList;
    Drawing::Rect rect;
    // When node is not a render service node and bitmap from render thread is invalid,
    // GetBitmap should return false (not true as the old bug would have done)
    bool res = drawingNode->GetBitmap(bitmap, drawCmdList, &rect);
    ASSERT_FALSE(res);
}

/**
 * @tc.desc: test results of GetPixelmap
 * @tc.type: FUNC
 * @tc.require: issueI9KDPI
 */
HWTEST_F(RSCanvasDrawingNodeTest, GetPixelmapTest, TestSize.Level1)
{
    auto drawingNode = std::make_shared<RSCanvasDrawingNode>(true);
    std::shared_ptr<Media::PixelMap> pixelmap;
    std::shared_ptr<Drawing::DrawCmdList> drawCmdList;
    Drawing::Rect rect;
    bool res = drawingNode->GetPixelmap(pixelmap, drawCmdList, &rect);
    EXPECT_EQ(res, false);

    pixelmap = std::make_shared<Media::PixelMap>();
    drawingNode->GetPixelmap(pixelmap, drawCmdList, &rect);
    EXPECT_EQ(res, false);

    pixelmap = nullptr;
    res = drawingNode->GetPixelmap(pixelmap, drawCmdList, &rect);
    EXPECT_EQ(res, false);

    RSSystemProperties::GetUniRenderEnabled();
    RSSystemProperties::isUniRenderEnabled_ = true;
    drawingNode->GetPixelmap(pixelmap, drawCmdList, &rect);
    ASSERT_TRUE(RSSystemProperties::isUniRenderEnabled_);

    pixelmap = std::make_shared<Media::PixelMap>();
    res = drawingNode->GetPixelmap(pixelmap, drawCmdList, &rect);
    EXPECT_EQ(res, false);

    auto drawingNode1 = std::make_shared<RSCanvasDrawingNode>(false, true);
    RSCanvasDrawingNodeCommandHelper::Create(RSRenderThread::Instance().GetContext(), drawingNode1->GetId(), true);
    pixelmap = std::make_shared<Media::PixelMap>();
    res = drawingNode1->GetPixelmap(pixelmap, drawCmdList, &rect);
    EXPECT_EQ(res, false);
}

/**
 * @tc.name: Create_TextureExportNodeDisablesHybrid
 * @tc.desc: Test that isTextureExportNode=true results in hybridEnabled_=false regardless of globalHybridEnabled_
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, Create_TextureExportNodeDisablesHybrid, TestSize.Level1)
{
    RSCanvasDrawingNode::SharedPtr normalNode = RSCanvasDrawingNode::Create(true, false);
    RSCanvasDrawingNode::SharedPtr textureExportNode = RSCanvasDrawingNode::Create(true, true);
    ASSERT_NE(normalNode, nullptr);
    ASSERT_NE(textureExportNode, nullptr);
#ifdef RS_MODIFIERS_DRAW_ENABLE
    ASSERT_FALSE(textureExportNode->hybridEnabled_);
    ASSERT_EQ(normalNode->hybridEnabled_, RSCanvasDrawingNode::globalHybridEnabled_);
#else
    ASSERT_FALSE(textureExportNode->hybridEnabled_);
    ASSERT_FALSE(normalNode->hybridEnabled_);
#endif
}

/**
 * @tc.name: SetNodeState_TextureExportNode
 * @tc.desc: Test SetNodeState returns false when isTextureExportNode disables hybrid
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, SetNodeState_TextureExportNode, TestSize.Level1)
{
    RSCanvasDrawingNode::SharedPtr textureExportNode = RSCanvasDrawingNode::Create(true, true);
    ASSERT_NE(textureExportNode, nullptr);
    ASSERT_FALSE(textureExportNode->hybridEnabled_);
    bool res = textureExportNode->SetNodeState(RSNodeState::ACTIVE);
    ASSERT_FALSE(res);
}

/**
 * @tc.name: ResetSurface_HybridEnabledPath
 * @tc.desc: Test ResetSurface takes ResetSurfaceForClientRender path when hybridEnabled_ is true
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, ResetSurface_HybridEnabledPath, TestSize.Level1)
{
    RSCanvasDrawingNode::SharedPtr canvasNode = RSCanvasDrawingNode::Create(true, false);
    ASSERT_NE(canvasNode, nullptr);
#ifdef RS_MODIFIERS_DRAW_ENABLE
    RSCanvasDrawingNode::maxGpuSupportedWidth_ = 10000;
    RSCanvasDrawingNode::maxGpuSupportedHeight_ = 10000;
    if (canvasNode->hybridEnabled_) {
        canvasNode->ResetSurface(100, 100);
        ASSERT_FALSE(canvasNode->sizeOutOfGpuLimit_);
        canvasNode->ResetSurface(20000, 20000);
        ASSERT_TRUE(canvasNode->sizeOutOfGpuLimit_);
    }
    RSCanvasDrawingNode::maxGpuSupportedWidth_ = 0;
    RSCanvasDrawingNode::maxGpuSupportedHeight_ = 0;
#else
    bool ret = canvasNode->ResetSurface(100, 100);
    ASSERT_TRUE(ret);
#endif
}

#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
/**
 * @tc.name: PreAllocateDMABufferTest
 * @tc.desc: test results of PreAllocateDMABuffer
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, PreAllocateDMABufferTest, TestSize.Level1)
{
    auto uidirector = CreateRSUIDirector();
    auto rsUIContext = uidirector->GetRSUIContext();
    auto node = RSCanvasDrawingNode::Create(true, false, rsUIContext);
    node->surfaceBufferMutex_ = std::make_shared<ffrt::mutex>();
    auto nodeId = node->GetId();
    std::weak_ptr<RSCanvasDrawingNode> weakNode = node;
    node->PreAllocateDMABuffer(weakNode, nodeId, 100, 100, 1);
    ASSERT_EQ(node->canvasSurfaceBuffer_, nullptr);
    node->resetSurfaceIndex_ = RSCanvasDrawingNode::GenerateResetSurfaceIndex();
    node->PreAllocateDMABuffer(weakNode, nodeId, 0, 0, 1);
    ASSERT_EQ(node->canvasSurfaceBuffer_, nullptr);
    node->PreAllocateDMABuffer(weakNode, nodeId, 100, 100, node->resetSurfaceIndex_);
    ASSERT_NE(node->canvasSurfaceBuffer_, nullptr);
    node->resetSurfaceIndex_ = 10;
    node->canvasSurfaceBuffer_ = nullptr;
    node->PreAllocateDMABuffer(node, nodeId, 0, 0, 10);
    ASSERT_EQ(node->canvasSurfaceBuffer_, nullptr);
    node->resetSurfaceIndex_ = 0;
    node->canvasSurfaceBuffer_ = nullptr;
    node->PreAllocateDMABuffer(node, nodeId, 100, 100, 0);
    ASSERT_EQ(node->canvasSurfaceBuffer_, nullptr);
    node->resetSurfaceIndex_ = 0;
    node->canvasSurfaceBuffer_ = nullptr;
    node->PreAllocateDMABuffer(node, nodeId, 100, 100, 0);
    ASSERT_EQ(node->canvasSurfaceBuffer_, nullptr);
    RSUIContextManager::MutableInstance().DestroyContext(rsUIContext->GetToken());
}

/**
 * @tc.name: CheckNodeAndSurfaceBufferStateTest
 * @tc.desc: test results of CheckNodeAndSurfaceBufferState
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, CheckNodeAndSurfaceBufferStateTest, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasDrawingNode>(true);
    node->surfaceBufferMutex_ = std::make_shared<ffrt::mutex>();
    node->resetSurfaceIndex_ = 1;
    auto buffer = SurfaceBuffer::Create();
    node->canvasSurfaceBuffer_ = buffer;
    auto nodeId = node->GetId();
    std::weak_ptr<RSCanvasDrawingNode> weakNode = node;
    auto ret = node->CheckNodeAndSurfaceBufferState(weakNode, nodeId, 1);
    ASSERT_FALSE(ret);
    ret = node->CheckNodeAndSurfaceBufferState(weakNode, nodeId, 2);
    ASSERT_FALSE(ret);
    node->canvasSurfaceBuffer_ = nullptr;
    ret = node->CheckNodeAndSurfaceBufferState(weakNode, nodeId, 1);
    ASSERT_TRUE(ret);
    ret = node->CheckNodeAndSurfaceBufferState(weakNode, nodeId, 2);
    ASSERT_FALSE(ret);
    std::shared_ptr<RSCanvasDrawingNode> nullNode = nullptr;
    ret = node->CheckNodeAndSurfaceBufferState(nullNode, nodeId, 2);
    ASSERT_FALSE(ret);
}

/**
 * @tc.name: OnSurfaceBufferChangedTest
 * @tc.desc: test results of OnSurfaceBufferChanged
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, OnSurfaceBufferChangedTest, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasDrawingNode>(true);
    node->surfaceBufferMutex_ = std::make_shared<ffrt::mutex>();
    node->resetSurfaceIndex_ = 1;
    auto buffer = SurfaceBuffer::Create();
    node->canvasSurfaceBuffer_ = buffer;
    node->OnSurfaceBufferChanged(nullptr, 1);
    ASSERT_EQ(node->canvasSurfaceBuffer_, nullptr);
    node->OnSurfaceBufferChanged(buffer, 2);
    ASSERT_EQ(node->canvasSurfaceBuffer_, nullptr);
}

/**
 * @tc.name: SetIsOnTheTreeTest
 * @tc.desc: test results of SetIsOnTheTree
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, SetIsOnTheTreeTest, TestSize.Level1)
{
    auto node = std::make_shared<RSCanvasDrawingNode>(true);
    node->isNeverOnTree_ = true;
    node->SetIsOnTheTree(true);
    ASSERT_FALSE(node->isNeverOnTree_);
    node->isNeverOnTree_ = true;
    node->resetSurfaceParams_ = std::make_unique<RSCanvasDrawingNode::ResetSurfaceParams>(100, 100, 1);
    node->SetIsOnTheTree(true);
    ASSERT_FALSE(node->isNeverOnTree_);
    ASSERT_EQ(node->resetSurfaceParams_, nullptr);
    node->isNeverOnTree_ = true;
    node->SetIsOnTheTree(false);
    ASSERT_TRUE(node->isNeverOnTree_);
    node->isNeverOnTree_ = false;
    node->SetIsOnTheTree(true);
    ASSERT_FALSE(node->isNeverOnTree_);
    node->isNeverOnTree_ = false;
    node->SetIsOnTheTree(false);
    ASSERT_FALSE(node->isNeverOnTree_);
}

/**
 * @tc.name: DestructorBranchesTest001
 * @tc.desc: Test destructor with resetSurfaceIndex_ > 0
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, DestructorBranchesTest001, TestSize.Level1)
{
    // Test Case 1: resetSurfaceIndex_ > 0 && SubmitCanvasPreAllocatedBuffer fails
    {
        auto node = std::make_shared<RSCanvasDrawingNode>(true);
        node->resetSurfaceIndex_ = 1;
        node->canvasSurfaceBuffer_ = SurfaceBuffer::Create();
        ASSERT_NE(node, nullptr);
        ASSERT_GT(node->resetSurfaceIndex_, 0);
    }
    // Test Case 2: resetSurfaceIndex_ > 0 && SubmitCanvasPreAllocatedBuffer succeeds
    {
        auto node = std::make_shared<RSCanvasDrawingNode>(true);
        node->resetSurfaceIndex_ = 1;
        node->canvasSurfaceBuffer_ = SurfaceBuffer::Create();
        ASSERT_NE(node, nullptr);
        ASSERT_GT(node->resetSurfaceIndex_, 0);
    }
}

/**
 * @tc.name: DestructorBranchesTest002
 * @tc.desc: Test destructor with resetSurfaceIndex_ == 0
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, DestructorBranchesTest002, TestSize.Level1)
{
    // Test Case 3: resetSurfaceIndex_ == 0 && SubmitCanvasPreAllocatedBuffer fails
    {
        auto node = std::make_shared<RSCanvasDrawingNode>(true);
        node->resetSurfaceIndex_ = 0;
        node->canvasSurfaceBuffer_ = SurfaceBuffer::Create();
        ASSERT_NE(node, nullptr);
        ASSERT_EQ(node->resetSurfaceIndex_, 0);
    }
    // Test Case 4: resetSurfaceIndex_ == 0 && SubmitCanvasPreAllocatedBuffer succeeds
    {
        auto node = std::make_shared<RSCanvasDrawingNode>(true);
        node->resetSurfaceIndex_ = 0;
        node->canvasSurfaceBuffer_ = nullptr;
        ASSERT_NE(node, nullptr);
        ASSERT_EQ(node->resetSurfaceIndex_, 0);
    }
    RSCanvasDrawingNode::preAllocateDmaCcm_ = true;
    {
        auto node = RSCanvasDrawingNode::Create(true);
        node->resetSurfaceIndex_ = 1;
        ASSERT_NE(node, nullptr);
    }
}

/**
 * @tc.name: DestructorWithDmaBufferTest
 * @tc.desc: Test destructor behavior with DMA buffer scenarios
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, DestructorWithDmaBufferTest, TestSize.Level1)
{
    // Test with resetSurfaceIndex > 0
    {
        RSCanvasDrawingNode::preAllocateDmaCcm_ = true;
        auto node = RSCanvasDrawingNode::Create(true);
        node->resetSurfaceIndex_ = 2;
        node->canvasSurfaceBuffer_ = SurfaceBuffer::Create();
        ASSERT_NE(node->canvasSurfaceBuffer_, nullptr);
    }
    // Test with resetSurfaceIndex == 0
    {
        RSCanvasDrawingNode::preAllocateDmaCcm_ = true;
        auto node = RSCanvasDrawingNode::Create(true);
        node->resetSurfaceIndex_ = 0;
        node->canvasSurfaceBuffer_ = SurfaceBuffer::Create();
        ASSERT_NE(node->canvasSurfaceBuffer_, nullptr);
    }
    // Test with null buffer
    {
        RSCanvasDrawingNode::preAllocateDmaCcm_ = true;
        auto node = RSCanvasDrawingNode::Create(true);
        node->resetSurfaceIndex_ = 1;
        node->canvasSurfaceBuffer_ = nullptr;
        ASSERT_EQ(node->canvasSurfaceBuffer_, nullptr);
    }
}

/**
 * @tc.name: GetPixelmapForHybridTest
 * @tc.desc: Test GetPixelmapForHybridTest
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, GetPixelmapForHybridTest, TestSize.Level1)
{
    auto drawingNode = RSCanvasDrawingNode::Create(true);
    std::shared_ptr<Media::PixelMap> pixelmap = nullptr;
    std::shared_ptr<Drawing::DrawCmdList> drawCmdList;
    Drawing::Rect rect;
    bool res = drawingNode->GetPixelmap(pixelmap, drawCmdList, &rect);
    EXPECT_EQ(res, false);
}

/**
 * @tc.name: SetNodeStateTest001
 * @tc.desc: Test SetNodeState when not hybrid enabled
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, SetNodeStateTest001, TestSize.Level1)
{
    auto drawingNode = RSCanvasDrawingNode::Create(true);
    bool res = drawingNode->SetNodeState(RSNodeState::ACTIVE);
    EXPECT_EQ(res, RSSystemProperties::GetHybridRenderCanvasEnabled());
}

/**
 * @tc.name: ResetSurfaceForClientRenderTest
 * @tc.desc: Test ResetSurfaceForClientRender
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, ResetSurfaceForClientRenderTest, TestSize.Level1)
{
    RSCanvasDrawingNode::SharedPtr canvasNode = RSCanvasDrawingNode::Create(true);
    int width = 100;
    int height = 100;
    auto ret = canvasNode->ResetSurface(width, height);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: ResetSurface_ForceDisableDmaPreAllocateTest
 * @tc.desc: Test ResetSurface with forceDisableDmaPreAllocate parameter
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, ResetSurface_ForceDisableDmaPreAllocateTest, TestSize.Level1)
{
    auto node = RSCanvasDrawingNode::Create(true);
    ASSERT_NE(node, nullptr);
    node->hybridEnabled_ = false;
    node->surfaceBufferMutex_ = std::make_shared<ffrt::mutex>();
    RSCanvasDrawingNode::preAllocateDmaCcm_ = true;
    bool ret = node->ResetSurface(100, 100, true);
    EXPECT_TRUE(ret);
    EXPECT_FALSE(node->preAllocateDmaCcm_);

    node = RSCanvasDrawingNode::Create(true);
    ASSERT_NE(node, nullptr);
    node->hybridEnabled_ = false;
    node->surfaceBufferMutex_ = std::make_shared<ffrt::mutex>();
    RSCanvasDrawingNode::preAllocateDmaCcm_ = true;
    ret = node->ResetSurface(100, 100, false);
    EXPECT_TRUE(ret);
    EXPECT_TRUE(node->preAllocateDmaCcm_);

    node = RSCanvasDrawingNode::Create(true);
    ASSERT_NE(node, nullptr);
    node->hybridEnabled_ = false;
    node->surfaceBufferMutex_ = std::make_shared<ffrt::mutex>();
    RSCanvasDrawingNode::preAllocateDmaCcm_ = false;
    ret = node->ResetSurface(100, 100, true);
    EXPECT_TRUE(ret);
    EXPECT_FALSE(node->preAllocateDmaCcm_);

    node = RSCanvasDrawingNode::Create(true);
    ASSERT_NE(node, nullptr);
    node->hybridEnabled_ = false;
    node->surfaceBufferMutex_ = std::make_shared<ffrt::mutex>();
    RSCanvasDrawingNode::preAllocateDmaCcm_ = false;
    ret = node->ResetSurface(100, 100, false);
    EXPECT_TRUE(ret);
    EXPECT_FALSE(node->preAllocateDmaCcm_);
}
#endif

#ifdef RS_MODIFIERS_DRAW_ENABLE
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

// RSSurfaceOhosVulkan-derived surface for the case that really runs DetachDrawable: it unconditionally casts
// producerSurface_ to RSSurfaceOhosVulkan, which is only legal on such a derivative.
// SetRenderContext is still counted so the rebind on the target thread can be asserted.
class TestSurfaceOhosVulkanForSetContext : public RSSurfaceOhosVulkan {
public:
    explicit TestSurfaceOhosVulkanForSetContext(const sptr<Surface>& producer) : RSSurfaceOhosVulkan(producer) {}

    void SetRenderContext(std::shared_ptr<RenderContext> context) override
    {
        RSSurfaceOhosVulkan::SetRenderContext(context);
        setRenderContextCount_++;
    }

    int setRenderContextCount_ = 0;
};

std::shared_ptr<TestSurfaceOhosVulkanForSetContext> CreateSetContextTestProducerSurface()
{
    sptr<IConsumerSurface> cSurface = IConsumerSurface::Create("SetContextTestSurface");
    sptr<IBufferProducer> bp = cSurface->GetProducer();
    return std::make_shared<TestSurfaceOhosVulkanForSetContext>(Surface::CreateSurfaceAsProducer(bp));
}

/**
 * @tc.name: RenderInClientTest001
 * @tc.desc: Test RenderInClient with null drawCmdList
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, RenderInClientTest001, TestSize.Level1)
{
    auto drawingNode = RSCanvasDrawingNode::Create(true);
    auto ret = drawingNode->RenderInClient(nullptr);
    EXPECT_FALSE(ret);

    drawingNode = RSCanvasDrawingNode::Create(true);
    auto drawCmdList = std::make_shared<Drawing::DrawCmdList>();
    ret = drawingNode->RenderInClient(drawCmdList);
    EXPECT_FALSE(ret);

    auto uidirector = CreateRSUIDirector();
    auto rsUIContext = uidirector->GetRSUIContext();
    rsUIContext->canvasModifiersDrawAgent_ =
        std::make_shared<RSCanvasModifiersDrawAgent>(rsUIContext->rsRenderInterface_);
    drawingNode = RSCanvasDrawingNode::Create(true, false, rsUIContext);
    drawingNode->hybridEnabled_ = true;
    drawingNode->sizeOutOfGpuLimit_ = false;
    drawCmdList = std::make_shared<Drawing::DrawCmdList>();
    ret = drawingNode->RenderInClient(drawCmdList);
    EXPECT_FALSE(ret);
    auto opItem = std::make_shared<Drawing::DrawRectOpItem>(Drawing::Rect(0, 0, 5, 5), Drawing::Paint());
    drawCmdList = std::make_shared<Drawing::DrawCmdList>(5, 5, Drawing::DrawCmdList::UnmarshalMode::DEFERRED);
    drawCmdList->AddDrawOp(opItem);
    ret = drawingNode->RenderInClient(drawCmdList);
    EXPECT_TRUE(ret);
    ret = drawingNode->RenderInClient(nullptr);
    EXPECT_FALSE(ret);
    rsUIContext->canvasModifiersDrawAgent_->WaitAllTasksFinish();
    rsUIContext->canvasModifiersDrawAgent_->Destroy();
    rsUIContext->canvasModifiersDrawAgent_ = nullptr;
}

/**
 * @tc.name: OnCreate_NullCheckEarlyReturn
 * @tc.desc: Test OnCreate returns early on null uiContext/agent/renderInterface
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, OnCreate_NullCheckEarlyReturn, TestSize.Level1)
{
    // Disable DMA pre-allocation to avoid VK path in destructor accessing uninitialized surfaceBufferMutex_
    RSCanvasDrawingNode::preAllocateDmaCcm_ = false;

    // Branch 1: uiContext == nullptr → early return
    auto nodeNoCtx = RSCanvasDrawingNode::Create(true);
    ASSERT_NE(nodeNoCtx, nullptr);
    nodeNoCtx->OnCreate();
    EXPECT_EQ(nodeNoCtx->GetRSUIContext(), nullptr);

    // Branch 2 & 3: use texture export nodes (hybridEnabled_=false) so Create() won't
    // call OnCreate() internally, avoiding GPU init and DDGR process-exit crash.
    // Then manually call OnCreate() to test null-check early returns.
    auto uidirector = CreateRSUIDirector();
    auto rsUIContext = (uidirector != nullptr) ? uidirector->GetRSUIContext() : nullptr;

    // Branch 2: uiContext != nullptr but canvasModifiersDrawAgent == nullptr
    auto nodeNullAgent = RSCanvasDrawingNode::Create(true, true, rsUIContext);
    ASSERT_NE(nodeNullAgent, nullptr);
    auto ctx = nodeNullAgent->GetRSUIContext();
    if (ctx != nullptr) {
        auto savedAgent = ctx->canvasModifiersDrawAgent_;
        ctx->canvasModifiersDrawAgent_ = nullptr;
        nodeNullAgent->OnCreate();
        ctx->canvasModifiersDrawAgent_ = savedAgent;
        EXPECT_EQ(nodeNullAgent->GetRSUIContext(), ctx);
    }

    // Branch 3: agent != nullptr but renderInterface == nullptr
    auto nodeNullRI = RSCanvasDrawingNode::Create(true, true, rsUIContext);
    ASSERT_NE(nodeNullRI, nullptr);
    auto ctx2 = nodeNullRI->GetRSUIContext();
    if (ctx2 != nullptr && ctx2->canvasModifiersDrawAgent_ != nullptr) {
        auto savedRI = ctx2->rsRenderInterface_;
        ctx2->rsRenderInterface_ = nullptr;
        nodeNullRI->OnCreate();
        ctx2->rsRenderInterface_ = savedRI;
        EXPECT_NE(ctx2->canvasModifiersDrawAgent_, nullptr);
    }
    EXPECT_NE(nodeNullRI, nullptr);
}

/**
 * @tc.name: OnCreate_NormalPath
 * @tc.desc: Test OnCreate normal path where all dependencies are non-null (line 189)
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, OnCreate_NormalPath, TestSize.Level1)
{
    RSCanvasDrawingNode::preAllocateDmaCcm_ = false;
    auto uidirector = CreateRSUIDirector();
    auto rsUIContext = (uidirector != nullptr) ? uidirector->GetRSUIContext() : nullptr;
    if (rsUIContext == nullptr) {
        GTEST_SKIP() << "RSUIContext not available";
    }
    EXPECT_EQ(rsUIContext->GetCanvasModifiersDrawAgent(), nullptr);
    auto node = RSCanvasDrawingNode::Create(true, false, rsUIContext);
    ASSERT_NE(node, nullptr);
    // Wait for async OnNodeCreate task to finish on worker thread
    usleep(1000000); // 1s
    // Proactively destroy CanvasModifiersDraw before test exits
    rsUIContext->DestroyModifiersDraw();
    EXPECT_NE(node, nullptr);
}

/**
 * @tc.name: ResetSurfaceForClientRender_MaxGpuSizeTest
 * @tc.desc: Test ResetSurfaceForClientRender with sizeOutOfGpuLimit when exceeding max GPU buffer size
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, ResetSurfaceForClientRender_MaxGpuSizeTest, TestSize.Level1)
{
    RSCanvasDrawingNode::SharedPtr canvasNode = RSCanvasDrawingNode::Create(true);
    ASSERT_NE(canvasNode, nullptr);
    // Set max GPU size large enough so that 100x100 is within limit
    RSCanvasDrawingNode::maxGpuSupportedWidth_ = 10000;
    RSCanvasDrawingNode::maxGpuSupportedHeight_ = 10000;
    int width = 100;
    int height = 100;
    canvasNode->ResetSurfaceForClientRender(width, height);
    EXPECT_EQ(canvasNode->sizeOutOfGpuLimit_, false);
    // Test exceeding max GPU size
    canvasNode->ResetSurfaceForClientRender(20000, 20000);
    EXPECT_EQ(canvasNode->sizeOutOfGpuLimit_, true);
    // Reset to default
    RSCanvasDrawingNode::maxGpuSupportedWidth_ = 0;
    RSCanvasDrawingNode::maxGpuSupportedHeight_ = 0;
}

/**
 * @tc.name: ResetSurfaceForClientRender_InvalidSizeTest
 * @tc.desc: Test ResetSurfaceForClientRender with invalid sizes (width<=0 or height<=0)
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, ResetSurfaceForClientRender_InvalidSizeTest, TestSize.Level1)
{
    RSCanvasDrawingNode::SharedPtr canvasNode = RSCanvasDrawingNode::Create(true);
    ASSERT_NE(canvasNode, nullptr);
    canvasNode->ResetSurfaceForClientRender(0, 100);
    EXPECT_EQ(canvasNode->sizeOutOfGpuLimit_, true);
    canvasNode->ResetSurfaceForClientRender(100, 0);
    EXPECT_EQ(canvasNode->sizeOutOfGpuLimit_, true);
    canvasNode->ResetSurfaceForClientRender(-1, 100);
    EXPECT_EQ(canvasNode->sizeOutOfGpuLimit_, true);
}

/**
 * @tc.name: OnFinishRecordingNonContentStyleTest
 * @tc.desc: Test OnFinishRecording with non-CONTENT_STYLE modifierType delegates to base
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, OnFinishRecordingNonContentStyleTest, TestSize.Level1)
{
    RSCanvasDrawingNode::SharedPtr canvasNode = RSCanvasDrawingNode::Create(true);
    ASSERT_NE(canvasNode, nullptr);
    auto drawCmdList = std::make_shared<Drawing::DrawCmdList>(100, 100);
    Drawing::DrawCmdListPtr cmdList = drawCmdList;
    canvasNode->OnFinishRecording(cmdList, ModifierNG::RSModifierType::ALPHA);
    ASSERT_NE(cmdList, drawCmdList);
}

/**
 * @tc.name: OnFinishRecordingContentStyleNotHybridTest
 * @tc.desc: Test OnFinishRecording with CONTENT_STYLE and not hybrid render
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, OnFinishRecordingContentStyleNotHybridTest, TestSize.Level1)
{
    RSCanvasDrawingNode::SharedPtr canvasNode = RSCanvasDrawingNode::Create(false);
    ASSERT_NE(canvasNode, nullptr);
    auto drawCmdList = std::make_shared<Drawing::DrawCmdList>(100, 100);
    Drawing::DrawCmdListPtr cmdList = drawCmdList;
    canvasNode->OnFinishRecording(cmdList, ModifierNG::RSModifierType::CONTENT_STYLE);
    ASSERT_NE(cmdList, nullptr);
}

/**
 * @tc.name: OnFinishRecordingContentStyleHybridTest
 * @tc.desc: Test OnFinishRecording with CONTENT_STYLE and hybrid render always calls base class
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, OnFinishRecordingContentStyleHybridTest, TestSize.Level1)
{
    RSCanvasDrawingNode::SharedPtr canvasNode = RSCanvasDrawingNode::Create(true);
    ASSERT_NE(canvasNode, nullptr);
    canvasNode->sizeOutOfGpuLimit_ = false;
    auto drawCmdList = std::make_shared<Drawing::DrawCmdList>(100, 100);
    Drawing::DrawCmdListPtr cmdList = drawCmdList;
    canvasNode->OnFinishRecording(cmdList, ModifierNG::RSModifierType::CONTENT_STYLE);
    if (canvasNode->GetRSUIContext() != nullptr && !canvasNode->sizeOutOfGpuLimit_) {
        ASSERT_EQ(cmdList, nullptr);
    } else {
        ASSERT_NE(cmdList, nullptr);
    }
    ASSERT_NE(canvasNode, nullptr);
}

/**
 * @tc.name: GetBitmap_HybridEnabledSizeOutOfGpuLimit001
 * @tc.desc: Test GetBitmap with hybridEnabled_=true and sizeOutOfGpuLimit_=true
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, GetBitmap_HybridEnabledSizeOutOfGpuLimit001, TestSize.Level1)
{
    auto node = RSCanvasDrawingNode::Create(true, true);
    ASSERT_NE(node, nullptr);
    node->hybridEnabled_ = true;
    node->sizeOutOfGpuLimit_ = true;
    Drawing::Bitmap bitmap;
    auto drawCmdList = std::make_shared<Drawing::DrawCmdList>();
    Drawing::Rect rect(0, 0, 10, 10);
    bool result = node->GetBitmap(bitmap, drawCmdList, &rect);
    EXPECT_FALSE(result);
}

/**
 * @tc.name: GetBitmap_HybridEnabledSizeWithinGpuLimit001
 * @tc.desc: Test GetBitmap with hybridEnabled_=true and sizeOutOfGpuLimit_=false
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, GetBitmap_HybridEnabledSizeWithinGpuLimit001, TestSize.Level1)
{
    auto node = RSCanvasDrawingNode::Create(true, true);
    ASSERT_NE(node, nullptr);
    node->hybridEnabled_ = true;
    node->sizeOutOfGpuLimit_ = false;
    Drawing::Bitmap bitmap;
    auto drawCmdList = std::make_shared<Drawing::DrawCmdList>();
    Drawing::Rect rect(0, 0, 10, 10);
    // hybridEnabled_ && !sizeOutOfGpuLimit_ → tries canvasModifiersDrawAgent path
    // Without a valid agent, returns false
    bool result = node->GetBitmap(bitmap, drawCmdList, &rect);
    EXPECT_FALSE(result);
}

/**
 * @tc.name: GetBitmap_HybridDisabledSizeOutOfGpuLimit001
 * @tc.desc: Test GetBitmap with hybridEnabled_=false and sizeOutOfGpuLimit_=true
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, GetBitmap_HybridDisabledSizeOutOfGpuLimit001, TestSize.Level1)
{
    auto node = RSCanvasDrawingNode::Create(true, true);
    ASSERT_NE(node, nullptr);
    node->hybridEnabled_ = false;
    node->sizeOutOfGpuLimit_ = true;
    Drawing::Bitmap bitmap;
    auto drawCmdList = std::make_shared<Drawing::DrawCmdList>();
    Drawing::Rect rect(0, 0, 10, 10);
    bool result = node->GetBitmap(bitmap, drawCmdList, &rect);
    EXPECT_FALSE(result);
}

/**
 * @tc.name: GetBitmap_HybridEnabledGetBitmapSuccess001
 * @tc.desc: Test GetBitmap when hybridEnabled is true and GetBitmap from agent succeeds
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, GetBitmap_HybridEnabledGetBitmapSuccess001, TestSize.Level1)
{
    auto screenId = RSInterfaces::GetInstance().GetDefaultScreenId();
    sptr<IRemoteObject> connectToRender = RSInterfaces::GetInstance().GetConnectToRenderToken(screenId);
    auto rsUIContext = RSUIContextManager::MutableInstance().CreateRSUIContext(connectToRender);
    ASSERT_NE(rsUIContext, nullptr);
    auto node = RSCanvasDrawingNode::Create(true, false, rsUIContext);
    ASSERT_NE(node, nullptr);
    node->hybridEnabled_ = true;
    node->sizeOutOfGpuLimit_ = false;
    auto agent = rsUIContext->GetCanvasModifiersDrawAgent(true);
    ASSERT_NE(agent, nullptr);
    ASSERT_NE(agent->canvasModifiersDraw_, nullptr);
    agent->canvasModifiersDraw_->StartThread();
    agent->canvasModifiersDraw_->canvasModifiersContext_->cacheDir_ = "/data/local/tmp";
    // All initialisation on the modifier draw thread for correct GPU context
    bool gpuReady = false;
    agent->canvasModifiersDraw_->PostSyncTask(
        [canvasModifiersDraw = agent->canvasModifiersDraw_, nodeId = node->GetId(), &gpuReady]() {
            canvasModifiersDraw->canvasModifiersContext_->GetGpuContext();
            if (canvasModifiersDraw->canvasModifiersContext_->gpuContext_ == nullptr) {
                return;
            }
            gpuReady = true;
            // Create drawable entry and manually set drawingSurface_ via GPU render target
            // since CreateCanvasDrawingNodeSurface needs IPC which fails in test
            auto& drawable = canvasModifiersDraw->drawableMap_[nodeId];
            drawable.nodeId_ = nodeId;
            drawable.width_ = 10;
            drawable.height_ = 10;
            drawable.drawCmdListCache_ = std::make_unique<std::vector<Drawing::DrawCmdListPtr>>();
            auto gpuContext = canvasModifiersDraw->canvasModifiersContext_->gpuContext_;
            auto imageInfo = Drawing::ImageInfo::MakeN32Premul(10, 10);
            drawable.drawingSurface_ = Drawing::Surface::MakeRenderTarget(gpuContext.get(), false, imageInfo);
        });
    Drawing::Bitmap bitmap;
    auto drawCmdList = std::make_shared<Drawing::DrawCmdList>();
    Drawing::Rect rect(0, 0, 10, 10);
    bool result = node->GetBitmap(bitmap, drawCmdList, &rect);
    ASSERT_EQ(gpuReady, result);
    // Verify drawable was set up correctly in the map
    auto& drawableMap = agent->canvasModifiersDraw_->drawableMap_;
    ASSERT_EQ(drawableMap.count(node->GetId()), 1u);
    auto& drawable = drawableMap[node->GetId()];
    EXPECT_EQ(drawable.width_, 10);
    EXPECT_EQ(drawable.height_, 10);
    EXPECT_NE(drawable.drawingSurface_, nullptr);
    EXPECT_NE(drawable.drawCmdListCache_, nullptr);
    // Proper cleanup: release GPU resources before destroying the thread.
    // WaitAllTasksFinish posts ReleaseResource (clears drawableMap_ and GPU context)
    // when RemoveCleanFreeBuffersTask returns true. Then Destroy stops the thread.
    // Without this, GPU resources survive until process exit and crash in Vulkan
    // destructors (VulkanImageView::~VulkanImageView SIGSEGV).
    agent->canvasModifiersDraw_->OnNodeRelease(node->GetId());
    agent->WaitAllTasksFinish();
    agent->Destroy();
    // After cleanup, GPU context should be released
    EXPECT_EQ(agent->canvasModifiersDraw_->canvasModifiersContext_->gpuContext_, nullptr);
    rsUIContext->DestroyModifiersDraw();
    RSUIContextManager::MutableInstance().DestroyContext(rsUIContext->GetToken());
}

/**
 * @tc.name: Create_SceneBoardDisablesHybridEnabled
 * @tc.desc: Test Create() forces hybridEnabled_ to false once the process is marked as a scene board
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, Create_SceneBoardDisablesHybridEnabled, TestSize.Level1)
{
    ASSERT_NE(RSCanvasDrawingNode::Create(true, true), nullptr);
    bool savedHybrid = RSCanvasDrawingNode::globalHybridEnabled_;
    bool savedDma = RSCanvasDrawingNode::preAllocateDmaCcm_;
    bool savedSceneBoard = RSCanvasDrawingNode::isSceneBoard_;
    RSCanvasDrawingNode::globalHybridEnabled_ = true;
    RSCanvasDrawingNode::preAllocateDmaCcm_ = false;
    auto screenId = RSInterfaces::GetInstance().GetDefaultScreenId();
    sptr<IRemoteObject> token = RSInterfaces::GetInstance().GetConnectToRenderToken(screenId);
    auto ctx = RSUIContextManager::MutableInstance().CreateRSUIContext(token);
    ASSERT_NE(ctx, nullptr);
    ctx->MarkAsSceneBoard();
    auto node = RSCanvasDrawingNode::Create(true, false, ctx);
    ASSERT_NE(node, nullptr);
    bool hybridEnabled = node->hybridEnabled_;
    node = nullptr;
    ctx->isSceneBoard_ = false;
    RSCanvasDrawingNode::isSceneBoard_ = savedSceneBoard;
    RSCanvasDrawingNode::globalHybridEnabled_ = savedHybrid;
    RSCanvasDrawingNode::preAllocateDmaCcm_ = savedDma;
    RSUIContextManager::MutableInstance().DestroyContext(ctx->GetToken());
    EXPECT_FALSE(hybridEnabled);
}

namespace {
constexpr uint64_t TEST_CONTEXT_TOKEN_SOURCE = 0x20261210;
constexpr uint64_t TEST_CONTEXT_TOKEN_TARGET = 0x20261211;

// Build an RSUIContext outside of the manager so multiple distinct contexts can coexist.
std::shared_ptr<RSUIContext> CreateLocalRSUIContext(uint64_t token)
{
    sptr<IRemoteObject> emptyRemote = nullptr;
    return std::make_shared<RSUIContext>(token, emptyRemote);
}
} // namespace

/**
 * @tc.name: SetRSUIContext_001_OldContextWithoutAgent
 * @tc.desc: Test SetRSUIContext early-returns when the old context has no draw agent
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, SetRSUIContext_001_OldContextWithoutAgent, TestSize.Level1)
{
    RSCanvasDrawingNode::preAllocateDmaCcm_ = false;
    // node without context: no old agent, early return after the base class assignment
    auto node = RSCanvasDrawingNode::Create(true, true);
    ASSERT_NE(node, nullptr);
    auto newContext = CreateLocalRSUIContext(TEST_CONTEXT_TOKEN_TARGET);
    ASSERT_NE(newContext, nullptr);

    node->SetRSUIContext(newContext);

    EXPECT_EQ(node->GetRSUIContext(), newContext);
    // early return: no agent may be lazily created on the new context
    EXPECT_EQ(newContext->GetCanvasModifiersDrawAgent(), nullptr);
}

/**
 * @tc.name: SetRSUIContext_002_SameContext
 * @tc.desc: Test SetRSUIContext early-returns when new context equals the old one
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, SetRSUIContext_002_SameContext, TestSize.Level1)
{
    RSCanvasDrawingNode::preAllocateDmaCcm_ = false;
    auto context = CreateLocalRSUIContext(TEST_CONTEXT_TOKEN_SOURCE);
    ASSERT_NE(context, nullptr);
    auto node = RSCanvasDrawingNode::Create(true, true, context);
    ASSERT_NE(node, nullptr);
    auto savedAgent = context->GetCanvasModifiersDrawAgent(true);
    ASSERT_NE(savedAgent, nullptr);

    node->SetRSUIContext(context);

    EXPECT_EQ(node->GetRSUIContext(), context);
    // same context: no drawable move, agent untouched
    EXPECT_EQ(context->GetCanvasModifiersDrawAgent(), savedAgent);
    EXPECT_TRUE(savedAgent->canvasModifiersDraw_->drawableMap_.empty());
    savedAgent->canvasModifiersDraw_->Destroy();
}

/**
 * @tc.name: SetRSUIContext_003_NullNewContext
 * @tc.desc: Test SetRSUIContext ignores a null new context
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, SetRSUIContext_003_NullNewContext, TestSize.Level1)
{
    RSCanvasDrawingNode::preAllocateDmaCcm_ = false;
    auto context = CreateLocalRSUIContext(TEST_CONTEXT_TOKEN_SOURCE);
    ASSERT_NE(context, nullptr);
    auto node = RSCanvasDrawingNode::Create(true, true, context);
    ASSERT_NE(node, nullptr);
    auto agent = context->GetCanvasModifiersDrawAgent(true);
    ASSERT_NE(agent, nullptr);

    node->SetRSUIContext(nullptr);

    // base class rejects null: node keeps the old context, no migration attempted
    EXPECT_EQ(node->GetRSUIContext(), context);
    EXPECT_TRUE(agent->canvasModifiersDraw_->drawableMap_.empty());
    agent->canvasModifiersDraw_->Destroy();
}

/**
 * @tc.name: SetRSUIContext_004_MigratesDrawableToNewContext
 * @tc.desc: Test SetRSUIContext moves the drawable from old context agent to the new one, with a
 *           RSSurfaceOhosVulkan-derived producer surface as required by DetachDrawable
 * @tc.type: FUNC
 */
HWTEST_F(RSCanvasDrawingNodeTest, SetRSUIContext_004_MigratesDrawableToNewContext, TestSize.Level1)
{
    RSCanvasDrawingNode::preAllocateDmaCcm_ = false;
    auto oldContext = CreateLocalRSUIContext(TEST_CONTEXT_TOKEN_SOURCE);
    auto newContext = CreateLocalRSUIContext(TEST_CONTEXT_TOKEN_TARGET);
    ASSERT_NE(oldContext, nullptr);
    ASSERT_NE(newContext, nullptr);
    auto node = RSCanvasDrawingNode::Create(true, true, oldContext);
    ASSERT_NE(node, nullptr);
    auto oldAgent = oldContext->GetCanvasModifiersDrawAgent(true);
    ASSERT_NE(oldAgent, nullptr);
    // seed a drawable for this node on the old context's draw, as a real draw thread would;
    // the producer surface must derive from RSSurfaceOhosVulkan because DetachDrawable casts it to that type
    auto stub = CreateSetContextTestProducerSurface();
    ASSERT_NE(stub, nullptr);
    auto& drawable = oldAgent->canvasModifiersDraw_->drawableMap_[node->GetId()];
    drawable.nodeId_ = node->GetId();
    drawable.hasDrawn_ = false;
    drawable.bufferDirty_ = false;
    drawable.producerSurface_ = stub;
    auto newAgent = newContext->GetCanvasModifiersDrawAgent(true);
    ASSERT_NE(newAgent, nullptr);
    // inert GPUContext placeholder so the target attach guard passes
    newAgent->canvasModifiersDraw_->canvasModifiersContext_->gpuContext_ =
        std::make_shared<Drawing::GPUContext>();

    node->SetRSUIContext(newContext);

    EXPECT_EQ(node->GetRSUIContext(), newContext);
    // the drawable left the old context and arrived at the new context with its surface
    EXPECT_TRUE(oldAgent->canvasModifiersDraw_->drawableMap_.empty());
    auto& newMap = newAgent->canvasModifiersDraw_->drawableMap_;
    ASSERT_EQ(newMap.size(), 1u);
    EXPECT_EQ(newMap[node->GetId()].producerSurface_, stub);
    EXPECT_EQ(stub->setRenderContextCount_, 1);
    oldAgent->canvasModifiersDraw_->Destroy();
    newAgent->canvasModifiersDraw_->Destroy();
}
#endif
} // namespace OHOS::Rosen