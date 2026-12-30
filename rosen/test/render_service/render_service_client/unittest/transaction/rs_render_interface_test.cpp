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
#include "gtest/gtest.h"
#include <ui/rs_canvas_node.h>
#include "ui/rs_ui_context.h"
#include "ui/rs_ui_context_manager.h"
#include "transaction/rs_interfaces.h"
#include "transaction/rs_render_interface.h"
#include "ui/rs_ui_context.h"
#include "ui/rs_ui_context_manager.h"
#include "ui/rs_ui_director.h"
#ifdef RS_MODIFIERS_DRAW_ENABLE
#include "ui/rs_root_node.h"
#include "ui/rs_surface_node.h"
#include "ui/rs_ui_context.h"
#endif
using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RSRenderInterfaceTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    static inline std::shared_ptr<RSRenderInterface> rsRenderInterface_ = nullptr;
    void SetUp() override;
    void TearDown() override;
    static inline std::shared_ptr<RSUIDirector>  rsUiDirector_;
};

void RSRenderInterfaceTest::SetUpTestCase() {
    auto screenId = OHOS::Rosen::RSInterfaces::GetInstance().GetDefaultScreenId();
    auto connectToRender = RSInterfaces::GetInstance().GetConnectToRenderToken(screenId);
    rsRenderInterface_ = std::make_shared<RSRenderInterface>(connectToRender);
    auto rsUIContext = RSUIContextManager::MutableInstance().CreateRSUIContext(connectToRender);
    rsUiDirector_ = OHOS::Rosen::RSUIDirector::Create(connectToRender, rsUIContext);
}

void RSRenderInterfaceTest::TearDownTestCase() {}
void RSRenderInterfaceTest::SetUp() {}
void RSRenderInterfaceTest::TearDown() {}

#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
/**
 * @tc.name: RegisterCanvasCallbackTest
 * @tc.desc: test results of RegisterCanvasCallback
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderInterfaceTest, RegisterCanvasCallbackTest, TestSize.Level1)
{
    RSSystemProperties::isUniRenderEnabled_ = true;
    rsRenderInterface_->RegisterCanvasCallback(nullptr);
    rsRenderInterface_->RegisterCanvasCallback(nullptr);
    ASSERT_TRUE(RSSystemProperties::GetUniRenderEnabled());
}

/**
 * @tc.name: SubmitCanvasPreAllocatedBufferTest
 * @tc.desc: test results of SubmitCanvasPreAllocatedBuffer
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, SubmitCanvasPreAllocatedBufferTest, TestSize.Level1)
{
    RSSystemProperties::isUniRenderEnabled_ = true;
    auto ret = rsRenderInterface_->SubmitCanvasPreAllocatedBuffer(1, nullptr, 1);
    ASSERT_NE(ret, 0);
    ret = rsRenderInterface_->SubmitCanvasPreAllocatedBuffer(1, nullptr, 1);
    ASSERT_NE(ret, 0);
}
#endif
/**
 * @tc.name: GetMaxGpuBufferSize001
 * @tc.desc: test GetMaxGpuBufferSize with zero initial values
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, GetMaxGpuBufferSize001, TestSize.Level1)
{
    uint32_t maxWidth = 0;
    uint32_t maxHeight = 0;
    int32_t ret = rsRenderInterface_->GetMaxGpuBufferSize(maxWidth, maxHeight);
    EXPECT_GE(ret, -1);
    RSSystemProperties::isUniRenderEnabled_ = false;
    ret = rsRenderInterface_->GetMaxGpuBufferSize(maxWidth, maxHeight);
    RSSystemProperties::isUniRenderEnabled_ = true;
}

/**
 * @tc.name: GetMaxGpuBufferSize002
 * @tc.desc: test GetMaxGpuBufferSize with zero initial values
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, GetMaxGpuBufferSize002, TestSize.Level1)
{
    uint32_t maxWidth = 0;
    uint32_t maxHeight = 0;
    int32_t ret = rsRenderInterface_->GetMaxGpuBufferSize(maxWidth, maxHeight);
    EXPECT_GE(ret, -1);
}

/**
 * @tc.name: GetMaxGpuBufferSize003
 * @tc.desc: test GetMaxGpuBufferSize with UINT32_MAX
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, GetMaxGpuBufferSize003, TestSize.Level1)
{
    uint32_t maxWidth = UINT32_MAX;
    uint32_t maxHeight = UINT32_MAX;
    int32_t ret = rsRenderInterface_->GetMaxGpuBufferSize(maxWidth, maxHeight);
    EXPECT_GE(ret, -1);
}

/**
 * @tc.name: GetMaxGpuBufferSize004
 * @tc.desc: test GetMaxGpuBufferSize multiple calls consistency
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, GetMaxGpuBufferSize004, TestSize.Level1)
{
    uint32_t maxWidth1 = 0;
    uint32_t maxHeight1 = 0;
    int32_t ret1 = rsRenderInterface_->GetMaxGpuBufferSize(maxWidth1, maxHeight1);

    uint32_t maxWidth2 = 0;
    uint32_t maxHeight2 = 0;
    int32_t ret2 = rsRenderInterface_->GetMaxGpuBufferSize(maxWidth2, maxHeight2);
    EXPECT_EQ(ret1, ret2);
}

/**
 * @tc.name: GetMaxGpuBufferSize005
 * @tc.desc: test GetMaxGpuBufferSize return value
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, GetMaxGpuBufferSize005, TestSize.Level1)
{
    uint32_t maxWidth = 0;
    uint32_t maxHeight = 0;
    int32_t ret = rsRenderInterface_->GetMaxGpuBufferSize(maxWidth, maxHeight);
    EXPECT_GE(ret, -1);
}

/**
 * @tc.name: GetMaxGpuBufferSize006
 * @tc.desc: test GetMaxGpuBufferSize with preset values
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, GetMaxGpuBufferSize006, TestSize.Level1)
{
    uint32_t maxWidth = 2048;
    uint32_t maxHeight = 2048;
    int32_t ret = rsRenderInterface_->GetMaxGpuBufferSize(maxWidth, maxHeight);
    EXPECT_GE(ret, -1);
}

/**
 * @tc.name: GetMaxGpuBufferSize007
 * @tc.desc: test GetMaxGpuBufferSize with different initial values
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, GetMaxGpuBufferSize007, TestSize.Level1)
{
    uint32_t maxWidth1 = 1024;
    uint32_t maxHeight1 = 768;
    int32_t ret1 = rsRenderInterface_->GetMaxGpuBufferSize(maxWidth1, maxHeight1);

    uint32_t maxWidth2 = 4096;
    uint32_t maxHeight2 = 4096;
    int32_t ret2 = rsRenderInterface_->GetMaxGpuBufferSize(maxWidth2, maxHeight2);
    EXPECT_GE(ret1, -1);
    EXPECT_GE(ret2, -1);
}

/*
 * @tc.name: RegisterOcclusionChangeCallback Test
 * @tc.desc: RegisterOcclusionChangeCallback Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, RegisterOcclusionChangeCallback_Test, Function | SmallTest | Level2)
{
    ASSERT_NE(rsRenderInterface_, nullptr);
    OcclusionChangeCallback cb = [](std::shared_ptr<RSOcclusionData> data){};
    int32_t ret = rsRenderInterface_->RegisterOcclusionChangeCallback(cb);
    ASSERT_EQ(ret, 0);
}

/*
 * @tc.name: RegisterSurfaceOcclusionChangeCallback001
 * @tc.desc: RegisterOcclusionChangeCallback interface test.
 * @tc.type: FUNC
 * @tc.require: issueI851VR
 */
HWTEST_F(RSRenderInterfaceTest, RegisterSurfaceOcclusionChangeCallback001, Function | SmallTest | Level2)
{
    ASSERT_NE(rsRenderInterface_, nullptr);
    NodeId id = 0;
    SurfaceOcclusionChangeCallback cb = [](float) {};
    std::vector<float> partitionPoints;
    int32_t ret = rsRenderInterface_->RegisterSurfaceOcclusionChangeCallback(id, cb, partitionPoints);
    EXPECT_NE(ret, 0); // Unable to access IPC due to lack of permissions.
}

/*
 * @tc.name: UnRegisterSurfaceOcclusionChangeCallback001
 * @tc.desc: UnRegisterSurfaceOcclusionChangeCallback interface test.
 * @tc.type: FUNC
 * @tc.require: issueI851VR
 */
HWTEST_F(RSRenderInterfaceTest, UnRegisterSurfaceOcclusionChangeCallback001, Function | SmallTest | Level2)
{
    ASSERT_NE(rsRenderInterface_, nullptr);
    NodeId id = 0;
    int32_t ret = rsRenderInterface_->UnRegisterSurfaceOcclusionChangeCallback(id);
    EXPECT_EQ(ret, RS_CONNECTION_ERROR); // Unable to access IPC due to lack of permissions.
}

/*
 * @tc.name: SetSystemAnimatedScenes
 * @tc.desc: Test SetSystemAnimatedScenes
 * @tc.type: FUNC
 * @tc.require: issueI9ABGS
 */
HWTEST_F(RSRenderInterfaceTest, SetSystemAnimatedScenes, Function | SmallTest | Level2)
{
    ASSERT_TRUE(rsRenderInterface_->SetSystemAnimatedScenes(SystemAnimatedScenes::OTHERS));
}

/*
 * @tc.name: SetFreeMultiWindowStatus_001
 * @tc.desc: Test SetFreeMultiWindowStatus with false.
 * @tc.type: FUNC
 * @tc.require: issueIANPC2
 */
HWTEST_F(RSRenderInterfaceTest, SetFreeMultiWindowStatus_001, Function | SmallTest | Level2)
{
    ASSERT_NE(rsRenderInterface_, nullptr);
    rsRenderInterface_->SetFreeMultiWindowStatus(false);
}

/*
 * @tc.name: SetFreeMultiWindowStatus_002
 * @tc.desc: Test SetFreeMultiWindowStatus with true.
 * @tc.type: FUNC
 * @tc.require: issueIANPC2
 */
HWTEST_F(RSRenderInterfaceTest, SetFreeMultiWindowStatus_002, Function | SmallTest | Level2)
{
    ASSERT_NE(rsRenderInterface_, nullptr);
    rsRenderInterface_->SetFreeMultiWindowStatus(true);
}

/*
 * @tc.name: TakeSurfaceCaptureTest
 * @tc.desc: Test TakeSurfaceCapture.
 * @tc.type: FUNC
 * @tc.require: issue#IC4P5O
 */
HWTEST_F(RSRenderInterfaceTest, TakeSurfaceCaptureTest, Function | SmallTest | Level2)
{
    ASSERT_NE(rsRenderInterface_, nullptr);
    std::shared_ptr<RSDisplayNode> displayNode;
    std::shared_ptr<SurfaceCaptureCallback> callback;
    RSSurfaceCaptureConfig captureConfig;

    bool ret = rsRenderInterface_->TakeSurfaceCapture(displayNode, callback, captureConfig);
    EXPECT_EQ(ret, false);
}

/*
 * @tc.name: TakeSurfaceCaptureWindowSyncTest
 * @tc.desc: Test TakeSurfaceCapture with RSSurfaceNode null node covers windowSync assignment
 * @tc.type: FUNC
 * @tc.require: issueI8V6MD
 */
HWTEST_F(RSRenderInterfaceTest, TakeSurfaceCaptureWindowSyncTest, TestSize.Level1)
{
    ASSERT_NE(rsRenderInterface_, nullptr);
    std::shared_ptr<RSSurfaceNode> node;
    std::shared_ptr<SurfaceCaptureCallback> callback;
    RSSurfaceCaptureConfig captureConfig;

    bool ret = rsRenderInterface_->TakeSurfaceCapture(node, callback, captureConfig);
    EXPECT_EQ(ret, false);
}

/*
 * @tc.name: SetAncoForceDoDirect
 * @tc.desc: Test SetAncoForceDoDirect
 * @tc.type: FUNC
 * @tc.require: issueIBYASC
 */
HWTEST_F(RSRenderInterfaceTest, SetAncoForceDoDirect, Function | SmallTest | Level2)
{
    ASSERT_NE(rsRenderInterface_, nullptr);
    bool res = rsRenderInterface_->SetAncoForceDoDirect(false);
    ASSERT_EQ(res, false);
}
/*
 * @tc.name: SetLayerTopForHWCTest
 * @tc.desc: Test SetLayerTopForHWC
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderInterfaceTest, SetLayerTopForHWCTest, Function | SmallTest | Level2)
{
    ASSERT_NE(rsRenderInterface_, nullptr);
    NodeId id = 0;
    rsRenderInterface_->SetLayerTopForHWC(id, true, static_cast<uint32_t>(TopLayerZOrder::CHARGE_ACTION_TEXT));
}

/**
 * @tc.name: ClearUifirstCache
 * @tc.desc: Test ClearUifirstCache
 * @tc.type: FUNC
 * @tc.require: issueICK4SM
 */
HWTEST_F(RSRenderInterfaceTest, ClearUifirstCache, Function | SmallTest | Level2)
{
    ASSERT_NE(rsRenderInterface_, nullptr);
    NodeId nodeId = 1;
    rsRenderInterface_->ClearUifirstCache(nodeId);
}

/*
 * @tc.name: GetScreenHDRStatus001
 * @tc.desc: Test GetScreenHDRStatus
 * @tc.type: FUNC
 * @tc.require: issueICK4SM
 */
HWTEST_F(RSRenderInterfaceTest, GetScreenHDRStatus001, Function | SmallTest | Level2)
{
    auto screenId = RSInterfaces::GetInstance().GetDefaultScreenId();
    EXPECT_NE(screenId, INVALID_SCREEN_ID);

    HdrStatus hdrStatus = HdrStatus::NO_HDR;
    int ret = rsRenderInterface_->GetScreenHDRStatus(screenId, hdrStatus);
    EXPECT_EQ(ret, StatusCode::SUCCESS);

    ret = rsRenderInterface_->GetScreenHDRStatus(INVALID_SCREEN_ID, hdrStatus);
    EXPECT_EQ(ret, StatusCode::SCREEN_NOT_FOUND);
}

/*
 * @tc.name: GetBrightnessInfoTest
 * @tc.desc: Test GetBrightnessInfo
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderInterfaceTest, GetBrightnessInfoTest, Function | SmallTest | Level2)
{
    ASSERT_NE(rsRenderInterface_, nullptr);
    BrightnessInfo info = {0};
    ASSERT_EQ(rsRenderInterface_->GetBrightnessInfo(0, info), 0);
    ASSERT_NE(info.currentHeadroom, 0);
    ASSERT_NE(info.maxHeadroom, 0);
    ASSERT_NE(info.sdrNits, 0);
}

/**
 * @tc.name: SetLogicalCameraRotationCorrection
 * @tc.desc: SetLogicalCameraRotationCorrection
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, SetLogicalCameraRotationCorrection, Function | SmallTest | Level2)
{
    ScreenId screenId = 0;
    ScreenRotation logicalRotation = ScreenRotation::ROTATION_90;
    EXPECT_EQ(rsRenderInterface_->SetLogicalCameraRotationCorrection(screenId, logicalRotation), SUCCESS);
}

/**
 * @tc.name: TakeSurfaceCaptureForUI001
 * @tc.desc: test results of TakeSurfaceCaptureForUI
 * @tc.type: FUNC
 * @tc.require: issueI9N0I9
 */
HWTEST_F(RSRenderInterfaceTest, TakeSurfaceCaptureForUI001, TestSize.Level1)
{
    class TestSurfaceCapture : public SurfaceCaptureCallback {
    public:
        explicit TestSurfaceCapture() {}
        ~TestSurfaceCapture() {}
        void OnSurfaceCapture(std::shared_ptr<Media::PixelMap> pixelmap) override {}
        void OnSurfaceCaptureHDR(std::shared_ptr<Media::PixelMap> pixelmap,
            std::shared_ptr<Media::PixelMap> pixelMapHDR) override {}
    };

    auto callback = std::make_shared<TestSurfaceCapture>();
    bool res = rsRenderInterface_->TakeSurfaceCaptureForUI(nullptr, callback, 1.f, 1.f, true);
    EXPECT_TRUE(res == false);

    auto node = std::make_shared<RSNode>(true);
    res = rsRenderInterface_->TakeSurfaceCaptureForUI(nullptr, callback, 1.f, 1.f, true);
    EXPECT_TRUE(res == false);

    RSUINodeType type = node->GetType();
    type = RSUINodeType::UNKNOW;
    res = rsRenderInterface_->TakeSurfaceCaptureForUI(nullptr, callback, 1.f, 1.f, true);
    EXPECT_TRUE(res == false);

    RSDisplayNodeConfig config;
    auto rsDisplayNode = RSDisplayNode::Create(config, rsUiDirector_->GetRSUIContext());
    res = rsRenderInterface_->TakeSurfaceCaptureForUI(rsDisplayNode, callback, 1.f, 1.f, true);
    EXPECT_TRUE(res == false);
}

/**
 * @tc.name: TakeSurfaceCaptureForUI002
 * @tc.desc: test results of TakeSurfaceCaptureForUI
 * @tc.type: FUNC
 * @tc.require: issueIA61E9
 */
HWTEST_F(RSRenderInterfaceTest, TakeSurfaceCaptureForUI002, TestSize.Level1)
{
    std::shared_ptr<RSNode> node = nullptr;
    std::shared_ptr<SurfaceCaptureCallback> callback = nullptr;
    bool res = rsRenderInterface_->TakeSurfaceCaptureForUI(node, callback, 1.f, 1.f, true);
    EXPECT_TRUE(res == false);

    node = std::make_shared<RSNode>(true);
    res = rsRenderInterface_->TakeSurfaceCaptureForUI(node, callback, 1.f, 1.f, true);
    EXPECT_TRUE(res == false);

    node = std::make_shared<RSCanvasNode>(true);
    res = rsRenderInterface_->TakeSurfaceCaptureForUI(node, callback, 1.f, 1.f, true);
    EXPECT_FALSE(res);
}

/**
 * @tc.name: TakeSurfaceCaptureForUI003
 * @tc.desc: test results of TakeSurfaceCaptureForUI
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, TakeSurfaceCaptureForUI003, TestSize.Level1)
{
    std::shared_ptr<RSNode> node = nullptr;
    std::shared_ptr<SurfaceCaptureCallback> callback = nullptr;
    Drawing::Rect specifiedAreaRect(0.f, 0.f, 0.f, 0.f);
    bool res = rsRenderInterface_->TakeSurfaceCaptureForUI(node, callback, 1.f, 1.f, true, specifiedAreaRect);
    EXPECT_TRUE(res == false);

    node = std::make_shared<RSNode>(true);
    res = rsRenderInterface_->TakeSurfaceCaptureForUI(node, callback, 1.f, 1.f, true, specifiedAreaRect);
    EXPECT_TRUE(res == false);
}

/**
 * @tc.name: RegisterTransactionDataCallback001
 * @tc.desc: RegisterTransactionDataCallback Test callback does not exist
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, RegisterTransactionDataCallback001, TestSize.Level1)
{
    uint64_t token = 123;
    uint64_t timeStamp = 456;
    bool res = rsRenderInterface_->RegisterTransactionDataCallback(token, timeStamp, nullptr);
    EXPECT_TRUE(res == false);
}

/**
 * @tc.name: RegisterTransactionDataCallback002
 * @tc.desc: RegisterTransactionDataCallback Test callback exist
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, RegisterTransactionDataCallback002, TestSize.Level1)
{
    uint64_t token = 123;
    uint64_t timeStamp = 456;
    std::function<void()> callback = []() {};
    bool res = rsRenderInterface_->RegisterTransactionDataCallback(token, timeStamp, callback);
    EXPECT_TRUE(res == true);
}

/**
 * @tc.name: TakeSurfaceCaptureSoloNodeList001
 * @tc.desc: test results of TakeSurfaceCaptureSoloNodeList
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, TakeSurfaceCaptureSoloNodeList001, TestSize.Level1)
{
    std::shared_ptr<RSNode> node = nullptr;
    RSSurfaceCaptureSoloResult res = rsRenderInterface_->TakeSurfaceCaptureSoloNodeList(node);
    EXPECT_TRUE(res.pixelMapIdPairVector.empty());
    EXPECT_EQ(res.errorCode, CaptureError::CAPTURE_NO_NODE);
}

/**
 * @tc.name: RegisterSurfaceBufferCallback001
 * @tc.desc: test results of RegisterSurfaceBufferCallback
 * @tc.type: FUNC
 * @tc.require: issueIASMZG
 */
HWTEST_F(RSRenderInterfaceTest, RegisterSurfaceBufferCallback001, TestSize.Level1)
{
    class TestSurfaceBufferCallback : public SurfaceBufferCallback {
    public:
        void OnFinish(const FinishCallbackRet& ret) {}
        void OnAfterAcquireBuffer(const AfterAcquireBufferRet& ret) {}
    };

    bool res = rsRenderInterface_->RegisterSurfaceBufferCallback(1, 1, nullptr);
    EXPECT_FALSE(res);

    auto callback = std::make_shared<TestSurfaceBufferCallback>();
    res = rsRenderInterface_->RegisterSurfaceBufferCallback(1, 1, callback);
    EXPECT_TRUE(res);
    res = rsRenderInterface_->UnregisterSurfaceBufferCallback(1, 1);
    EXPECT_TRUE(res);
}

/**
 * @tc.name: SetWindowContainer001
 * @tc.desc: test results of SetWindowContainer
 * @tc.type: FUNC
 * @tc.require: issueIBIK1X
 */
HWTEST_F(RSRenderInterfaceTest, SetWindowContainer001, TestSize.Level1)
{
    NodeId nodeId = {};
    rsRenderInterface_->SetWindowContainer(nodeId, false);
}

/**
 * @tc.name: TakeSurfaceCaptureForUITest
 * @tc.desc: test results of TakeSurfaceCaptureForUI
 * @tc.type: FUNC
 * @tc.require: issueIBZ6NM
 */
HWTEST_F(RSRenderInterfaceTest, TakeSurfaceCaptureForUITest, TestSize.Level1)
{
    class TestSurfaceCapture : public SurfaceCaptureCallback {
    public:
        TestSurfaceCapture() {}
        ~TestSurfaceCapture() {}
        void OnSurfaceCapture(std::shared_ptr<Media::PixelMap> pixelMap) override {}
        void OnSurfaceCaptureHDR(std::shared_ptr<Media::PixelMap> pixelMap,
            std::shared_ptr<Media::PixelMap> pixelMapHDR) override {}
    };
    auto callback = std::make_shared<TestSurfaceCapture>();
    auto canvasNode = RSCanvasNode::Create(false, true);
    bool backupProperty = RSSystemProperties::isUniRenderEnabled_;
    RSSystemProperties::isUniRenderEnabled_ = true;
    auto res = rsRenderInterface_->TakeSurfaceCaptureForUI(canvasNode, callback, 1.f, 1.f, false);
    EXPECT_EQ(res, true);
    res = rsRenderInterface_->TakeSurfaceCaptureForUI(canvasNode, callback, 1.f, 1.f, true);
    EXPECT_EQ(res, true);
    res = rsRenderInterface_->TakeSurfaceCaptureForUI(nullptr, callback);
    EXPECT_EQ(res, false);
    RSSystemProperties::isUniRenderEnabled_ = backupProperty;
}

/**
 * @tc.name: TakeUICaptureInRangeTest
 * @tc.desc: test results of TakeUICaptureInRange
 * @tc.type: FUNC
 * @tc.require: issuesIBZ6NM
 */
HWTEST_F(RSRenderInterfaceTest, TakeUICaptureInRangeTest, TestSize.Level1)
{
    class TestSurfaceCapture : public SurfaceCaptureCallback {
    public:
        TestSurfaceCapture() {}
        ~TestSurfaceCapture() {}
        void OnSurfaceCapture(std::shared_ptr<Media::PixelMap> pixelMap) override {}
        void OnSurfaceCaptureHDR(std::shared_ptr<Media::PixelMap> pixelMap,
            std::shared_ptr<Media::PixelMap> pixelMapHDR) override {}
    };
    auto callback = std::make_shared<TestSurfaceCapture>();
    auto canvasNodeBegin = RSCanvasNode::Create(false, true);
    auto canvasNodeEnd = RSCanvasNode::Create(false, true);
    bool backupProperty = RSSystemProperties::isUniRenderEnabled_;
    RSSystemProperties::isUniRenderEnabled_ = true;
    auto res = rsRenderInterface_->TakeUICaptureInRange(
        nullptr, canvasNodeEnd, false, callback, 1.f, 1.f, false);
    EXPECT_EQ(res, false);
    res = rsRenderInterface_->TakeUICaptureInRange(
        canvasNodeBegin, canvasNodeEnd, false, callback, 1.f, 1.f, false);
    EXPECT_EQ(res, true);
    res = rsRenderInterface_->TakeUICaptureInRange(
        canvasNodeBegin, canvasNodeEnd, false, callback, 1.f, 1.f, true);
    EXPECT_EQ(res, true);
    RSSystemProperties::isUniRenderEnabled_ = backupProperty;
}

/**
 * @tc.name: TakeUICaptureInRangeWithConfigInactiveNodeTest
 * @tc.desc: Test TakeUICaptureInRangeWithConfig with inactive node to trigger FlushCanvasDrawingNodeBuffers
 * @tc.type: FUNC
 * @tc.require: issuesIBZ6NM
 */
HWTEST_F(RSRenderInterfaceTest, TakeUICaptureInRangeWithConfigInactiveNodeTest, TestSize.Level1)
{
    class TestSurfaceCapture : public SurfaceCaptureCallback {
    public:
        TestSurfaceCapture() {}
        ~TestSurfaceCapture() {}
        void OnSurfaceCapture(std::shared_ptr<Media::PixelMap> pixelMap) override {}
        void OnSurfaceCaptureHDR(
            std::shared_ptr<Media::PixelMap> pixelMap, std::shared_ptr<Media::PixelMap> pixelMapHDR) override
        {}
    };
    auto callback = std::make_shared<TestSurfaceCapture>();
    auto canvasNodeBegin = RSCanvasNode::Create(false, true, rsUiDirector_->GetRSUIContext());
    auto canvasNodeEnd = RSCanvasNode::Create(false, true, rsUiDirector_->GetRSUIContext());
    bool backupProperty = RSSystemProperties::isUniRenderEnabled_;
    RSSystemProperties::isUniRenderEnabled_ = true;
    canvasNodeBegin->nodeState_ = RSNodeState::INACTIVE;
    RSSurfaceCaptureConfig captureConfig;
    auto res = rsRenderInterface_->TakeUICaptureInRangeWithConfig(
        canvasNodeBegin, canvasNodeEnd, false, callback, captureConfig);
    RSSystemProperties::isUniRenderEnabled_ = backupProperty;
    EXPECT_EQ(res, true);
}

/**
 * @tc.name: TakeSurfaceCaptureWithAllWindowsTest001
 * @tc.desc: Test TakeSurfaceCaptureWithAllWindows to capture display
 * @tc.type: FUNC
 * @tc.require: issueICQ74B
 */
HWTEST_F(RSRenderInterfaceTest, TakeSurfaceCaptureWithAllWindowsTest001, TestSize.Level1)
{
    class TestSurfaceCapture : public SurfaceCaptureCallback {
    public:
        TestSurfaceCapture() {}
        ~TestSurfaceCapture() {}
        void OnSurfaceCapture(std::shared_ptr<Media::PixelMap> pixelmap) override {}
        void OnSurfaceCaptureHDR(std::shared_ptr<Media::PixelMap> pixelMap,
            std::shared_ptr<Media::PixelMap> pixelMapHDR) override {}
    };
    std::shared_ptr<RSDisplayNode> displayNode;
    std::shared_ptr<TestSurfaceCapture> callback;
    RSSurfaceCaptureConfig captureConfig;
    bool checkDrmAndSurfaceLock = true;
    bool ret = rsRenderInterface_->TakeSurfaceCaptureWithAllWindows(displayNode,
        callback, captureConfig, checkDrmAndSurfaceLock);
    EXPECT_EQ(ret, false);

    RSDisplayNodeConfig config;
    displayNode = RSDisplayNode::Create(config, rsUiDirector_->GetRSUIContext());
    callback = std::make_shared<TestSurfaceCapture>();
    ret = rsRenderInterface_->TakeSurfaceCaptureWithAllWindows(displayNode,
        callback, captureConfig, checkDrmAndSurfaceLock);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.name: FreezeScreen
 * @tc.desc: Test FreezeScreen to capture display
 * @tc.type: FUNC
 * @tc.require: issueICQ74B
 */
HWTEST_F(RSRenderInterfaceTest, FreezeScreenTest001, TestSize.Level1)
{
    std::shared_ptr<RSDisplayNode> displayNode;
    bool isFreeze = true;
    bool ret = rsRenderInterface_->FreezeScreen(displayNode, isFreeze);
    EXPECT_EQ(ret, false);

    RSDisplayNodeConfig config;
    displayNode = RSDisplayNode::Create(config, rsUiDirector_->GetRSUIContext());
    ret = rsRenderInterface_->FreezeScreen(displayNode, isFreeze);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.name: SetSurfaceWatermark001
 * @tc.desc: Test SetSurfaceWatermark001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, SetSurfaceWatermark001, TestSize.Level1)
{
    int width = 10;
    int height = 10;
    Media::InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    std::shared_ptr<Media::PixelMap> pixelmap = Media::PixelMap::Create(opts);
    // Test name
    std::string name1(129, 't');
    auto res = rsRenderInterface_->SetSurfaceWatermark(0, name1, pixelmap, {}, SurfaceWatermarkType::CUSTOM_WATER_MARK);
    EXPECT_EQ(SurfaceWatermarkStatusCode::WATER_MARK_NAME_ERROR, res);

    std::string name2 = "";
    res = rsRenderInterface_->SetSurfaceWatermark(0, name2, pixelmap, {}, SurfaceWatermarkType::CUSTOM_WATER_MARK);
    EXPECT_EQ(SurfaceWatermarkStatusCode::WATER_MARK_NAME_ERROR, res);

    // Test pixelMap
    res = rsRenderInterface_->SetSurfaceWatermark(0, "name", pixelmap, {}, SurfaceWatermarkType::CUSTOM_WATER_MARK);

    pixelmap->SetAstc(true);
    res = rsRenderInterface_->SetSurfaceWatermark(0, "name", pixelmap, {}, SurfaceWatermarkType::CUSTOM_WATER_MARK);
    EXPECT_EQ(SurfaceWatermarkStatusCode::WATER_MARK_IMG_ASTC_ERROR, res);

    pixelmap->SetAstc(false);
    res = rsRenderInterface_->SetSurfaceWatermark(0, "name", pixelmap, {}, SurfaceWatermarkType::CUSTOM_WATER_MARK);

    pixelmap->SetAstc(false);
    res = rsRenderInterface_->SetSurfaceWatermark(0, "name", pixelmap, {}, SurfaceWatermarkType::INVALID_WATER_MARK);
    EXPECT_EQ(SurfaceWatermarkStatusCode::WATER_MARK_INVALID_WATERMARK_TYPE, res);
    RSInterfaces::GetInstance().ClearSurfaceWatermark(0, "name");
}

/**
 * @tc.name: ClearSurfaceWatermarkForNodes001
 * @tc.desc: Test ClearSurfaceWatermarkForNodes001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, ClearSurfaceWatermarkForNodes001, TestSize.Level1)
{
    std::shared_ptr<Media::PixelMap> pixelmap = std::make_shared<Media::PixelMap>();
    ASSERT_NE(pixelmap, nullptr);
    // Test name
    std::string name1(129, 't');
    rsRenderInterface_->ClearSurfaceWatermarkForNodes(0, name1, {});

    std::string name2 = "";
    rsRenderInterface_->ClearSurfaceWatermarkForNodes(0, name2, {});

    rsRenderInterface_->ClearSurfaceWatermarkForNodes(0, "name", {});
}

/**
 * @tc.name: SetFocusAppInfo001
 * @tc.desc: Test SetFocusAppInfo
 * @tc.type: FUNC
 * @tc.require: issueICS2J8
 */
HWTEST_F(RSRenderInterfaceTest, SetFocusAppInfo001, TestSize.Level2)
{
    FocusAppInfo info;
    ASSERT_NE(rsRenderInterface_->SetFocusAppInfo(info), ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetFocusAppInfo002
 * @tc.desc: Set focus AppInfo
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderInterfaceTest, SetFocusAppInfo002, Function | MediumTest | Level2)
{
    FocusAppInfo info;

    int32_t ret = rsRenderInterface_->SetFocusAppInfo(info);
    ASSERT_EQ(ret, StatusCode::SUCCESS);
}

/**
 * @tc.name: SetLogicalCameraRotationCorrection
 * @tc.desc: SetLogicalCameraRotationCorrection
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, SetLogicalCameraRotationCorrectionTest001, TestSize.Level1)
{
    ScreenId screenId = 0;
    ScreenRotation logicalRotation = ScreenRotation::ROTATION_90;
    EXPECT_EQ(rsRenderInterface_->SetLogicalCameraRotationCorrection(screenId, logicalRotation), SUCCESS);
}
/**
 * @tc.name: SetFreeMultiWindowStatus001
 * @tc.desc: tablet free multi-window don't use status.
 * @tc.type: FUNC
 * @tc.require: issueIANPC2
 */
HWTEST_F(RSRenderInterfaceTest, SetFreeMultiWindowStatus001, Function | MediumTest | Level2)
{
    rsRenderInterface_->SetFreeMultiWindowStatus(false);
    EXPECT_TRUE(rsRenderInterface_->renderPipelineClient_ != nullptr);
}

/**
 * @tc.name: SetFreeMultiWindowStatus002
 * @tc.desc: tablet free multi-window use status.
 * @tc.type: FUNC
 * @tc.require: issueIANPC2
 */
HWTEST_F(RSRenderInterfaceTest, SetFreeMultiWindowStatus002, Function | MediumTest | Level2)
{
    rsRenderInterface_->SetFreeMultiWindowStatus(true);
    EXPECT_TRUE(rsRenderInterface_->renderPipelineClient_ != nullptr);
}

/*
 * @tc.name: SetGlobalDarkColorMode
 * @tc.desc: Test SetGlobalDarkColorMode
 * @tc.type: FUNC
 * @tc.require: issueI9ABGS
 */
HWTEST_F(RSRenderInterfaceTest, SetGlobalDarkColorMode, Function | SmallTest | Level2)
{
    ASSERT_TRUE(rsRenderInterface_->SetGlobalDarkColorMode(true));
}

/**
 * @tc.name: TakeSurfaceCaptureForUIWithoutUniTest001
 * @tc.desc: test TakeSurfaceCaptureForUIWithoutUni posts async offscreen task and returns true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, TakeSurfaceCaptureForUIWithoutUniTest001, TestSize.Level1)
{
    class TestCaptureCb : public SurfaceCaptureCallback {
    public:
        void OnSurfaceCapture(std::shared_ptr<Media::PixelMap> pixelmap) override {}
        void OnSurfaceCaptureHDR(std::shared_ptr<Media::PixelMap> pixelmap,
            std::shared_ptr<Media::PixelMap> pixelmapHDR) override {}
    };
    auto renderInterface = std::make_shared<RSRenderInterface>();
    ASSERT_NE(renderInterface, nullptr);
    auto callback = std::make_shared<TestCaptureCb>();
    bool result = renderInterface->TakeSurfaceCaptureForUIWithoutUni(1, callback, 1.0f, 1.0f);
    EXPECT_TRUE(result);
}

/**
 * @tc.name: GetPixelmapTest001
 * @tc.desc: test GetPixelmap returns false when renderPipelineClient_ is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, GetPixelmapTest001, TestSize.Level1)
{
    auto renderInterface = std::make_shared<RSRenderInterface>();
    ASSERT_NE(renderInterface, nullptr);
    renderInterface->renderPipelineClient_ = nullptr;
    Drawing::Rect rect(0.f, 0.f, 0.f, 0.f);
    bool result = renderInterface->GetPixelmap(1, nullptr, &rect, nullptr);
    EXPECT_FALSE(result);
}

/**
 * @tc.name: GetPixelmapTest002
 * @tc.desc: test GetPixelmap returns false when rect pointer is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, GetPixelmapTest002, TestSize.Level1)
{
    auto renderInterface = std::make_shared<RSRenderInterface>();
    ASSERT_NE(renderInterface, nullptr);
    bool result = renderInterface->GetPixelmap(1, nullptr, nullptr, nullptr);
    EXPECT_FALSE(result);
}

/**
 * @tc.name: GetPixelmapTest003
 * @tc.desc: test GetPixelmap delegates to pipeline client when client and rect are valid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, GetPixelmapTest003, TestSize.Level1)
{
    auto renderInterface = std::make_shared<RSRenderInterface>();
    ASSERT_NE(renderInterface, nullptr);
    Drawing::Rect rect(0.f, 0.f, 0.f, 0.f);
    bool result = renderInterface->GetPixelmap(1, nullptr, &rect, nullptr);
    EXPECT_FALSE(result);
}

/**
 * @tc.name: BlurPixelMapTest001
 * @tc.desc: test BlurPixelMap returns nullptr when renderPipelineClient_ is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, BlurPixelMapTest001, TestSize.Level1)
{
    auto renderInterface = std::make_shared<RSRenderInterface>();
    ASSERT_NE(renderInterface, nullptr);
    renderInterface->renderPipelineClient_ = nullptr;
    Media::InitializationOptions opts;
    opts.size.width = 10;
    opts.size.height = 10;
    opts.pixelFormat = Media::PixelFormat::RGBA_8888;
    opts.alphaType = Media::AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.allocatorType = Media::AllocatorType::HEAP_ALLOC;
    std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    auto result = renderInterface->BlurPixelMap(pixelMap, 5.0f);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: BlurPixelMapTest002
 * @tc.desc: test BlurPixelMap returns nullptr when pixelMap is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, BlurPixelMapTest002, TestSize.Level1)
{
    auto renderInterface = std::make_shared<RSRenderInterface>();
    ASSERT_NE(renderInterface, nullptr);
    auto result = renderInterface->BlurPixelMap(nullptr, 5.0f);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: BlurPixelMapTest003
 * @tc.desc: test BlurPixelMap delegates to pipeline client
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, BlurPixelMapTest003, TestSize.Level1)
{
    auto renderInterface = std::make_shared<RSRenderInterface>();
    ASSERT_NE(renderInterface, nullptr);
    Media::InitializationOptions opts;
    opts.size.width = 10;
    opts.size.height = 10;
    opts.pixelFormat = Media::PixelFormat::RGBA_8888;
    opts.alphaType = Media::AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.allocatorType = Media::AllocatorType::HEAP_ALLOC;
    std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    auto result = renderInterface->BlurPixelMap(pixelMap, 5.0f);
    if (result != nullptr) {
        EXPECT_EQ(result->GetWidth(), 10);
        EXPECT_EQ(result->GetHeight(), 10);
    }
}

/**
 * @tc.name: GlobalBlackListTest001
 * @tc.desc: test Set/Add/RemoveGlobalBlackList delegate to render pipeline client
 * @tc.type: FUNC
 * @tc.require: issue26140
 */
HWTEST_F(RSRenderInterfaceTest, GlobalBlackListTest001, TestSize.Level2)
{
    auto renderInterface = std::make_shared<RSRenderInterface>();
    ASSERT_NE(renderInterface, nullptr);

    std::vector<NodeId> blackList = {1};
    int32_t ret = renderInterface->SetGlobalBlackList(blackList);
    EXPECT_GE(ret, -1);
    ret = renderInterface->AddGlobalBlackList(blackList);
    EXPECT_GE(ret, -1);
    ret = renderInterface->RemoveGlobalBlackList(blackList);
    EXPECT_GE(ret, -1);
}

#ifdef RS_MODIFIERS_DRAW_ENABLE
/**
 * @tc.name: RebuildInactiveRootNodeIfNeeded001
 * @tc.desc: test RebuildInactiveRootNodeIfNeeded early return branches
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, RebuildInactiveRootNodeIfNeeded001, TestSize.Level1)
{
    sptr<IRemoteObject> remote;
    auto renderInterface = std::make_shared<RSRenderInterface>();
    ASSERT_NE(renderInterface, nullptr);
    RSSurfaceCaptureConfig captureConfig;

    // branch 1: node without RSUIContext (uiContext null)
    RSSurfaceNodeConfig config1;
    auto surfaceNode1 = RSSurfaceNode::Create(config1);
    ASSERT_NE(surfaceNode1, nullptr);
    renderInterface->RebuildInactiveRootNodeIfNeeded(surfaceNode1, captureConfig);
    EXPECT_FALSE(captureConfig.isSync);

    // branch 2: uiContext exists but rootNodeId == 0
    auto uiContext2 = std::make_shared<RSUIContext>(uint64_t(1), remote);
    RSSurfaceNodeConfig config2;
    auto surfaceNode2 = RSSurfaceNode::Create(config2, true, uiContext2);
    ASSERT_NE(surfaceNode2, nullptr);
    renderInterface->RebuildInactiveRootNodeIfNeeded(surfaceNode2, captureConfig);
    EXPECT_FALSE(captureConfig.isSync);

    // branch 3: rootNodeId non-zero but rootNode not registered (null)
    auto uiContext3 = std::make_shared<RSUIContext>(uint64_t(2), remote);
    constexpr NodeId rootNodeId = 5000;
    uiContext3->rootNodeId_ = rootNodeId;
    RSSurfaceNodeConfig config3;
    auto surfaceNode3 = RSSurfaceNode::Create(config3, true, uiContext3);
    ASSERT_NE(surfaceNode3, nullptr);
    renderInterface->RebuildInactiveRootNodeIfNeeded(surfaceNode3, captureConfig);
    EXPECT_FALSE(captureConfig.isSync);

    // branch 4: rootNode registered but not INACTIVE (default ACTIVE)
    auto uiContext4 = std::make_shared<RSUIContext>(uint64_t(3), remote);
    auto rootNode4 = RSRootNode::Create(false, true, uiContext4);
    ASSERT_NE(rootNode4, nullptr);
    uiContext4->rootNodeId_ = rootNode4->GetId();
    uiContext4->nodeMap_.RegisterNode(rootNode4);
    RSSurfaceNodeConfig config4;
    auto surfaceNode4 = RSSurfaceNode::Create(config4, true, uiContext4);
    ASSERT_NE(surfaceNode4, nullptr);
    renderInterface->RebuildInactiveRootNodeIfNeeded(surfaceNode4, captureConfig);
    EXPECT_FALSE(captureConfig.isSync);
}

/**
 * @tc.name: PrepareSyncCaptureIfNeeded001
 * @tc.desc: test PrepareSyncCaptureIfNeeded rebuilds inactive root node and sets TakeSurfaceForUIFlag
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderInterfaceTest, PrepareSyncCaptureIfNeeded001, TestSize.Level1)
{
    sptr<IRemoteObject> remote;
    auto renderInterface = std::make_shared<RSRenderInterface>();
    ASSERT_NE(renderInterface, nullptr);
    auto uiContext = std::make_shared<RSUIContext>(uint64_t(4), remote);
    // isTextureExportNode=true so RebuildTree returns early after SetRebuildState
    auto rootNode = RSRootNode::Create(false, true, uiContext);
    ASSERT_NE(rootNode, nullptr);
    uiContext->rootNodeId_ = rootNode->GetId();
    rootNode->nodeState_ = RSNodeState::INACTIVE;
    uiContext->nodeMap_.RegisterNode(rootNode);
    RSSurfaceNodeConfig config;
    auto surfaceNode = RSSurfaceNode::Create(config, true, uiContext);
    ASSERT_NE(surfaceNode, nullptr);
    bool backupUniRender = RSSystemProperties::isUniRenderEnabled_;
    RSSystemProperties::isUniRenderEnabled_ = true;
    RSSurfaceCaptureConfig captureConfig;
    renderInterface->PrepareSyncCaptureIfNeeded(surfaceNode, captureConfig);
    EXPECT_TRUE(captureConfig.isSync);
    RSSystemProperties::isUniRenderEnabled_ = backupUniRender;
}
#endif
} // namespace OHOS::Rosen
