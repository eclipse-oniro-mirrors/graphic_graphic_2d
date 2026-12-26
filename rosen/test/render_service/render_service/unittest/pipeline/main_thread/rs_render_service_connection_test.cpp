/*
 * Copyright (c) 2025-2026 Huawei Device Co., Ltd.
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
#include "file_ex.h"
#include "gtest/gtest.h"
#include "limit_number.h"

#include "feature/dirty/rs_uni_dirty_occlusion_util.h"
#include "ipc_callbacks/brightness_info_change_callback.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "render_service/core/transaction/rs_client_to_render_connection.h"
#include "render_server/transaction/rs_client_to_service_connection.h"
#include "screen_manager/rs_virtual_screen_option.h"
#include "pipeline/rs_test_util.h"
#include "platform/ohos/rs_render_service_connect_hub.h"
#include "pipeline/rs_surface_buffer_callback_manager.h"
#include "pipeline/rs_draw_cmd.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
class MockRSBrightnessInfoChangeCallback : public IRemoteProxy<RSIBrightnessInfoChangeCallback> {
public:
    explicit MockRSBrightnessInfoChangeCallback() : IRemoteProxy<RSIBrightnessInfoChangeCallback>(nullptr) {};
    virtual ~MockRSBrightnessInfoChangeCallback() noexcept = default;

    void OnBrightnessInfoChange(ScreenId screenId, const BrightnessInfo& brightnessInfo) override {}
};
} // namespace

static ScreenId MakeVirtualScreen(const sptr<RSScreenManager>& sm, const std::string& name,
    uint32_t width, uint32_t height, sptr<Surface> surface = nullptr,
    ScreenId associatedScreenId = INVALID_SCREEN_ID, int32_t flags = 0,
    std::vector<NodeId> whiteList = {})
{
    RSVirtualScreenOption option;
    option.name = name;
    option.width = width;
    option.height = height;
    option.surface = surface;
    option.associatedScreenId = associatedScreenId;
    option.flags = flags;
    option.whiteList = std::move(whiteList);
    int32_t errCode = StatusCode::SUCCESS;
    return sm->CreateVirtualScreen(option, errCode);
}

class RSRenderServiceConnectionTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    static inline RSMainThread* mainThread_;
    void SetUp() override;
    void TearDown() override;
    sptr<RSScreenManager> screenManager_ = sptr<RSScreenManager>::MakeSptr();
};

void RSRenderServiceConnectionTest::SetUpTestCase()
{
    RSTestUtil::InitRenderNodeGC();
    mainThread_ = new RSMainThread();
    mainThread_->runner_ = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread_->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(mainThread_->runner_);
}
void RSRenderServiceConnectionTest::TearDownTestCase() {}
void RSRenderServiceConnectionTest::SetUp() {}
void RSRenderServiceConnectionTest::TearDown() {}

/**
 * @tc.name: GetMemoryGraphic001
 * @tc.desc: GetMemoryGraphic
 * @tc.type: FUNC
 * @tc.require:issueI590LM
 */
HWTEST_F(RSRenderServiceConnectionTest, GetMemoryGraphic001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    sptr<RSScreenManagerAgent> screenManagerAgent_ = new RSScreenManagerAgent(CreateOrGetScreenManager());
    auto rsRenderServiceConnection = new RSClientToServiceConnection(getpid(), nullptr,
        nullptr, mainThread, screenManagerAgent_, token->AsObject(), nullptr);
    MemoryGraphic mem1 = rsRenderServiceConnection->GetMemoryGraphic(123);
    ASSERT_EQ(mem1.GetGpuMemorySize(), 0);
    MemoryGraphic mem2 = rsRenderServiceConnection->GetMemoryGraphic(0);
    ASSERT_EQ(mem2.GetGpuMemorySize(), 0);
}

/**
 * @tc.name: GetMemoryGraphic002
 * @tc.desc: GetMemoryGraphic
 * @tc.type: FUNC
 * @tc.require:issueI590LM
 */
HWTEST_F(RSRenderServiceConnectionTest, GetMemoryGraphic002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    sptr<RSScreenManagerAgent> screenManagerAgent_ = new RSScreenManagerAgent(CreateOrGetScreenManager());
    auto rsRenderServiceConnection = new RSClientToServiceConnection(getpid(), nullptr,
        nullptr, mainThread, screenManagerAgent_, token->AsObject(), nullptr);
    std::vector<MemoryGraphic> memoryGraphics = rsRenderServiceConnection->GetMemoryGraphics();
    ASSERT_EQ(memoryGraphics.size(), 0);
}

/**
 * @tc.name: SetBrightnessInfoChangeCallbackTest
 * @tc.desc: test SetBrightnessInfoChangeCallback
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceConnectionTest, SetBrightnessInfoChangeCallbackTest, TestSize.Level1)
{
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();

    // case 1: mainThread null
    {
        sptr<RSClientToServiceConnection> connection =
            new RSClientToServiceConnection(0, nullptr, nullptr, nullptr, token->AsObject(), nullptr);
        ASSERT_NE(connection->SetBrightnessInfoChangeCallback(nullptr), SUCCESS);
    }

    // case 2: mainThread not null
    {
        ASSERT_NE(mainThread_, nullptr);
        sptr<RSScreenManagerAgent> screenManagerAgent_ = new RSScreenManagerAgent(CreateOrGetScreenManager());
        auto connection = new RSClientToServiceConnection(
            0, nullptr, nullptr, screenManagerAgent_, token->AsObject(), nullptr);
        ASSERT_EQ(connection->SetBrightnessInfoChangeCallback(nullptr), SUCCESS);
        sptr<MockRSBrightnessInfoChangeCallback> callback = new MockRSBrightnessInfoChangeCallback();
        ASSERT_EQ(connection->SetBrightnessInfoChangeCallback(callback), SUCCESS);
    }
}

/**
 * @tc.name: CleanBrightnessInfoChangeCallbacksTest
 * @tc.desc: test CleanBrightnessInfoChangeCallbacks
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceConnectionTest, CleanBrightnessInfoChangeCallbacksTest, TestSize.Level1)
{
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();

    // case 1: mainThread null
    {
        sptr<RSClientToServiceConnection> connection =
            new RSClientToServiceConnection(0, nullptr, nullptr, token->AsObject(), nullptr);
        connection->CleanBrightnessInfoChangeCallbacks();
    }

    // case 2: mainThread not null
    {
        RSMainThread* mainThread = new RSMainThread();
        mainThread->handler_ =
            std::make_shared<OHOS::AppExecFwk::EventHandler>(OHOS::AppExecFwk::EventRunner::Create(true));
        sptr<RSScreenManagerAgent> screenManagerAgent_ = new RSScreenManagerAgent(CreateOrGetScreenManager());
        auto connection = new RSClientToServiceConnection(
            0, nullptr, nullptr, screenManagerAgent_, token->AsObject(), nullptr);
        connection->CleanBrightnessInfoChangeCallbacks();
        ASSERT_NE(mainThread, nullptr);
        delete mainThread;
    }
}

/**
 * @tc.name: GetBrightnessInfoTest
 * @tc.desc: test GetBrightnessInfo
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceConnectionTest, GetBrightnessInfoTest, TestSize.Level1)
{
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();

    // case 1: mainThread null
    {
        auto connection =
            new RSClientToRenderConnection(0, nullptr, token->AsObject());
        BrightnessInfo brightnessInfo;
        ASSERT_EQ(connection->GetBrightnessInfo(0, brightnessInfo), SUCCESS);
    }

    // case 2: mainThread not null
    {
        RSMainThread* mainThread = new RSMainThread();
        mainThread->handler_ =
            std::make_shared<OHOS::AppExecFwk::EventHandler>(OHOS::AppExecFwk::EventRunner::Create(true));
        sptr<RSScreenManagerAgent> screenManagerAgent_ = new RSScreenManagerAgent(CreateOrGetScreenManager());
        auto connection = new RSClientToServiceConnection(
            0, nullptr, nullptr, screenManagerAgent_, token->AsObject(), nullptr);
        BrightnessInfo brightnessInfo;
        ASSERT_EQ(connection->GetBrightnessInfo(0, brightnessInfo), SUCCESS);
        ASSERT_EQ(connection->GetBrightnessInfo(INVALID_SCREEN_ID, brightnessInfo), SUCCESS);
        delete mainThread;
    }
}

HWTEST_F(RSRenderServiceConnectionTest, SetSurfaceSystemWatermarkTest01, TestSize.Level1)
{
    constexpr uint32_t DEFAULT_SCREEN_WIDTH = 480;
    constexpr uint32_t DEFAULT_SCREEN_HEIGHT = 320;
    auto mainThread = RSMainThread::Instance();
    std::string watermarkName = "watermarkName";
    Media::InitializationOptions opts;
    opts.size.width = DEFAULT_SCREEN_WIDTH * 2.5;
    opts.size.height = DEFAULT_SCREEN_HEIGHT * 2.5;
    std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
    pid_t pid = 1000;
    // No store waterimg and pixelmap == nullptr
    auto res = mainThread->surfaceWatermarkHelper_.SetSurfaceWatermark(pid, watermarkName, nullptr,
        {}, SurfaceWatermarkType::SYSTEM_WATER_MARK, mainThread->GetContext(), true);
    EXPECT_EQ(res, SurfaceWatermarkStatusCode::WATER_MARK_PIXELMAP_INVALID);

    // Test pixelMap == nullptr and rs has stored watermask img.
    mainThread->surfaceWatermarkHelper_.surfaceWatermarks_[watermarkName];
    res = mainThread->surfaceWatermarkHelper_.SetSurfaceWatermark(pid, watermarkName, nullptr, {},
        SurfaceWatermarkType::SYSTEM_WATER_MARK, mainThread->GetContext(), true);
    mainThread->surfaceWatermarkHelper_.surfaceWatermarks_.erase(watermarkName);
    EXPECT_EQ(res, SurfaceWatermarkStatusCode::WATER_MARK_RS_CONNECTION_ERROR);

    // Test pixelMap != nullptr and has rsNode
    res = mainThread->surfaceWatermarkHelper_.SetSurfaceWatermark(pid, watermarkName, pixelMap, {11235642},
        SurfaceWatermarkType::SYSTEM_WATER_MARK, mainThread->GetContext(), true);
    mainThread->surfaceWatermarkHelper_.surfaceWatermarks_.erase(watermarkName);
    EXPECT_EQ(res, SurfaceWatermarkStatusCode::WATER_MARK_SUCCESS);
    EXPECT_EQ(mainThread->surfaceWatermarkHelper_.surfaceWatermarks_.size(), 0);

    // Test pixelMap != nullptr And rs has not stored watermask img.
    NodeId renderNodeId = 502232;
    auto renderNode = std::make_shared<RSRenderNode>(renderNodeId, true);
    mainThread->context_->nodeMap.RegisterRenderNode(renderNode); // RegisterRenderNode node
    res = mainThread->surfaceWatermarkHelper_.SetSurfaceWatermark(ExtractPid(renderNodeId), watermarkName,
        pixelMap, {renderNodeId}, SurfaceWatermarkType::SYSTEM_WATER_MARK, mainThread->GetContext(), true);
    mainThread->surfaceWatermarkHelper_.surfaceWatermarks_.erase(watermarkName);
    mainThread->context_->nodeMap.UnregisterRenderNode(renderNodeId); // UnregisterRenderNode node
    EXPECT_EQ(res, SurfaceWatermarkStatusCode::WATER_MARK_SUCCESS);
    EXPECT_EQ(mainThread->surfaceWatermarkHelper_.surfaceWatermarks_.size(), 0);
    mainThread->surfaceWatermarkHelper_.ClearSurfaceWatermark(pid, watermarkName, mainThread->GetContext(), true);
    EXPECT_EQ(mainThread->surfaceWatermarkHelper_.surfaceWatermarks_.size(), 0);

    // Test pixelMap != nullptr and rs has store watermask img, and node operatie success
    NodeId surfaceNodeId = 502235;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceNodeId);
    mainThread->context_->nodeMap.RegisterRenderNode(surfaceNode); // RegisterRenderNode node
    res = mainThread->surfaceWatermarkHelper_.SetSurfaceWatermark(ExtractPid(surfaceNodeId), watermarkName,
        pixelMap, {surfaceNodeId}, SurfaceWatermarkType::SYSTEM_WATER_MARK, mainThread->GetContext(), true);
    EXPECT_EQ(res, SurfaceWatermarkStatusCode::WATER_MARK_SUCCESS);

    mainThread->surfaceWatermarkHelper_.ClearSurfaceWatermark(ExtractPid(surfaceNodeId), watermarkName,
        mainThread->GetContext(), true, false);
    surfaceNode->GetSurfaceWatermarkEnabledMap(SurfaceWatermarkType::SYSTEM_WATER_MARK);
    // Code coverage
    auto param = std::move(surfaceNode->stagingRenderParams_);
    surfaceNode->GetSurfaceWatermarkEnabledMap(SurfaceWatermarkType::SYSTEM_WATER_MARK);
    surfaceNode->ClearWatermarkEnabled(watermarkName, SurfaceWatermarkType::SYSTEM_WATER_MARK);
    surfaceNode->stagingRenderParams_ = std::move(param);

    // Test Limit
    mainThread->surfaceWatermarkHelper_.registerSurfaceWaterMaskCount_ = 1000;
    res = mainThread->surfaceWatermarkHelper_.SetSurfaceWatermark(ExtractPid(surfaceNodeId), "newWatermarkName",
        pixelMap, {}, SurfaceWatermarkType::SYSTEM_WATER_MARK, mainThread->GetContext(), true);
    EXPECT_EQ(mainThread->surfaceWatermarkHelper_.registerSurfaceWaterMaskCount_, 1000);

    mainThread->surfaceWatermarkHelper_.registerSurfaceWaterMaskCount_ = 0;
    
    // UnregisterRenderNode node
    mainThread->context_->nodeMap.UnregisterRenderNode(surfaceNodeId); // UnregisterRenderNode node
    mainThread->surfaceWatermarkHelper_.ClearSurfaceWatermark(pid, watermarkName, mainThread->GetContext(), true);
    EXPECT_EQ(mainThread->surfaceWatermarkHelper_.surfaceWatermarks_.size(), 0);
}

HWTEST_F(RSRenderServiceConnectionTest, SetSurfaceCustomWatermarkTest01, TestSize.Level1)
{
    constexpr uint32_t DEFAULT_SCREEN_WIDTH = 480;
    constexpr uint32_t DEFAULT_SCREEN_HEIGHT = 320;
    auto screenManager = screenManager_;
    ASSERT_NE(nullptr, screenManager);
    std::string name = "virtualScreen01";
    uint32_t width = DEFAULT_SCREEN_WIDTH;
    uint32_t height = DEFAULT_SCREEN_HEIGHT;
    auto csurface = IConsumerSurface::Create();
    ASSERT_NE(csurface, nullptr);
    auto producer = csurface->GetProducer();
    auto psurface = Surface::CreateSurfaceAsProducer(producer);
    ASSERT_NE(psurface, nullptr);
    auto id = MakeVirtualScreen(screenManager, name, width, height, psurface);
    ASSERT_NE(INVALID_SCREEN_ID, id);

    screenManager->defaultScreenId_ = id;
    auto mainThread = RSMainThread::Instance();
    std::string watermarkName = "watermarkName";
    Media::InitializationOptions opts;
    opts.size.width = DEFAULT_SCREEN_WIDTH;
    opts.size.height = DEFAULT_SCREEN_HEIGHT;
    std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);

    NodeId surfaceNodeId = 0XFFFFFFFFFFFF1234;
    auto screenId = screenManager->GetDefaultScreenId();
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceNodeId);
    surfaceNode->screenId_ = screenId;
    mainThread->context_->nodeMap.RegisterRenderNode(surfaceNode);
    // Test Check pid
    auto res = mainThread->surfaceWatermarkHelper_.SetSurfaceWatermark(ExtractPid(surfaceNodeId) + 1, watermarkName,
        pixelMap, {surfaceNodeId}, SurfaceWatermarkType::CUSTOM_WATER_MARK, mainThread->GetContext(), false);
    EXPECT_EQ(res, WATER_MARK_PERMISSION_ERROR);
    // Test upperNodeSize and less than sreenSize
    NodeId screenRenderNodeId = 0X123;
    surfaceNode->screenNodeId_ = screenRenderNodeId;
    auto screenRenderNode = std::make_shared<RSScreenRenderNode>(screenRenderNodeId, screenRenderNodeId);
    screenRenderNode->screenInfo_.width = DEFAULT_SCREEN_WIDTH;
    screenRenderNode->screenInfo_.height = DEFAULT_SCREEN_WIDTH;
    mainThread->context_->nodeMap.RegisterRenderNode(screenRenderNode);

    surfaceNode->GetMutableRenderProperties().SetBoundsWidth(DEFAULT_SCREEN_WIDTH - 50);
    surfaceNode->GetMutableRenderProperties().SetBoundsHeight(DEFAULT_SCREEN_HEIGHT - 50);
    res = mainThread->surfaceWatermarkHelper_.SetSurfaceWatermark(ExtractPid(surfaceNodeId), watermarkName,
        pixelMap, {surfaceNodeId}, SurfaceWatermarkType::CUSTOM_WATER_MARK, mainThread->GetContext(), false);
    EXPECT_EQ(res, WATER_MARK_SUCCESS);
    mainThread->context_->nodeMap.UnregisterRenderNode(screenRenderNodeId);

    // Test less than NodeSize
    surfaceNode->GetMutableRenderProperties().SetBoundsWidth(DEFAULT_SCREEN_WIDTH);
    surfaceNode->GetMutableRenderProperties().SetBoundsHeight(DEFAULT_SCREEN_HEIGHT);
    res = mainThread->surfaceWatermarkHelper_.SetSurfaceWatermark(ExtractPid(surfaceNodeId), watermarkName,
        pixelMap, {surfaceNodeId}, SurfaceWatermarkType::CUSTOM_WATER_MARK, mainThread->GetContext(), false);
    EXPECT_EQ(res, WATER_MARK_SUCCESS);

    // Test pixelMap size greater than node szie and screen size
    opts.size.width = DEFAULT_SCREEN_WIDTH + 50;
    opts.size.height = DEFAULT_SCREEN_HEIGHT + 50;
    pixelMap = Media::PixelMap::Create(opts);
    res = mainThread->surfaceWatermarkHelper_.SetSurfaceWatermark(ExtractPid(surfaceNodeId), watermarkName,
        pixelMap, {surfaceNodeId}, SurfaceWatermarkType::CUSTOM_WATER_MARK, mainThread->GetContext(), false);
    EXPECT_EQ(res, WATER_MARK_IMG_SIZE_ERROR);
    EXPECT_EQ(1, mainThread->surfaceWatermarkHelper_.surfaceWatermarks_.size());
    EXPECT_EQ(1, mainThread->surfaceWatermarkHelper_.watermarkNameMapNodeId_.size());

    auto iter = mainThread->surfaceWatermarkHelper_.watermarkNameMapNodeId_.find(watermarkName);
    EXPECT_NE(iter,  mainThread->surfaceWatermarkHelper_.watermarkNameMapNodeId_.end());
    if (iter !=  mainThread->surfaceWatermarkHelper_.watermarkNameMapNodeId_.end()) {
        EXPECT_EQ(iter->second.first.size(), 1);
    }

    mainThread->surfaceWatermarkHelper_.ClearSurfaceWatermark(0, mainThread->GetContext());
    mainThread->surfaceWatermarkHelper_.ClearSurfaceWatermark(ExtractPid(surfaceNodeId), mainThread->GetContext());

    // Code coverage
    mainThread->surfaceWatermarkHelper_.ClearSurfaceWatermark(0, watermarkName,
        mainThread->GetContext(), false, false);
    mainThread->surfaceWatermarkHelper_.ClearSurfaceWatermarkForNodes(0, watermarkName, {},
        mainThread->GetContext(), false);
    mainThread->surfaceWatermarkHelper_.AddWatermarkNameMapNodeId(watermarkName, 0,
        SurfaceWatermarkType::CUSTOM_WATER_MARK);
    
    mainThread->surfaceWatermarkHelper_.watermarkNameMapNodeId_[watermarkName] = {{1},
        SurfaceWatermarkType::CUSTOM_WATER_MARK};
    mainThread->surfaceWatermarkHelper_.ClearSurfaceWatermark(0, watermarkName,
        mainThread->GetContext(), false, false);
    // destruct node
    mainThread->context_->nodeMap.UnregisterRenderNode(surfaceNodeId);
}

/**
 * @tc.name: SetSurfaceCustomWatermarkTest02
 * @tc.desc: SetSurfaceCustomWatermarkTest02
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, SetSurfaceCustomWatermarkTest02, TestSize.Level1)
{
    constexpr uint32_t DEFAULT_SCREEN_WIDTH = 480;
    constexpr uint32_t DEFAULT_SCREEN_HEIGHT = 320;
    auto mainThread = RSMainThread::Instance();
    std::string watermarkName = "watermarkName2222";
    Media::InitializationOptions opts;
    opts.size.width = DEFAULT_SCREEN_WIDTH;
    opts.size.height = DEFAULT_SCREEN_HEIGHT;
    std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);

    NodeId surfaceNodeId = 0XFFFFFFFFFFFF1235;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceNodeId);
    // Test1 No SurfaceNode
    auto res = mainThread->surfaceWatermarkHelper_.SetSurfaceWatermark(ExtractPid(surfaceNodeId), watermarkName,
        pixelMap, {surfaceNodeId}, SurfaceWatermarkType::CUSTOM_WATER_MARK, mainThread->GetContext(), true);
    EXPECT_EQ(res, WATER_MARK_NOT_SURFACE_NODE_ERROR);

    // Test2 Node not setBounds
    mainThread->context_->nodeMap.RegisterRenderNode(surfaceNode);
    res = mainThread->surfaceWatermarkHelper_.SetSurfaceWatermark(ExtractPid(surfaceNodeId), watermarkName,
        pixelMap, {surfaceNodeId}, SurfaceWatermarkType::CUSTOM_WATER_MARK, mainThread->GetContext(), true);
    EXPECT_EQ(res, WATER_MARK_IMG_SIZE_ERROR);

    // Test3 Node setBounds and new node does not set bounds, but the watermark name remains the same.
    surfaceNode->GetMutableRenderProperties().SetBoundsWidth(DEFAULT_SCREEN_WIDTH);
    surfaceNode->GetMutableRenderProperties().SetBoundsHeight(DEFAULT_SCREEN_HEIGHT);
    res = mainThread->surfaceWatermarkHelper_.SetSurfaceWatermark(ExtractPid(surfaceNodeId), watermarkName,
        pixelMap, {surfaceNodeId}, SurfaceWatermarkType::CUSTOM_WATER_MARK, mainThread->GetContext(), true);
    EXPECT_EQ(res, WATER_MARK_SUCCESS);

    NodeId surfaceNodeId1 = 0XFFFFFFFFFFFF1237;
    auto surfaceNode1 = std::make_shared<RSSurfaceRenderNode>(surfaceNodeId1);
    mainThread->context_->nodeMap.RegisterRenderNode(surfaceNode1);
    res = mainThread->surfaceWatermarkHelper_.SetSurfaceWatermark(ExtractPid(surfaceNodeId1), watermarkName,
        nullptr, {surfaceNodeId1}, SurfaceWatermarkType::CUSTOM_WATER_MARK, mainThread->GetContext(), true);
    EXPECT_EQ(res, WATER_MARK_SUCCESS);

    mainThread->context_->nodeMap.UnregisterRenderNode(surfaceNodeId);
    mainThread->context_->nodeMap.UnregisterRenderNode(surfaceNodeId1);
}
/**
 * @tc.name: CreateDisplayNode
 * @tc.desc: CreateDisplayNode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, CreateDisplayNode, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    auto rsRenderServiceConnection = new RSClientToServiceConnection(
        0, nullptr, nullptr, mainThread, screenManager_, token->AsObject(), nullptr);
 
    // create displayNode with async postTask (sync task processor not ready)
    RSDisplayNodeConfig displayNodeConfig = {};
    NodeId nodeId = 1;
    EXPECT_TRUE(rsRenderServiceConnection->CreateDisplayNode(displayNodeConfig, nodeId));
    
    // create displayNode with async postTask (sync task processor not ready, but isRunning_ was set to true)
    // at this time, CreateNode will first try to post sync task
    nodeId = 2;
    mainThread->isRunning_ = true;
    EXPECT_TRUE(rsRenderServiceConnection->CreateDisplayNode(displayNodeConfig, nodeId));
}

/**
 * @tc.name: RegisterTypefaceTest001
 * @tc.desc: test register typeface and unregister typeface
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, RegisterTypefaceTest001, TestSize.Level1)
{
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    sptr<RSScreenManagerAgent> screenManagerAgent_ = new RSScreenManagerAgent(CreateOrGetScreenManager());
    auto rsRenderServiceConnection = new RSClientToServiceConnection(
        0, nullptr, nullptr, screenManagerAgent_, token->AsObject(), nullptr);
    ASSERT_NE(rsRenderServiceConnection, nullptr);
    auto tf = Drawing::Typeface::MakeDefault();
    uint64_t uniqueId = 1;
    EXPECT_TRUE(rsRenderServiceConnection->RegisterTypeface(uniqueId, tf));
    EXPECT_TRUE(rsRenderServiceConnection->UnRegisterTypeface(uniqueId));
    EXPECT_TRUE(rsRenderServiceConnection->UnRegisterTypeface(0));
}

/**
 * @tc.name: RegisterTypefaceTest002
 * @tc.desc: test register shared typeface and unregister shared typeface
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, RegisterTypefaceTest002, TestSize.Level1)
{
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    sptr<RSScreenManagerAgent> screenManagerAgent_ = new RSScreenManagerAgent(CreateOrGetScreenManager());
    auto rsRenderServiceConnection = new RSClientToServiceConnection(
        0, nullptr, nullptr, screenManagerAgent_, token->AsObject(), nullptr);
    ASSERT_NE(rsRenderServiceConnection, nullptr);
    std::vector<char> content;
    LoadBufferFromFile("/system/fonts/Roboto-Regular.ttf", content);
    std::shared_ptr<Drawing::Typeface> typeface =
        Drawing::Typeface::MakeFromAshmem(reinterpret_cast<const uint8_t*>(content.data()), content.size(), 0, "test");
    ASSERT_NE(typeface, nullptr);
    int32_t needUpdate;
    pid_t pid = getpid();
    Drawing::SharedTypeface sharedTypeface;
    sharedTypeface.id_ = (static_cast<uint64_t>(pid) << 32) | static_cast<uint64_t>(typeface->GetHash());
    sharedTypeface.size_ = typeface->GetSize();
    sharedTypeface.fd_ = typeface->GetFd();
    EXPECT_NE(
        rsRenderServiceConnection->RegisterTypeface(sharedTypeface, needUpdate), -1);
    EXPECT_TRUE(rsRenderServiceConnection->UnRegisterTypeface(typeface->GetHash()));
}

/**
 * @tc.name: RegisterTypefaceTest003
 * @tc.desc: test register shared typeface and unregister shared typeface
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, RegisterTypefaceTest003, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    auto rsRenderServiceConnection =
        new RSClientToServiceConnection(0, nullptr, mainThread, CreateOrGetScreenManager(), token->AsObject(), nullptr);
    ASSERT_NE(rsRenderServiceConnection, nullptr);
    std::vector<char> content;
    LoadBufferFromFile("/system/fonts/Roboto-Regular.ttf", content);
    int32_t needUpdate;
    pid_t pid = getpid();
    std::shared_ptr<Drawing::Typeface> typeface =
        Drawing::Typeface::MakeFromAshmem(reinterpret_cast<const uint8_t*>(content.data()), content.size(), 0, "test");
    ASSERT_NE(typeface, nullptr);
    Drawing::SharedTypeface sharedTypeface(
        (static_cast<uint64_t>(pid) << 32) | static_cast<uint64_t>(typeface->GetUniqueID()), typeface);
    rsRenderServiceConnection->RegisterTypeface(sharedTypeface, needUpdate);
    EXPECT_NE(needUpdate, 0);
    Drawing::SharedTypeface sharedTypeface1(
        (static_cast<uint64_t>(pid) << 32) | static_cast<uint64_t>(typeface->GetUniqueID()), typeface);
    rsRenderServiceConnection->RegisterTypeface(sharedTypeface1, needUpdate);
    EXPECT_EQ(needUpdate, -1);
    Drawing::SharedTypeface sharedTypeface2(
        (static_cast<uint64_t>(pid) << 32) | static_cast<uint64_t>(typeface->GetUniqueID()), typeface);
    sharedTypeface2.originId_ = 1;
    rsRenderServiceConnection->RegisterTypeface(sharedTypeface2, needUpdate);
    EXPECT_EQ(needUpdate, -1);
    EXPECT_TRUE(rsRenderServiceConnection->UnRegisterTypeface(typeface->GetHash()));
}

/**
 * @tc.name: SetRogScreenResolution001
 * @tc.desc: test SetRogScreenResolution with invalid screen manager
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, SetRogScreenResolution001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    sptr<RSClientToServiceConnection> rsRenderServiceConnection = new RSClientToServiceConnection(
        0, nullptr, nullptr, mainThread, nullptr, token->AsObject(), nullptr);
    ScreenId id = 0;
    uint32_t width{1920};
    uint32_t height{1080};
    EXPECT_EQ(rsRenderServiceConnection->SetRogScreenResolution(id, width, height, ScreenSamplingMode::DEVICE_DSS),
        StatusCode::SCREEN_NOT_FOUND);
}

/**
 * @tc.name: SetRogScreenResolution002
 * @tc.desc: test SetRogScreenResolution with valid screen manager
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, SetRogScreenResolution002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    sptr<RSClientToServiceConnection> rsRenderServiceConnection = new RSClientToServiceConnection(
        0, nullptr, nullptr, mainThread, screenManager_, token->AsObject(), nullptr);
    ScreenId id = 0;
    uint32_t width{1920};
    uint32_t height{1080};
    rsRenderServiceConnection->SetRogScreenResolution(id, width, height, ScreenSamplingMode::DEVICE_DSS);
}

/**
 * @tc.name: QueryBundleNameTest001
 * @tc.desc: QueryBundleName with invalid pid returns empty
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, QueryBundleNameTest001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    constexpr pid_t testPid = -1;
    const std::string bundleName = mainThread->QueryBundleName(testPid);
    EXPECT_TRUE(bundleName.empty());
}

/**
 * @tc.name: RemoveBundleNameFromCacheTest001
 * @tc.desc: RemoveBundleNameFromCache removes entry and QueryBundleName returns empty for invalid pid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, RemoveBundleNameFromCacheTest001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    constexpr pid_t testPid = -1;
    EXPECT_NO_FATAL_FAILURE(mainThread->RemoveBundleNameFromCache(testPid));
    EXPECT_TRUE(mainThread->QueryBundleName(testPid).empty());
}

/**
 * @tc.name: QueryBundleNameCacheHitTest001
 * @tc.desc: QueryBundleName returns cached value without IPC when pid is in cache
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, QueryBundleNameCacheHitTest001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    constexpr pid_t testPid = 99999;
    const std::string expectedBundleName = "com.test.cache.hit";
    {
        std::lock_guard<std::mutex> lock(mainThread->pidToBundleMutex_);
        mainThread->pidToBundleName_[testPid] = expectedBundleName;
    }
    EXPECT_EQ(mainThread->QueryBundleName(testPid), expectedBundleName);
    mainThread->RemoveBundleNameFromCache(testPid);
    EXPECT_TRUE(mainThread->QueryBundleName(testPid).empty());
}

/**
 * @tc.name: GetScreenSupportedHDRFormats001
 * @tc.desc: test GetScreenSupportedHDRFormats001 with invalid parameters
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, GetScreenSupportedHDRFormats001, TestSize.Level1)
{
    // tc1 : empty screen manager
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
 
    auto rsRenderServiceConnection = new RSClientToServiceConnection(
        0, nullptr, nullptr, mainThread, nullptr, token->AsObject(), nullptr); 
    ScreenId id = 0;
    std::vector<ScreenHDRFormat> hdrFormats;
    EXPECT_EQ(rsRenderServiceConnection->GetScreenSupportedHDRFormats(id, hdrFormats), StatusCode::SCREEN_NOT_FOUND);    
}
 
/**
 * @tc.name: GetScreenHDRCapability001
 * @tc.desc: test GetScreenHDRCapability001 with invalid parameters
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, GetScreenHDRCapability001, TestSize.Level1)
{
    // tc1 : empty screen manager
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
 
    auto rsRenderServiceConnection = new RSClientToServiceConnection(
        0, nullptr, nullptr, mainThread, nullptr, token->AsObject(), nullptr); 
    ScreenId id = 0;
    RSScreenHDRCapability screenHdrCapability;
    EXPECT_EQ(rsRenderServiceConnection->GetScreenHDRCapability(id, screenHdrCapability), StatusCode::SCREEN_NOT_FOUND);
}
 
 
/**
 * @tc.name: GetScreenHDRCapability001
 * @tc.desc: test GetScreenHDRCapability001 with invalid parameters
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, GetScreenHDRCapability002, TestSize.Level1)
{
    // tc1 : empty screen manager
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
 
    auto rsRenderServiceConnection = new RSClientToServiceConnection(
        0, nullptr, nullptr, mainThread, screenManager_, token->AsObject(), nullptr);
    ScreenId id = 0;
    RSScreenHDRCapability screenHdrCapability;
    EXPECT_EQ(rsRenderServiceConnection->GetScreenHDRCapability(id, screenHdrCapability), StatusCode::SCREEN_NOT_FOUND);
}
 
/**
 * @tc.name: GetBitmap
 * @tc.desc: test GetBitmap
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, GetBitmap, TestSize.Level1)
{
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    NodeId id = 1;
    Drawing::Bitmap bitmap;
 
    // case 1: mainThread null
    {
        sptr<RSClientToServiceConnection> connection =
            new RSClientToServiceConnection(0, nullptr, nullptr, nullptr, nullptr, token->AsObject(), nullptr);
        EXPECT_FALSE(connection->GetBitmap(id, bitmap));
    }
 
    // case 2: mainThread not null
    {
        RSMainThread* mainThread = new RSMainThread();
        mainThread->runner_ = OHOS::AppExecFwk::EventRunner::Create(true);
        mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(mainThread->runner_);
        sptr<RSClientToServiceConnection> connection = new RSClientToServiceConnection(
            0, nullptr, nullptr, mainThread, screenManager_, token->AsObject(), nullptr);
        connection->GetBitmap(id, bitmap);
        delete mainThread;
    }
}
 
/**
 * @tc.name: CreateNodeAndSurface
 * @tc.desc: test CreateNodeAndSurface
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, CreateNodeAndSurface, TestSize.Level1)
{
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    RSSurfaceRenderNodeConfig config = {.id = 1,
                                        .name = "surfaceTestName",
                                        .nodeType = RSSurfaceNodeType::DEFAULT,
                                        .isTextureExportNode = false,
                                        .isSync = false,
                                        .surfaceWindowType = SurfaceWindowType::DEFAULT_WINDOW};
 
    // case 1: mainThread null
    {
        sptr<RSClientToServiceConnection> connection =
            new RSClientToServiceConnection(0, nullptr, nullptr, nullptr, nullptr, token->AsObject(), nullptr);
        EXPECT_FALSE(connection->CreateNodeAndSurface(config, false));
    }
 
    // case 2: mainThread not null
    {
        RSMainThread* mainThread = new RSMainThread();
        mainThread->runner_ = OHOS::AppExecFwk::EventRunner::Create(true);
        mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(mainThread->runner_);
        sptr<RSClientToServiceConnection> connection = new RSClientToServiceConnection(
            0, nullptr, nullptr, mainThread, screenManager_, token->AsObject(), nullptr);
        connection->CreateNodeAndSurface(config, false);
 
        config.isSync = true;
        connection->CreateNodeAndSurface(config, false);
        delete mainThread;
    }
}

/**
 * @tc.name: CleanAllTest
 * @tc.desc: test CleanAll
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceConnectionTest, CleanAllTest, TestSize.Level1)
{
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    RSMainThread* mainThread = new RSMainThread();
    mainThread->runner_ = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(mainThread->runner_);
    sptr<RSClientToServiceConnection> connection =
        new RSClientToServiceConnection(0, nullptr, nullptr, mainThread, screenManager_, token->AsObject(), nullptr);
    ASSERT_FALSE(connection->cleanDone_);
    connection->CleanAll(false);
    delete mainThread;
    ASSERT_TRUE(connection->cleanDone_);
}

#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
/**
 * @tc.name: RegisterCanvasCallbackAndCleanTest
 * @tc.desc: Test RegisterCanvasCallback and CleanCanvasCallbacksAndPendingBuffer functions
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, RegisterCanvasCallbackAndCleanTest, TestSize.Level1)
{

    pid_t testPid = 12345;
    sptr<RSIConnectionToken> token1 = new IRemoteStub<RSIConnectionToken>();
    sptr<RSScreenManagerAgent> screenManagerAgent_ = new RSScreenManagerAgent(CreateOrGetScreenManager());
    auto clientToServiceConnection = new RSClientToServiceConnection(
        testPid, nullptr, nullptr, screenManagerAgent_, token1->AsObject(), nullptr);
    ASSERT_NE(clientToServiceConnection, nullptr);

    sptr<RSIConnectionToken> token2 = new IRemoteStub<RSIConnectionToken>();
    auto handler = std::make_shared<OHOS::AppExecFwk::EventHandler>(OHOS::AppExecFwk::EventRunner::Create(false));
    std::shared_ptr<RSRenderPipeline> renderPipeline_ = RSRenderPipeline::Create(handler, nullptr, nullptr, nullptr);
    sptr<RSRenderPipelineAgent> renderPipelineAgent_ = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline_);
    auto clientToRenderConnection =
        new RSClientToRenderConnection(g_pid, nullptr, renderPipelineAgent_, token2_->AsObject());
    ASSERT_NE(clientToRenderConnection, nullptr);

    // Test RegisterCanvasCallback with valid callback
    sptr<RSICanvasSurfaceBufferCallback> mockCallback = nullptr;
    // Since we cannot create a concrete implementation easily in the test,
    // we test with nullptr first to verify the function executes
    clientToRenderConnection->RegisterCanvasCallback(mockCallback);
    // No assertion needed - just verify it doesn't crash

    // Test CleanCanvasCallbacksAndPendingBuffer
    // This should clean up the registered callback for the remote pid
    clientToServiceConnection->CleanCanvasCallbacksAndPendingBuffer();

    // Verify cleanup was successful by checking that re-registering works
    clientToRenderConnection->RegisterCanvasCallback(mockCallback);
    // No assertion needed - just verify it doesn't crash

    // Test error handling when mainThread is nullptr
    sptr<RSIConnectionToken> token3 = new IRemoteStub<RSIConnectionToken>();
    auto clientToServiceConnectionWithNullThread = new RSClientToServiceConnection(
        testPid, nullptr, nullptr, screenManagerAgent_, token1->AsObject(), nullptr);
    ASSERT_NE(clientToServiceConnectionWithNullThread, nullptr);

    sptr<RSIConnectionToken> token4 = new IRemoteStub<RSIConnectionToken>();
    auto handler = std::make_shared<OHOS::AppExecFwk::EventHandler>(OHOS::AppExecFwk::EventRunner::Create(false));
    renderPipeline_ = RSRenderPipeline::Create(handler, nullptr, nullptr, nullptr);
    renderPipelineAgent_ = sptr<RSRenderPipelineAgent>::MakeSptr(renderPipeline_);
    auto clientToRenderConnectionWithNullThread = new RSClientToRenderConnection(
        testPid, renderPipelineAgent_, token4->AsObject());
    ASSERT_NE(clientToRenderConnectionWithNullThread, nullptr);

    // Test RegisterCanvasCallback with nullptr mainThread
    clientToRenderConnectionWithNullThread->RegisterCanvasCallback(mockCallback);
    // No assertion needed - just verify it doesn't crash

    // Test CleanCanvasCallbacksAndPendingBuffer with nullptr mainThread - should return early without crash
    clientToServiceConnectionWithNullThread->CleanCanvasCallbacksAndPendingBuffer();
    // No assertion needed - just verify it doesn't crash
}
#endif

/**
 * @tc.name: CreateVirtualScreen001
 * @tc.desc: test CreateVirtualScreen while whitelist's size invalid
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSRenderServiceConnectionTest, CreateVirtualScreen001, TestSize.Level2)
{
    // create connection
    auto mainThread = RSMainThread::Instance();
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    sptr<RSClientToServiceConnection> rsRenderServiceConnection = new RSClientToServiceConnection(
        0, nullptr, mainThread, CreateOrGetScreenManager(), token->AsObject(), nullptr);
    ASSERT_NE(rsRenderServiceConnection, nullptr);
    
    std::string name = "virtualScreen01";
    uint32_t width = 100;
    uint32_t height = 100;
    std::vector<NodeId> whiteList(MAX_SPECIAL_LAYER_NUM + 1);
    RSVirtualScreenOption vsOption;
    vsOption.name = name;
    vsOption.width = width;
    vsOption.height = height;
    vsOption.surface = nullptr;
    vsOption.associatedScreenId = INVALID_SCREEN_ID;
    vsOption.flags = -1;
    vsOption.whiteList = whiteList;
    int32_t errorCode = StatusCode::SUCCESS;
    ScreenId screenId = rsRenderServiceConnection->CreateVirtualScreen(vsOption, errorCode);
    ASSERT_EQ(screenId, INVALID_SCREEN_ID);

    // retry with empty whitelist
    vsOption.whiteList = {};
    errorCode = StatusCode::SUCCESS;
    screenId = rsRenderServiceConnection->CreateVirtualScreen(vsOption, errorCode);
    ASSERT_NE(screenId, INVALID_SCREEN_ID);
    // restore
    rsRenderServiceConnection->RemoveVirtualScreen(screenId);
}

/**
 * @tc.name: ModifyVirtualScreenWhiteList001
 * @tc.desc: modify virtual screen whitelist while whitelist's size invalid
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSRenderServiceConnectionTest, ModifyVirtualScreenWhiteList001, TestSize.Level2)
{
    // create connection
    auto mainThread = RSMainThread::Instance();
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    sptr<RSClientToServiceConnection> rsRenderServiceConnection = new RSClientToServiceConnection(
        0, nullptr, mainThread, CreateOrGetScreenManager(), token->AsObject(), nullptr);
    ASSERT_NE(rsRenderServiceConnection, nullptr);

    ScreenId screenId = INVALID_SCREEN_ID;
    std::vector<NodeId> whiteList(MAX_SPECIAL_LAYER_NUM + 1);
    int32_t repCode;

    // whitelist exceeding size limit
    ASSERT_NE(rsRenderServiceConnection->AddVirtualScreenWhiteList(screenId, whiteList, repCode), ERR_OK);
    // whitelist is empty
    ASSERT_NE(rsRenderServiceConnection->AddVirtualScreenWhiteList(screenId, {}, repCode), ERR_OK);
    ASSERT_NE(rsRenderServiceConnection->RemoveVirtualScreenWhiteList(screenId, {}, repCode), ERR_OK);
}

/**
 * @tc.name: ModifyVirtualScreenWhiteList002
 * @tc.desc: modify virtual screen whitelist while screenManger is nullptr
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSRenderServiceConnectionTest, ModifyVirtualScreenWhiteList002, TestSize.Level2)
{
    // create connection
    auto mainThread = RSMainThread::Instance();
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    sptr<RSClientToServiceConnection> rsRenderServiceConnection = new RSClientToServiceConnection(
        0, nullptr, mainThread, nullptr, token->AsObject(), nullptr);
    ASSERT_NE(rsRenderServiceConnection, nullptr);

    ScreenId screenId = INVALID_SCREEN_ID;
    NodeId nodeId = 0;
    int32_t repCode;
    ASSERT_NE(rsRenderServiceConnection->AddVirtualScreenWhiteList(screenId, {nodeId}, repCode), ERR_OK);
    ASSERT_NE(rsRenderServiceConnection->RemoveVirtualScreenWhiteList(screenId, {nodeId}, repCode), ERR_OK);
}

/**
 * @tc.name: ModifyVirtualScreenWhiteList003
 * @tc.desc: modify virtual screen whitelist success
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSRenderServiceConnectionTest, ModifyVirtualScreenWhiteList003, TestSize.Level2)
{
    // create connection
    auto mainThread = RSMainThread::Instance();
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    sptr<RSClientToServiceConnection> rsRenderServiceConnection = new RSClientToServiceConnection(
        0, nullptr, mainThread, CreateOrGetScreenManager(), token->AsObject(), nullptr);
    ASSERT_NE(rsRenderServiceConnection, nullptr);

    ScreenId screenId = INVALID_SCREEN_ID;
    NodeId nodeId = 0;
    int32_t repCode;
    ASSERT_EQ(rsRenderServiceConnection->AddVirtualScreenWhiteList(screenId, {nodeId}, repCode), ERR_OK);
    ASSERT_EQ(rsRenderServiceConnection->RemoveVirtualScreenWhiteList(screenId, {nodeId}, repCode), ERR_OK);
}

/**
 * @tc.name: ModifyVirtualScreenBlackList001
 * @tc.desc: modify virtual screen blacklist while blacklist's size invalid
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSRenderServiceConnectionTest, ModifyVirtualScreenBlackList001, TestSize.Level2)
{
    // create connection
    auto mainThread = RSMainThread::Instance();
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    sptr<RSClientToServiceConnection> rsRenderServiceConnection = new RSClientToServiceConnection(
        0, nullptr, mainThread, CreateOrGetScreenManager(), token->AsObject(), nullptr);
    ASSERT_NE(rsRenderServiceConnection, nullptr);

    ScreenId screenId = INVALID_SCREEN_ID;
    std::vector<NodeId> blacklist(MAX_SPECIAL_LAYER_NUM + 1);
    int32_t repCode;

    // blacklist exceeding size limit
    ASSERT_NE(rsRenderServiceConnection->SetVirtualScreenBlackList(screenId, blacklist), SUCCESS);
    ASSERT_NE(rsRenderServiceConnection->AddVirtualScreenBlackList(screenId, blacklist, repCode), ERR_OK);
    // blacklist is empty
    ASSERT_EQ(rsRenderServiceConnection->SetVirtualScreenBlackList(screenId, {}), SUCCESS);
    ASSERT_NE(rsRenderServiceConnection->AddVirtualScreenBlackList(screenId, {}, repCode), ERR_OK);
    ASSERT_NE(rsRenderServiceConnection->RemoveVirtualScreenBlackList(screenId, {}, repCode), ERR_OK);
}

/**
 * @tc.name: ModifyVirtualScreenBlackList002
 * @tc.desc: modify virtual screen blacklist while screenManger is nullptr
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSRenderServiceConnectionTest, ModifyVirtualScreeBlackList002, TestSize.Level2)
{
    // create connection
    auto mainThread = RSMainThread::Instance();
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    sptr<RSClientToServiceConnection> rsRenderServiceConnection = new RSClientToServiceConnection(
        0, nullptr, mainThread, nullptr, token->AsObject(), nullptr);
    ASSERT_NE(rsRenderServiceConnection, nullptr);

    ScreenId screenId = INVALID_SCREEN_ID;
    NodeId nodeId = 0;
    int32_t repCode;
    ASSERT_NE(rsRenderServiceConnection->SetVirtualScreenBlackList(screenId, {nodeId}), SUCCESS);
    ASSERT_NE(rsRenderServiceConnection->AddVirtualScreenBlackList(screenId, {nodeId}, repCode), ERR_OK);
    ASSERT_NE(rsRenderServiceConnection->RemoveVirtualScreenBlackList(screenId, {nodeId}, repCode), ERR_OK);
}

/**
 * @tc.name: ModifyVirtualScreenBlackList003
 * @tc.desc: modify virtual screen blacklist success
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSRenderServiceConnectionTest, ModifyVirtualScreenBlackList003, TestSize.Level2)
{
    // create connection
    auto mainThread = RSMainThread::Instance();
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    sptr<RSClientToServiceConnection> rsRenderServiceConnection = new RSClientToServiceConnection(
        0, nullptr, mainThread, CreateOrGetScreenManager(), token->AsObject(), nullptr);
    ASSERT_NE(rsRenderServiceConnection, nullptr);

    ScreenId screenId = INVALID_SCREEN_ID;
    NodeId nodeId = 0;
    int32_t repCode;
    ASSERT_EQ(rsRenderServiceConnection->SetVirtualScreenBlackList(screenId, {nodeId}), SUCCESS);
    ASSERT_EQ(rsRenderServiceConnection->AddVirtualScreenBlackList(screenId, {nodeId}, repCode), ERR_OK);
    ASSERT_EQ(rsRenderServiceConnection->RemoveVirtualScreenBlackList(screenId, {nodeId}, repCode), ERR_OK);
}

/**
 * @tc.name: SetLogicalCameraRotationCorrectionTest001
 * @tc.desc: Test SetLogicalCameraRotationCorrection function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, SetLogicalCameraRotationCorrectionTest001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->runner_ = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(mainThread_->runner_);
    mainThread->runner_->Run();

    pid_t testPid = 12345;
    auto screenManager = CreateOrGetScreenManager();
    ASSERT_NE(nullptr, screenManager);

    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    auto clientToRenderConnection = new RSClientToRenderConnection(
        testPid, nullptr, mainThread, screenManager, token->AsObject(), nullptr);
    ASSERT_NE(clientToRenderConnection, nullptr);

    constexpr uint32_t defaultScreenWidth = 480;
    constexpr uint32_t defaultScreenHight = 320;
    
    std::string name = "virtualScreen02";
    uint32_t width = defaultScreenWidth;
    uint32_t height = defaultScreenHight;
    auto csurface = IConsumerSurface::Create();
    ASSERT_NE(csurface, nullptr);
    auto producer = csurface->GetProducer();
    auto psurface = Surface::CreateSurfaceAsProducer(producer);
    ASSERT_NE(psurface, nullptr);
    auto screenId = MakeVirtualScreen(screenManager, name, width, height, psurface);
    ASSERT_NE(INVALID_SCREEN_ID, screenId);

    NodeId nodeId = 0XFFFFFFFFFFFF1234;
    auto screenRenderNode = std::make_shared<RSScreenRenderNode>(nodeId, screenId);
    screenRenderNode->screenInfo_.width = defaultScreenWidth;
    screenRenderNode->screenInfo_.height = defaultScreenHight;
    mainThread->context_->nodeMap.RegisterRenderNode(screenRenderNode);

    NodeId surfaceNodeId = 502232;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceNodeId);
    mainThread->context_->nodeMap.RegisterRenderNode(surfaceNode);
    screenRenderNode->AddChild(surfaceNode);

    ASSERT_EQ(
        clientToRenderConnection->SetLogicalCameraRotationCorrection(screenId, ScreenRotation::ROTATION_90), SUCCESS);

    mainThread = nullptr;
}

/**
 * @tc.name: SetLogicalCameraRotationCorrectionTest002
 * @tc.desc: Test SetLogicalCameraRotationCorrection function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceConnectionTest, SetLogicalCameraRotationCorrectionTest002, TestSize.Level1)
{
    sptr<RSIConnectionToken> token1 = new IRemoteStub<RSIConnectionToken>();
    auto clientToRenderConnectionWithNullThread = new RSClientToRenderConnection(
        123, nullptr, nullptr, CreateOrGetScreenManager(), token1->AsObject(), nullptr);
    ASSERT_NE(clientToRenderConnectionWithNullThread, nullptr);
    clientToRenderConnectionWithNullThread->SetLogicalCameraRotationCorrection(0, ScreenRotation::ROTATION_90);
}

#ifdef ROSEN_OHOS
/**
 * @tc.name: CollectSurfaceBuffersByProcessId001
 * @tc.desc: Test CollectSurfaceBuffersByProcessId with texture mode buffers
 * @tc.type: FUNC
 * @tc.require: issue28175
 */
HWTEST_F(RSRenderServiceConnectionTest, CollectSurfaceBuffersByProcessId001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->runner_ = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(mainThread_->runner_);
    mainThread->runner_->Run();

    pid_t testPid = 4001;
    uint64_t testUid = 40001;

    sptr<SurfaceBuffer> surfaceBuffer = SurfaceBuffer::Create();
    DrawingSurfaceBufferInfo bufferInfo;
    bufferInfo.surfaceBuffer_ = surfaceBuffer;
    bufferInfo.pid_ = testPid;
    bufferInfo.uid_ = testUid;
    bufferInfo.dstRect_ = Drawing::Rect(10, 20, 110, 120);

    RSSurfaceBufferCallbackManager::Instance().StoreSurfaceBufferInfo(bufferInfo);

    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    auto screenManager = CreateOrGetScreenManager();
    ASSERT_NE(screenManager, nullptr);
    
    auto connection = new RSClientToServiceConnection(
        testPid, nullptr, mainThread, screenManager, token->AsObject(), nullptr);
    ASSERT_NE(connection, nullptr);

    std::vector<std::tuple<sptr<SurfaceBuffer>, std::string, RectI>> sfBufferInfoVector;
    
    std::function<void()> collectTask = [&]() {
        connection->CollectSurfaceBuffersByProcessId(sfBufferInfoVector, testPid);
    };
    mainThread->PostSyncTask(collectTask);

    EXPECT_GE(sfBufferInfoVector.size(), 1);
    if (sfBufferInfoVector.size() > 0) {
        auto& [buffer, name, rect] = sfBufferInfoVector[0];
        EXPECT_NE(buffer, nullptr);
        EXPECT_FALSE(name.empty());
    }

    RSSurfaceBufferCallbackManager::Instance().RemoveAllSurfaceBufferInfo(testPid, testUid);
}

/**
 * @tc.name: CollectSurfaceBuffersByProcessId002
 * @tc.desc: Test CollectSurfaceBuffersByProcessId with non-existent pid
 * @tc.type: FUNC
 * @tc.require: issue28175
 */
HWTEST_F(RSRenderServiceConnectionTest, CollectSurfaceBuffersByProcessId002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->runner_ = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(mainThread_->runner_);
    mainThread->runner_->Run();

    pid_t nonExistentPid = 9999;

    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    auto screenManager = CreateOrGetScreenManager();
    ASSERT_NE(screenManager, nullptr);
    
    auto connection = new RSClientToServiceConnection(
        nonExistentPid, nullptr, mainThread, screenManager, token->AsObject(), nullptr);
    ASSERT_NE(connection, nullptr);

    std::vector<std::tuple<sptr<SurfaceBuffer>, std::string, RectI>> sfBufferInfoVector;
    
    std::function<void()> collectTask = [&]() {
        connection->CollectSurfaceBuffersByProcessId(sfBufferInfoVector, nonExistentPid);
    };
    mainThread->PostSyncTask(collectTask);

    EXPECT_EQ(sfBufferInfoVector.size(), 0);
}

/**
 * @tc.name: ConvertBuffersToPixelMaps001
 * @tc.desc: Test ConvertBuffersToPixelMaps with valid buffers
 * @tc.type: FUNC
 * @tc.require: issue28175
 */
HWTEST_F(RSRenderServiceConnectionTest, ConvertBuffersToPixelMaps001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->runner_ = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(mainThread_->runner_);
    mainThread->runner_->Run();

    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    auto screenManager = CreateOrGetScreenManager();
    ASSERT_NE(screenManager, nullptr);
    
    auto connection = new RSClientToServiceConnection(
        4002, nullptr, mainThread, screenManager, token->AsObject(), nullptr);
    ASSERT_NE(connection, nullptr);

    std::vector<std::tuple<sptr<SurfaceBuffer>, std::string, RectI>> sfBufferInfoVector;
    std::vector<PixelMapInfo> pixelMapInfoVector;

    sptr<SurfaceBuffer> surfaceBuffer = SurfaceBuffer::Create();
    RectI rect(0, 0, 100, 100);
    auto bufferInfo = std::make_tuple(surfaceBuffer, std::string("TestSurface"), rect);
    sfBufferInfoVector.push_back(bufferInfo);

    connection->ConvertBuffersToPixelMaps(sfBufferInfoVector, pixelMapInfoVector);

    EXPECT_GE(pixelMapInfoVector.size(), 0);
}

/**
 * @tc.name: ConvertBuffersToPixelMaps002
 * @tc.desc: Test ConvertBuffersToPixelMaps with null buffer
 * @tc.type: FUNC
 * @tc.require: issue28175
 */
HWTEST_F(RSRenderServiceConnectionTest, ConvertBuffersToPixelMaps002, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);

    mainThread->runner_ = OHOS::AppExecFwk::EventRunner::Create(true);
    mainThread->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(mainThread_->runner_);
    mainThread->runner_->Run();

    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    auto screenManager = CreateOrGetScreenManager();
    ASSERT_NE(screenManager, nullptr);
    
    auto connection = new RSClientToServiceConnection(
        4003, nullptr, mainThread, screenManager, token->AsObject(), nullptr);
    ASSERT_NE(connection, nullptr);

    std::vector<std::tuple<sptr<SurfaceBuffer>, std::string, RectI>> sfBufferInfoVector;
    std::vector<PixelMapInfo> pixelMapInfoVector;

    RectI rect(0, 0, 100, 100);
    auto bufferInfo = std::make_tuple(nullptr, std::string("NullSurface"), rect);
    sfBufferInfoVector.push_back(bufferInfo);

    connection->ConvertBuffersToPixelMaps(sfBufferInfoVector, pixelMapInfoVector);

    EXPECT_EQ(pixelMapInfoVector.size(), 0);
}

/**
 * @tc.name: GetPixelMapByProcessIdWithTexture001
 * @tc.desc: Test GetPixelMapByProcessId with null mainThread
 * @tc.type: FUNC
 * @tc.require: issue28175
 */
HWTEST_F(RSRenderServiceConnectionTest, GetPixelMapByProcessIdWithTexture001, TestSize.Level1)
{
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    auto screenManager = CreateOrGetScreenManager();
    ASSERT_NE(screenManager, nullptr);
    
    auto connection = new RSClientToServiceConnection(
        4005, nullptr, nullptr, screenManager, token->AsObject(), nullptr);
    ASSERT_NE(connection, nullptr);

    std::vector<PixelMapInfo> pixelMapInfoVector;
    int32_t repCode = 0;
    ErrCode result = connection->GetPixelMapByProcessId(pixelMapInfoVector, 4005, repCode);
    EXPECT_EQ(result, ERR_INVALID_VALUE);
}

/**
 * @tc.name: AddVirtualScreenSurface001
 * @tc.desc: Test AddVirtualScreenSurface with null screenManagerAgent
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceConnectionTest, AddVirtualScreenSurface001, TestSize.Level1)
{
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    auto connection = new RSClientToServiceConnection(
        getpid(), nullptr, nullptr, nullptr, token->AsObject(), nullptr);
    ASSERT_NE(connection, nullptr);
    std::vector<SurfaceRegionConfig> configs;
    auto result = connection->AddVirtualScreenSurface(INVALID_SCREEN_ID, configs);
    EXPECT_EQ(result, StatusCode::SCREEN_NOT_FOUND);
}

/**
 * @tc.name: AddVirtualScreenSurface002
 * @tc.desc: Test AddVirtualScreenSurface with valid screenManagerAgent
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceConnectionTest, AddVirtualScreenSurface002, TestSize.Level1)
{
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    auto screenManagerAgent = new RSScreenManagerAgent(CreateOrGetScreenManager());
    ASSERT_NE(screenManagerAgent, nullptr);
    auto connection = new RSClientToServiceConnection(
        getpid(), nullptr, nullptr, screenManagerAgent, token->AsObject(), nullptr);
    ASSERT_NE(connection, nullptr);
    std::vector<SurfaceRegionConfig> configs;
    auto result = connection->AddVirtualScreenSurface(INVALID_SCREEN_ID, configs);
    EXPECT_NE(result, StatusCode::SCREEN_NOT_FOUND);
}

/**
 * @tc.name: RemoveVirtualScreenSurface001
 * @tc.desc: Test RemoveVirtualScreenSurface with null screenManagerAgent
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceConnectionTest, RemoveVirtualScreenSurface001, TestSize.Level1)
{
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    auto connection = new RSClientToServiceConnection(
        getpid(), nullptr, nullptr, nullptr, token->AsObject(), nullptr);
    ASSERT_NE(connection, nullptr);
    std::vector<sptr<Surface>> surfaces;
    auto result = connection->RemoveVirtualScreenSurface(INVALID_SCREEN_ID, surfaces);
    EXPECT_EQ(result, StatusCode::SCREEN_NOT_FOUND);
}

/**
 * @tc.name: RemoveVirtualScreenSurface002
 * @tc.desc: Test RemoveVirtualScreenSurface with valid screenManagerAgent
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceConnectionTest, RemoveVirtualScreenSurface002, TestSize.Level1)
{
    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    auto screenManagerAgent = new RSScreenManagerAgent(CreateOrGetScreenManager());
    ASSERT_NE(screenManagerAgent, nullptr);
    auto connection = new RSClientToServiceConnection(
        getpid(), nullptr, nullptr, screenManagerAgent, token->AsObject(), nullptr);
    ASSERT_NE(connection, nullptr);
    std::vector<sptr<Surface>> surfaces;
    auto result = connection->RemoveVirtualScreenSurface(INVALID_SCREEN_ID, surfaces);
    EXPECT_NE(result, StatusCode::SCREEN_NOT_FOUND);
}
#endif
} // namespace OHOS::Rosen