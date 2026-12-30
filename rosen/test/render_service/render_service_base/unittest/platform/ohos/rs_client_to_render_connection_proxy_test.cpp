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
#include <gmock/gmock.h>

#include <fcntl.h>
#include <if_system_ability_manager.h>
#include <iremote_stub.h>
#include <iservice_registry.h>
#include <mutex>
#include <system_ability_definition.h>
#include <thread>
#include <unistd.h>

#include "common/rs_common_def.h"
#include "feature/capture/rs_ui_capture.h"
#include "file_ex.h"
#include "platform/ohos/transaction/zidl/rs_client_to_render_connection_proxy.h"
#include "platform/ohos/rs_render_service_connect_hub.h"
#include "command/rs_animation_command.h"
#include "command/rs_node_showing_command.h"
#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
#include "ipc_callbacks/rs_icanvas_surface_buffer_callback.h"
#include "platform/ohos/backend/surface_buffer_utils.h"
#endif
#include "iconsumer_surface.h"
#include "pixel_map.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
namespace {
class MockRSBrightnessInfoChangeCallback : public IRemoteProxy<RSIBrightnessInfoChangeCallback> {
public:
    explicit MockRSBrightnessInfoChangeCallback() : IRemoteProxy<RSIBrightnessInfoChangeCallback>(nullptr) {};
    virtual ~MockRSBrightnessInfoChangeCallback() noexcept = default;

    void OnBrightnessInfoChange(ScreenId screenId, const BrightnessInfo& brightnessInfo) override {}
};

#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
class MockRSCanvasSurfaceBufferCallbackProxy : public IRemoteProxy<RSICanvasSurfaceBufferCallback> {
public:
    explicit MockRSCanvasSurfaceBufferCallbackProxy(const sptr<IRemoteObject>& impl)
        : IRemoteProxy<RSICanvasSurfaceBufferCallback>(impl) {};
    virtual ~MockRSCanvasSurfaceBufferCallbackProxy() noexcept = default;
    void OnCanvasSurfaceBufferChanged(NodeId nodeId, sptr<SurfaceBuffer> buffer, uint32_t resetSurfaceIndex) override {}
};
#endif
} // namespace
class RSClientToRenderConnectionProxyTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static inline std::shared_ptr<RSClientToRenderConnectionProxy> proxy;
};

void RSClientToRenderConnectionProxyTest::SetUpTestCase()
{
    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(samgr, nullptr);
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    proxy = std::make_shared<RSClientToRenderConnectionProxy>(remoteObject);
}
void RSClientToRenderConnectionProxyTest::TearDownTestCase() {}
void RSClientToRenderConnectionProxyTest::SetUp() {}
void RSClientToRenderConnectionProxyTest::TearDown() {}
// Add test function forward declaration
bool WaitNeedRegisterTypefaceReply(uint8_t rspRpc, int& retryCount);

class IRemoteObjectMock : public IRemoteObject {
public:
    IRemoteObjectMock() : IRemoteObject {u"IRemoteObjectMock"}
    {
    }

    ~IRemoteObjectMock()
    {
    }

    int32_t GetObjectRefCount()
    {
        return 0;
    }

    bool AddDeathRecipient(const sptr<DeathRecipient> &recipient)
    {
        return true;
    }

    bool RemoveDeathRecipient(const sptr<DeathRecipient> &recipient)
    {
        return true;
    }

    int Dump(int fd, const std::vector<std::u16string> &args)
    {
        return 0;
    }

    MOCK_METHOD4(SendRequest, int32_t(uint32_t, MessageParcel&, MessageParcel&, MessageOption&));
};

/**
 * @tc.name: CommitTransaction Test
 * @tc.desc: CommitTransaction Test
 * @tc.type:FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, CommitTransaction, TestSize.Level1)
{
    std::unique_ptr<RSTransactionData> transactionData;
    proxy->CommitTransaction(transactionData);
    transactionData = std::make_unique<RSTransactionData>();
    std::unique_ptr<RSCommand> command =
        std::make_unique<RSAnimationCallback>(1, 1, 1, AnimationCallbackEvent::FINISHED);
    NodeId nodeId = 1;
    FollowType followType = FollowType::FOLLOW_TO_PARENT;
    transactionData->AddCommand(command, nodeId, followType);
    proxy->CommitTransaction(transactionData);
    ASSERT_EQ(proxy->transactionDataIndex_, 1);
}

/**
 * @tc.name: ExecuteSynchronousTask Test
 * @tc.desc: ExecuteSynchronousTask Test
 * @tc.type:FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, ExecuteSynchronousTask, TestSize.Level1)
{
    std::shared_ptr<RSSyncTask> task;
    proxy->ExecuteSynchronousTask(task);
    NodeId targetId;
    std::shared_ptr<RSRenderPropertyBase> property = std::make_shared<RSRenderProperty<bool>>();
    task = std::make_shared<RSNodeGetShowingPropertyAndCancelAnimation>(targetId, property);
    proxy->ExecuteSynchronousTask(task);
    ASSERT_NE(proxy->transactionDataIndex_, 5);
}

/**
 * @tc.name: CreateDisplayNodeTest001
 * @tc.desc: Test CreateDisplayNode
 * @tc.type: FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, CreateDisplayNodeTest001, TestSize.Level1)
{
    RSDisplayNodeConfig rsDisplayNodeConfig;
    NodeId nodeId = 100;
    bool success = false;
    ASSERT_EQ(proxy->CreateDisplayNode(rsDisplayNodeConfig, nodeId, success), ERR_INVALID_VALUE);
}

/**
 * @tc.name: CreateNodeAndSurface Test
 * @tc.desc: CreateNodeAndSurface Test
 * @tc.type:FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, CreateNodeAndSurface, TestSize.Level1)
{
    bool success;
    ASSERT_EQ(proxy->CreateNode(RSSurfaceRenderNodeConfig(), success), ERR_INVALID_VALUE);
    ASSERT_FALSE(success);
    sptr<Surface> surface = nullptr;
    bool unobscure = false;
    ASSERT_EQ(proxy->CreateNodeAndSurface(RSSurfaceRenderNodeConfig(), surface, unobscure), ERR_INVALID_VALUE);
}

/**
 * @tc.name: FillParcelWithTransactionData Test
 * @tc.desc: FillParcelWithTransactionData Test
 * @tc.type:FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, FillParcelWithTransactionData, TestSize.Level1)
{
    std::shared_ptr<MessageParcel> parcel = std::make_shared<MessageParcel>();
    auto transactionData = std::make_unique<RSTransactionData>();
    ASSERT_TRUE(proxy->FillParcelWithTransactionData(transactionData, parcel));
}

/**
 * @tc.name: FillParcelWithTransactionData Test
 * @tc.desc: FillParcelWithTransactionData Test
 * @tc.type:FUNC
 * @tc.require: issueICGEDM
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, FillParcelWithTransactionData002, TestSize.Level1)
{
    std::shared_ptr<MessageParcel> parcel = std::make_shared<MessageParcel>();
    parcel->SetDataSize(102401);
    auto transactionData = std::make_unique<RSTransactionData>();
    ASSERT_TRUE(proxy->FillParcelWithTransactionData(transactionData, parcel));
}

/**
 * @tc.name: RegisterApplicationAgent Test
 * @tc.desc: RegisterApplicationAgent Test
 * @tc.type:FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, RegisterApplicationAgent, TestSize.Level1)
{
    uint32_t pid = 1;
    sptr<IApplicationAgent> app;
    proxy->RegisterApplicationAgent(pid, app);
    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(samgr, nullptr);
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    app = iface_cast<IApplicationAgent>(remoteObject);
    proxy->RegisterApplicationAgent(pid, app);
    ASSERT_NE(proxy->transactionDataIndex_, 5);
}

/**
 * @tc.name: RegisterBufferAvailableListener Test
 * @tc.desc: RegisterBufferAvailableListener Test
 * @tc.type:FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, RegisterBufferAvailableListener, TestSize.Level1)
{
    NodeId id = 1;
    sptr<RSIBufferAvailableCallback> callback;
    bool isFromRenderThread = true;
    proxy->RegisterBufferAvailableListener(id, callback, isFromRenderThread);

    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(samgr, nullptr);
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    callback = iface_cast<RSIBufferAvailableCallback>(remoteObject);
    proxy->RegisterBufferAvailableListener(id, callback, isFromRenderThread);
    ASSERT_NE(proxy->transactionDataIndex_, 5);
}

/**
 * @tc.name: GetBitmap Test
 * @tc.desc: GetBitmap Test
 * @tc.type:FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, GetBitmap, TestSize.Level1)
{
    ScreenId id = 1;
    // RSScreenType screenType = RSScreenType::VIRTUAL_TYPE_SCREEN;
    // ASSERT_EQ(proxy->GetScreenType(id, screenType), 2);
    Drawing::Bitmap bitmap;
    bool success;
    ASSERT_EQ(proxy->GetBitmap(id, bitmap, success), ERR_INVALID_VALUE);
    ASSERT_FALSE(success);
}

/**
 * @tc.name: SetGlobalDarkColorMode Test
 * @tc.desc: SetGlobalDarkColorMode Test
 * @tc.type:FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SetGlobalDarkColorMode, TestSize.Level1)
{
    ASSERT_TRUE(proxy->SetGlobalDarkColorMode(true) == ERR_OK);
}

/**
 * @tc.name: SetGlobalBlackList Test
 * @tc.desc: SetGlobalBlackList Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SetGlobalBlackList, TestSize.Level1)
{
    std::vector<NodeId> blackList = {1, 2, 3};
    ASSERT_EQ(proxy->SetGlobalBlackList(blackList), ERR_OK);
    // reset
    ASSERT_EQ(proxy->SetGlobalBlackList({}), ERR_OK);
}

/**
 * @tc.name: AddRemoveGlobalBlackList Test
 * @tc.desc: AddGlobalBlackList and RemoveGlobalBlackList Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, AddRemoveGlobalBlackList, TestSize.Level1)
{
    std::vector<NodeId> blackList = {1};
    ASSERT_EQ(proxy->AddGlobalBlackList(blackList), ERR_OK);
    ASSERT_EQ(proxy->RemoveGlobalBlackList(blackList), ERR_OK);
    // reset
    ASSERT_EQ(proxy->SetGlobalBlackList({}), ERR_OK);
}

/**
 * @tc.name: GetPixelmap Test
 * @tc.desc: GetPixelmap Test
 * @tc.type:FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, GetPixelmap, TestSize.Level1)
{
    std::shared_ptr<Media::PixelMap> pixelmap = std::make_shared<Media::PixelMap>();
    Drawing::Rect rect;
    NodeId id = 1;
    std::shared_ptr<Drawing::DrawCmdList> drawCmdList = std::make_shared<Drawing::DrawCmdList>();
    bool result;
    ASSERT_EQ(proxy->GetPixelmap(id, pixelmap, &rect, drawCmdList, result), ERR_INVALID_VALUE);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: BlurPixelMapProxy001
 * @tc.desc: Test BlurPixelMap with nullptr remote object (WriteInterfaceToken fails)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, BlurPixelMapProxy001, TestSize.Level1)
{
    auto nullProxy = std::make_shared<RSClientToRenderConnectionProxy>(nullptr);
    ASSERT_NE(nullProxy, nullptr);
    Media::InitializationOptions opts;
    opts.size.width = 10;
    opts.size.height = 10;
    opts.pixelFormat = Media::PixelFormat::RGBA_8888;
    opts.alphaType = Media::AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.allocatorType = Media::AllocatorType::HEAP_ALLOC;
    std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    std::shared_ptr<Media::PixelMap> blurredPixelMap;
    bool success = true;
    auto ret = nullProxy->BlurPixelMap(pixelMap, 5.0f, blurredPixelMap, success);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
    ASSERT_FALSE(success);
}

/**
 * @tc.name: BlurPixelMapProxy002
 * @tc.desc: Test BlurPixelMap with mock remote returning SendRequest error
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, BlurPixelMapProxy002, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToRenderConnectionProxy>(mockRemote);
    ASSERT_NE(mockProxy, nullptr);
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _)).WillOnce(Return(1));
    Media::InitializationOptions opts;
    opts.size.width = 10;
    opts.size.height = 10;
    opts.pixelFormat = Media::PixelFormat::RGBA_8888;
    opts.alphaType = Media::AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.allocatorType = Media::AllocatorType::HEAP_ALLOC;
    std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    std::shared_ptr<Media::PixelMap> blurredPixelMap;
    bool success = true;
    auto ret = mockProxy->BlurPixelMap(pixelMap, 5.0f, blurredPixelMap, success);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
    ASSERT_FALSE(success);
}

/**
 * @tc.name: BlurPixelMapProxy003
 * @tc.desc: Test BlurPixelMap
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, BlurPixelMapProxy003, TestSize.Level1)
{
    Media::InitializationOptions opts;
    opts.size.width = 10;
    opts.size.height = 10;
    opts.pixelFormat = Media::PixelFormat::RGBA_8888;
    opts.alphaType = Media::AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    opts.allocatorType = Media::AllocatorType::HEAP_ALLOC;
    std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
    ASSERT_NE(pixelMap, nullptr);
    std::shared_ptr<Media::PixelMap> blurredPixelMap;
    bool success = true;
    proxy->BlurPixelMap(pixelMap, 5.0f, blurredPixelMap, success);
    ASSERT_FALSE(success);
}

/**
 * @tc.name: SetSystemAnimatedScenes Test
 * @tc.desc: SetSystemAnimatedScenes Test
 * @tc.type:FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SetSystemAnimatedScenes, TestSize.Level1)
{
    bool success;
    proxy->SetSystemAnimatedScenes(SystemAnimatedScenes::ENTER_MISSION_CENTER, false, success);
    ASSERT_FALSE(success);
}

/**
 * @tc.name: SetFocusAppInfo Test
 * @tc.desc: SetFocusAppInfo Test
 * @tc.type:FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SetFocusAppInfo, TestSize.Level1)
{
    int32_t pid = 1;
    int32_t uid = 1;
    std::string bundleName("bundle");
    std::string abilityName("ability");
    uint64_t focusNodeId = 1;
    FocusAppInfo info = {
        .pid = pid,
        .uid = uid,
        .bundleName = bundleName,
        .abilityName = abilityName,
        .focusNodeId = focusNodeId};
    int32_t repCode;
    proxy->SetFocusAppInfo(info, repCode);
    ASSERT_EQ(repCode, 0);
}

/**
 * @tc.name: RegisterTransactionDataCallback01
 * @tc.desc: RegisterTransactionDataCallback Test normal
 * @tc.type:FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, RegisterTransactionDataCallback01, TestSize.Level1)
{
    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(samgr, nullptr);
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    sptr<RSITransactionDataCallback> callback = iface_cast<RSITransactionDataCallback>(remoteObject);
    proxy->RegisterTransactionDataCallback(1, 456, callback);
    ASSERT_NE(proxy->transactionDataIndex_, 5);
}

/**
 * @tc.name: TakeSurfaceCapture Test
 * @tc.desc: TakeSurfaceCapture Test
 * @tc.type:FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, TakeSurfaceCapture, TestSize.Level1)
{
    NodeId id = 1;
    sptr<RSISurfaceCaptureCallback> callback;
    RSSurfaceCaptureConfig captureConfig;
    captureConfig.scaleX = 1.0f;
    captureConfig.scaleY = 1.0f;
    captureConfig.useDma = false;
    captureConfig.captureType = SurfaceCaptureType::UICAPTURE;
    captureConfig.isSync = true;
    captureConfig.blackList = std::vector<NodeId>{0};
    ASSERT_FALSE(captureConfig.blackList.empty());
    RSSurfaceCaptureBlurParam blurParam;
    blurParam.isNeedBlur = true;
    blurParam.blurRadius = 10;
    Drawing::Rect specifiedAreaRect(0.f, 0.f, 0.f, 0.f);
    captureConfig.mainScreenRect = specifiedAreaRect;
    proxy->TakeSurfaceCapture(id, callback, captureConfig, blurParam, specifiedAreaRect);

    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(samgr, nullptr);
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    callback = iface_cast<RSISurfaceCaptureCallback>(remoteObject);
    captureConfig.windowSync = true;
    proxy->TakeSurfaceCapture(id, callback, captureConfig, blurParam, specifiedAreaRect);
    ASSERT_NE(proxy->transactionDataIndex_, 5);
}

/**
 * @tc.name: TakeUICaptureInRange Test
 * @tc.desc: TakeUICaptureInRange Test
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, TakeUICaptureInRange, TestSize.Level1)
{
    NodeId id = 1;
    sptr<RSISurfaceCaptureCallback> callback;
    RSSurfaceCaptureConfig captureConfig;
    captureConfig.scaleX = 1.0f;
    captureConfig.scaleY = 1.0f;
    captureConfig.useDma = false;
    captureConfig.captureType = SurfaceCaptureType::UICAPTURE;
    captureConfig.isSync = true;

    proxy->TakeUICaptureInRange(id, callback, captureConfig);

    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(samgr, nullptr);
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    callback = iface_cast<RSISurfaceCaptureCallback>(remoteObject);
    proxy->TakeUICaptureInRange(id, callback, captureConfig);
    ASSERT_NE(proxy->transactionDataIndex_, 5);
}

/**
 * @tc.name: GetBrightnessInfoTest
 * @tc.desc: test results of GetBrightnessInfo
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, GetBrightnessInfoTest, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    ScreenId screenId = 0;
    BrightnessInfo brightnessInfo = { 0 };
    ASSERT_NE(proxy->GetBrightnessInfo(screenId, brightnessInfo), SUCCESS);
    screenId = INVALID_SCREEN_ID;
    ASSERT_NE(proxy->GetBrightnessInfo(screenId, brightnessInfo), SUCCESS);
}

/**
 * @tc.name: TakeSurfaceCaptureSoloNode Test
 * @tc.desc: TakeSurfaceCaptureSoloNode Test
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, TakeSurfaceCaptureSoloNode, TestSize.Level1)
{
    NodeId id = 1;
    RSSurfaceCaptureConfig captureConfig;
    captureConfig.scaleX = 1.0f;
    captureConfig.scaleY = 1.0f;
    captureConfig.useDma = false;
    captureConfig.captureType = SurfaceCaptureType::UICAPTURE;
    captureConfig.isSync = false;
    proxy->TakeSurfaceCaptureSoloNode(id, captureConfig);
    EXPECT_NE(proxy->transactionDataIndex_, 5);
}

/**
 * @tc.name: TakeSelfSurfaceCapture Test
 * @tc.desc: TakeSelfSurfaceCapture Test
 * @tc.type:FUNC
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, TakeSelfSurfaceCapture, TestSize.Level1)
{
    NodeId id = 1;
    sptr<RSISurfaceCaptureCallback> callback;
    RSSurfaceCaptureConfig captureConfig;
    captureConfig.scaleX = 1.0f;
    captureConfig.scaleY = 1.0f;

    proxy->TakeSelfSurfaceCapture(id, callback, captureConfig);

    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(samgr, nullptr);
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    callback = iface_cast<RSISurfaceCaptureCallback>(remoteObject);
    proxy->TakeSelfSurfaceCapture(id, callback, captureConfig);
    ASSERT_NE(proxy->transactionDataIndex_, 5);
}

/**
 * @tc.name: SetWindowFreezeImmediately Test

 * @tc.desc: SetWindowFreezeImmediately Test
 * @tc.type:FUNC
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SetWindowFreezeImmediately, TestSize.Level1)
{
    NodeId id = 1;
    bool isFreeze = true;
    sptr<RSISurfaceCaptureCallback> callback;
    RSSurfaceCaptureConfig captureConfig;
    captureConfig.scaleX = 1.0f;
    captureConfig.scaleY = 1.0f;
    RSSurfaceCaptureBlurParam blurParam;
    blurParam.isNeedBlur = true;
    blurParam.blurRadius = 10;

    proxy->SetWindowFreezeImmediately(id, isFreeze, callback, captureConfig, blurParam);

    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(samgr, nullptr);
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    callback = iface_cast<RSISurfaceCaptureCallback>(remoteObject);
    proxy->SetWindowFreezeImmediately(id, isFreeze, callback, captureConfig, blurParam);
    ASSERT_NE(proxy->transactionDataIndex_, 5);
}

/**
 * @tc.name: SetHwcNodeBounds Test
 * @tc.desc: SetHwcNodeBounds Test
 * @tc.type:FUNC
 * @tc.require: issueIB2O0L
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SetHwcNodeBounds, TestSize.Level1)
{
    NodeId id = 1;
    proxy->SetHwcNodeBounds(id, 1.0f, 1.0f, 1.0f, 1.0f);
    ASSERT_NE(proxy->transactionDataIndex_, 5);
}

/**
 * @tc.name: SetWindowContainer Test
 * @tc.desc: SetWindowContainer Test
 * @tc.type:FUNC
 * @tc.require: issueIBIK1X
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SetWindowContainer, TestSize.Level1)
{
    NodeId nodeId = {};
    proxy->SetWindowContainer(nodeId, false);
    ASSERT_TRUE(proxy);
}

/**
 * @tc.name: ClearUifirstCache Test
 * @tc.desc: ClearUifirstCache Test
 * @tc.type:FUNC
 * @tc.require: issueICK4SM
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, ClearUifirstCacheTest, TestSize.Level1)
{
    NodeId nodeId = 1;
    proxy->ClearUifirstCache(nodeId);
    ASSERT_TRUE(proxy);
}

/**
 * @tc.name: DropFrameByPidWithInvalidParameter Test
 * @tc.desc: DropFrameByPidWithInvalidParameter Test
 * @tc.type:FUNC
 * @tc.require: issueICK4SM
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, DropFrameByPidWithInvalidParameter, TestSize.Level1)
{
    // MAX_DROP_FRAME_PID_LIST_SIZE = 1024
    std::vector<int32_t> vec(1025);
    ASSERT_EQ(proxy->DropFrameByPid(vec), ERR_INVALID_VALUE);
}

/**
 * @tc.name: TakeSurfaceCaptureWithAllWindows Test
 * @tc.desc: TakeSurfaceCaptureWithAllWindows Test
 * @tc.type:FUNC
 * @tc.require: issueICQ74B
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, TakeSurfaceCaptureWithAllWindowsTest, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    NodeId nodeId = 1;
    bool checkDrmAndSurfaceLock = false;
    sptr<RSISurfaceCaptureCallback> callback;
    RSSurfaceCaptureConfig captureConfig;
    auto ret = proxy->TakeSurfaceCaptureWithAllWindows(nodeId, callback, captureConfig, checkDrmAndSurfaceLock);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);

    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(samgr, nullptr);
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    callback = iface_cast<RSISurfaceCaptureCallback>(remoteObject);
    ret = proxy->TakeSurfaceCaptureWithAllWindows(nodeId, callback, captureConfig, checkDrmAndSurfaceLock);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: NotifyLightFactorStatus Test
 * @tc.desc: NotifyLightFactorStatus Test
 * @tc.type:FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, NotifyLightFactorStatus, TestSize.Level1)
{
    NodeId id = 1;
    proxy->SetHardwareEnabled(id, true, SelfDrawingNodeType::DEFAULT, true);
    ASSERT_NE(proxy->transactionDataIndex_, 5);
}

/**
 * @tc.name: FreezeScreen Test
 * @tc.desc: FreezeScreen Test
 * @tc.type:FUNC
 * @tc.require: issueICQ74B
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, FreezeScreenTest, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    NodeId nodeId = 1;
    bool isFreeze = false;
    auto ret = proxy->FreezeScreen(nodeId, isFreeze);
    EXPECT_EQ(ret, ERR_OK);
}

#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
/**
 * @tc.name: RegisterCanvasCallbackTest
 * @tc.desc: RegisterCanvasCallback Test
 * @tc.type:FUNC
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, RegisterCanvasCallbackTest, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    sptr<RSICanvasSurfaceBufferCallback> callback = nullptr;
    proxy->RegisterCanvasCallback(callback);
    callback = new MockRSCanvasSurfaceBufferCallbackProxy(nullptr);
    proxy->RegisterCanvasCallback(callback);
    sptr<IRemoteObject> remoteObject = new IRemoteObjectMock();
    callback = new MockRSCanvasSurfaceBufferCallbackProxy(remoteObject);
    proxy->RegisterCanvasCallback(callback);
}

/**
 * @tc.name: SubmitCanvasPreAllocatedBufferTest
 * @tc.desc: SubmitCanvasPreAllocatedBuffer Test
 * @tc.type:FUNC
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SubmitCanvasPreAllocatedBufferTest, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    auto ret = proxy->SubmitCanvasPreAllocatedBuffer(1, nullptr, 1);
    ASSERT_NE(ret, 0);
    auto buffer = SurfaceBufferUtils::CreateCanvasSurfaceBuffer(1, 100, 100);
    ret = proxy->SubmitCanvasPreAllocatedBuffer(1, buffer, 2);
    ASSERT_NE(ret, 0);
    buffer = SurfaceBuffer::Create();
    ret = proxy->SubmitCanvasPreAllocatedBuffer(1, buffer, 3);
    ASSERT_NE(ret, 0);
}
#endif

/**
 * @tc.name: SetLogicalCameraRotationCorrectionTest001
 * @tc.desc: SetLogicalCameraRotationCorrection test to write legal degree.
 * @tc.type:FUNC
 * @tc.require: issueICS2J8
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SetLogicalCameraRotationCorrection001, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    ScreenId screenId = 0;
    ScreenRotation logicalCorrection = ScreenRotation::ROTATION_90;
    auto ret = proxy->SetLogicalCameraRotationCorrection(screenId, logicalCorrection);
    EXPECT_EQ(ret, 2);
}

/**
 * @tc.name: GetMaxGpuBufferSize001
 * @tc.desc: Test GetMaxGpuBufferSize with zero initial values
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, GetMaxGpuBufferSize001, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    uint32_t maxWidth = 0;
    uint32_t maxHeight = 0;
    int32_t ret = proxy->GetMaxGpuBufferSize(maxWidth, maxHeight);
    EXPECT_LE(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: GetMaxGpuBufferSize002
 * @tc.desc: Test GetMaxGpuBufferSize with preset values
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, GetMaxGpuBufferSize002, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    uint32_t maxWidth = 2048;
    uint32_t maxHeight = 2048;
    int32_t ret = proxy->GetMaxGpuBufferSize(maxWidth, maxHeight);
    EXPECT_LE(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: GetMaxGpuBufferSize003
 * @tc.desc: Test GetMaxGpuBufferSize with UINT32_MAX initial values
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, GetMaxGpuBufferSize003, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    uint32_t maxWidth = UINT32_MAX;
    uint32_t maxHeight = UINT32_MAX;
    int32_t ret = proxy->GetMaxGpuBufferSize(maxWidth, maxHeight);
    EXPECT_LE(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: GetMaxGpuBufferSize004
 * @tc.desc: Test GetMaxGpuBufferSize with different width and height
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, GetMaxGpuBufferSize004, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    uint32_t maxWidth = 4096;
    uint32_t maxHeight = 2160;
    int32_t ret = proxy->GetMaxGpuBufferSize(maxWidth, maxHeight);
    EXPECT_LE(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: RegisterBufferClearListener Test
 * @tc.desc: RegisterBufferClearListener Test
 * @tc.type:FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, RegisterBufferClearListener, TestSize.Level1)
{
    NodeId id = 1;
    sptr<RSIBufferClearCallback> callback;
    proxy->RegisterBufferClearListener(id, callback);
    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(samgr, nullptr);
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    callback = iface_cast<RSIBufferClearCallback>(remoteObject);
    proxy->RegisterBufferClearListener(id, callback);
    ASSERT_NE(proxy->transactionDataIndex_, 5);
}

/**
 * @tc.name: RegisterFrameStabilityDetectionTest001
 * @tc.desc: Test RegisterFrameStabilityDetection with nullptr callback
 * @tc.type: FUNC
 * @tc.require: issues22734
 */
// HWTEST_F(RSClientToRenderConnectionProxyTest, RegisterFrameStabilityDetectionTest001, TestSize.Level1)
// {
//     FrameStabilityTarget target =
//         { .id = 100, .type = FrameStabilityTargetType::SCREEN };
//     FrameStabilityConfig config = {
//         .stableDuration = 1000,
//         .changePercent = 0.1f
//     };
//     int32_t ret = proxy->RegisterFrameStabilityDetection(target, config, nullptr);
//     EXPECT_EQ(ret, INVALID_ARGUMENTS);
// }

/**
 * @tc.name: UpdateFrameStabilityDetectionTest001
 * @tc.desc: Test UpdateFrameStabilityDetection with valid parameters
 * @tc.type: FUNC
 * @tc.require: issue23671
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, UpdateFrameStabilityDetectionTest001, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    FrameStabilityTarget oldTarget = { .id = 100, .type = FrameStabilityTargetType::SCREEN };
    FrameStabilityTarget newTarget = { .id = 200, .type = FrameStabilityTargetType::WINDOW };
    int32_t ret = proxy->UpdateFrameStabilityDetection(oldTarget, newTarget);
    EXPECT_NE(ret, 0);
}

/**
 * @tc.name: SetRenderDelayedCleanupEnabled
 * @tc.desc: Verify SetRenderDelayedCleanupEnabled proxy call does not crash and returns OK.
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SetRenderDelayedCleanupEnabled, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    int32_t ret = proxy->SetRenderDelayedCleanupEnabled(true);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TriggerImmediateCleanup
 * @tc.desc: Verify TriggerImmediateCleanup proxy empty implementation returns ERR_OK.
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, TriggerImmediateCleanup, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    ErrCode ret = proxy->TriggerImmediateCleanup();
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetRenderDelayedCleanupEnabled_SendRequestFailed
 * @tc.desc: Verify SetRenderDelayedCleanupEnabled returns ERR_INVALID_VALUE when SendRequest fails.
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SetRenderDelayedCleanupEnabled_SendRequestFailed, TestSize.Level1)
{
    class MockFailRemoteObject : public IRemoteObject {
    public:
        MockFailRemoteObject() : IRemoteObject(u"MockFailRemoteObject") {}
        int32_t GetObjectRefCount() override
        {
            return 1;
        }
        int SendRequest(uint32_t, MessageParcel&, MessageParcel&, MessageOption&) override
        {
            return ERR_INVALID_DATA;
        }
        bool AddDeathRecipient(const sptr<DeathRecipient>&) override
        {
            return true;
        }
        bool RemoveDeathRecipient(const sptr<DeathRecipient>&) override
        {
            return true;
        }
        int Dump(int, const std::vector<std::u16string>&) override
        {
            return 0;
        }
    };

    sptr<MockFailRemoteObject> mockRemote = new MockFailRemoteObject();
    auto failProxy = std::make_shared<RSClientToRenderConnectionProxy>(mockRemote);
    ASSERT_NE(failProxy, nullptr);
    int32_t ret = failProxy->SetRenderDelayedCleanupEnabled(true);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetDelegateModeTest001
 * @tc.desc: Test SetDelegateMode with valid parameters (line 1956 condition false, line 1961 condition false, line 1968 condition false)
 *           Should return true when all operations succeed
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SetDelegateModeTest001, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    NodeId nodeId = 12345;
    bool isDelegate = true;
    pid_t pid = 1000;
    bool ret = proxy->SetDelegateMode(nodeId, isDelegate, pid);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: SetDelegateModeTest002
 * @tc.desc: Test SetDelegateMode with isDelegate false
 *           Should return true when all operations succeed with false value
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SetDelegateModeTest002, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    NodeId nodeId = 12345;
    bool isDelegate = false;
    pid_t pid = 1000;
    bool ret = proxy->SetDelegateMode(nodeId, isDelegate, pid);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: SetDelegateModeTest003
 * @tc.desc: Test SetDelegateMode with different nodeId values
 *           Should handle various nodeId values correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SetDelegateModeTest003, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    NodeId nodeId = 0;
    bool isDelegate = true;
    pid_t pid = 1000;
    bool ret = proxy->SetDelegateMode(nodeId, isDelegate, pid);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: SetDelegateModeTest004
 * @tc.desc: Test SetDelegateMode with large nodeId value
 *           Should handle large nodeId values correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SetDelegateModeTest004, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    NodeId nodeId = UINT64_MAX;
    bool isDelegate = true;
    pid_t pid = 1000;
    bool ret = proxy->SetDelegateMode(nodeId, isDelegate, pid);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: SetDelegateModeTest005
 * @tc.desc: Test SetDelegateMode with different pid values
 *           Should handle various pid values correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SetDelegateModeTest005, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    NodeId nodeId = 12345;
    bool isDelegate = true;
    pid_t pid = 0;
    bool ret = proxy->SetDelegateMode(nodeId, isDelegate, pid);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: SetDelegateModeTest006
 * @tc.desc: Test SetDelegateMode with negative pid value
 *           Should handle negative pid values correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SetDelegateModeTest006, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    NodeId nodeId = 12345;
    bool isDelegate = true;
    pid_t pid = -1;
    bool ret = proxy->SetDelegateMode(nodeId, isDelegate, pid);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: SetDelegateModeTest007
 * @tc.desc: Test SetDelegateMode called multiple times
 *           Should handle repeated calls correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SetDelegateModeTest007, TestSize.Level1)
{
    ASSERT_NE(proxy, nullptr);
    NodeId nodeId = 12345;
    for (int i = 0; i < 5; i++) {
        bool isDelegate = (i % 2 == 0);
        pid_t pid = 1000 + i;
        bool ret = proxy->SetDelegateMode(nodeId, isDelegate, pid);
        EXPECT_TRUE(ret);
    }
}

/**
* @tc.name: SetDelegateModeTest008
* @tc.desc: Test SetDelegateMode SendRequest error branch with nullptr remote
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSClientToRenderConnectionProxyTest, SetDelegateModeTest008, TestSize.Level1)
{
    auto nullProxy = std::make_shared<RSClientToRenderConnectionProxy>(nullptr);
    ASSERT_NE(nullProxy, nullptr);
    bool ret = nullProxy->SetDelegateMode(12345, true, 1000);
    EXPECT_FALSE(ret);
}

/**
* @tc.name: SetDelegateModeTest009
* @tc.desc: Test SetDelegateMode SendRequest error branch with mock remote returning error
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSClientToRenderConnectionProxyTest, SetDelegateModeTest009, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToRenderConnectionProxy>(mockRemote);
    ASSERT_NE(mockProxy, nullptr);
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _)).WillOnce(Return(1));
    bool ret = mockProxy->SetDelegateMode(12345, true, 1000);
    EXPECT_FALSE(ret);
}

/**
* @tc.name: RegisterSurfaceTransactionListenerTest001
* @tc.desc: Test RegisterSurfaceTransactionListener SendRequest error branch with nullptr remote
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSClientToRenderConnectionProxyTest, RegisterSurfaceTransactionListenerTest001, TestSize.Level1)
{
    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(samgr, nullptr);
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    sptr<RSISurfaceTransactionListener> listener = iface_cast<RSISurfaceTransactionListener>(remoteObject);
    ASSERT_NE(listener, nullptr);
    auto nullProxy = std::make_shared<RSClientToRenderConnectionProxy>(nullptr);
    ASSERT_NE(nullProxy, nullptr);
    bool ret = nullProxy->RegisterSurfaceTransactionListener(listener, 1);
    EXPECT_FALSE(ret);
}

/**
* @tc.name: RegisterSurfaceTransactionListenerTest002
* @tc.desc: Test RegisterSurfaceTransactionListener SendRequest error branch with mock remote returning error
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSClientToRenderConnectionProxyTest, RegisterSurfaceTransactionListenerTest002, TestSize.Level1)
{
    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(samgr, nullptr);
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    sptr<RSISurfaceTransactionListener> listener = iface_cast<RSISurfaceTransactionListener>(remoteObject);
    ASSERT_NE(listener, nullptr);
    sptr<IRemoteObjectMock> mockRemote = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToRenderConnectionProxy>(mockRemote);
    ASSERT_NE(mockProxy, nullptr);
    bool ret = mockProxy->RegisterSurfaceTransactionListener(listener, 1);
    EXPECT_TRUE(ret);
}

/**
* @tc.name: UnRegisterSurfaceTransactionListenerTest001
* @tc.desc: Test UnRegisterSurfaceTransactionListener SendRequest error branch with nullptr remote
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSClientToRenderConnectionProxyTest, UnRegisterSurfaceTransactionListenerTest001, TestSize.Level1)
{
    auto nullProxy = std::make_shared<RSClientToRenderConnectionProxy>(nullptr);
    ASSERT_NE(nullProxy, nullptr);
    bool ret = nullProxy->UnRegisterSurfaceTransactionListener(1);
    EXPECT_FALSE(ret);
}

/**
* @tc.name: UnRegisterSurfaceTransactionListenerTest002
* @tc.desc: Test UnRegisterSurfaceTransactionListener SendRequest error branch with mock remote returning error
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSClientToRenderConnectionProxyTest, UnRegisterSurfaceTransactionListenerTest002, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToRenderConnectionProxy>(mockRemote);
    ASSERT_NE(mockProxy, nullptr);
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _)).WillOnce(Return(1));
    bool ret = mockProxy->UnRegisterSurfaceTransactionListener(1);
    EXPECT_FALSE(ret);
}

/**
* @tc.name: RegisterSurfaceNodeBufferReleaseListenerTest002
* @tc.desc: Test RegisterSurfaceNodeBufferReleaseListener SendRequest error branch with nullptr remote
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSClientToRenderConnectionProxyTest, RegisterSurfaceNodeBufferReleaseListenerTest002, TestSize.Level1)
{
    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(samgr, nullptr);
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    sptr<RSISurfaceNodeBufferReleaseCallback> listener =
        iface_cast<RSISurfaceNodeBufferReleaseCallback>(remoteObject);
    ASSERT_NE(listener, nullptr);
    auto nullProxy = std::make_shared<RSClientToRenderConnectionProxy>(nullptr);
    ASSERT_NE(nullProxy, nullptr);
    bool ret = nullProxy->RegisterSurfaceNodeBufferReleaseListener(listener);
    EXPECT_FALSE(ret);
}

/**
* @tc.name: RegisterSurfaceNodeBufferReleaseListenerTest003
* @tc.desc: Test RegisterSurfaceNodeBufferReleaseListener SendRequest error branch with mock remote
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSClientToRenderConnectionProxyTest, RegisterSurfaceNodeBufferReleaseListenerTest003, TestSize.Level1)
{
    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(samgr, nullptr);
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    sptr<RSISurfaceNodeBufferReleaseCallback> listener =
        iface_cast<RSISurfaceNodeBufferReleaseCallback>(remoteObject);
    ASSERT_NE(listener, nullptr);
    sptr<IRemoteObjectMock> mockRemote = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToRenderConnectionProxy>(mockRemote);
    ASSERT_NE(mockProxy, nullptr);
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _)).WillOnce(Return(1));
    bool ret = mockProxy->RegisterSurfaceNodeBufferReleaseListener(listener);
    EXPECT_FALSE(ret);
}

/**
* @tc.name: UnRegisterSurfaceNodeBufferReleaseListenerTest001
* @tc.desc: Test UnRegisterSurfaceNodeBufferReleaseListener SendRequest error branch with nullptr remote
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSClientToRenderConnectionProxyTest, UnRegisterSurfaceNodeBufferReleaseListenerTest001, TestSize.Level1)
{
    auto nullProxy = std::make_shared<RSClientToRenderConnectionProxy>(nullptr);
    ASSERT_NE(nullProxy, nullptr);
    bool ret = nullProxy->UnRegisterSurfaceNodeBufferReleaseListener();
    EXPECT_FALSE(ret);
}

/**
* @tc.name: UnRegisterSurfaceNodeBufferReleaseListenerTest002
* @tc.desc: Test UnRegisterSurfaceNodeBufferReleaseListener SendRequest error branch with mock remote
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSClientToRenderConnectionProxyTest, UnRegisterSurfaceNodeBufferReleaseListenerTest002, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToRenderConnectionProxy>(mockRemote);
    ASSERT_NE(mockProxy, nullptr);
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _)).WillOnce(Return(1));
    bool ret = mockProxy->UnRegisterSurfaceNodeBufferReleaseListener();
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: SendRequestNullRemote
 * @tc.desc: SendRequest returns NULLPTR_ERROR when the remote object is null.
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SendRequestNullRemote, TestSize.Level1)
{
    auto nullProxy = std::make_shared<RSClientToRenderConnectionProxy>(nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    int32_t ret = nullProxy->SendRequest(0, data, reply, option);
    ASSERT_EQ(ret, static_cast<int32_t>(RSInterfaceErrorCode::NULLPTR_ERROR));
}

/**
 * @tc.name: SendRequestAsyncDirect
 * @tc.desc: Async calls are sent directly on the calling thread and never offloaded.
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SendRequestAsyncDirect, TestSize.Level1)
{
    sptr<IRemoteObjectMock> remoteObject = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToRenderConnectionProxy>(remoteObject);
    auto callerTid = std::this_thread::get_id();
    std::thread::id sendTid;
    EXPECT_CALL(*remoteObject, SendRequest(_, _, _, _))
        .WillOnce([&](uint32_t, MessageParcel&, MessageParcel&, MessageOption&) {
            sendTid = std::this_thread::get_id();
            return NO_ERROR;
        });
    MessageParcel data;
    MessageParcel reply;
    MessageOption option(MessageOption::TF_ASYNC);
    ASSERT_EQ(mockProxy->SendRequest(0, data, reply, option), NO_ERROR);
    ASSERT_EQ(sendTid, callerTid);
}

/**
 * @tc.name: SendRequestSyncWithFdDirect
 * @tc.desc: Sync calls whose input parcel carries fds/binder objects stay on the direct path.
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SendRequestSyncWithFdDirect, TestSize.Level1)
{
    sptr<IRemoteObjectMock> remoteObject = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToRenderConnectionProxy>(remoteObject);
    auto callerTid = std::this_thread::get_id();
    std::thread::id sendTid;
    EXPECT_CALL(*remoteObject, SendRequest(_, _, _, _))
        .WillOnce([&](uint32_t, MessageParcel&, MessageParcel&, MessageOption&) {
            sendTid = std::this_thread::get_id();
            return NO_ERROR;
        });
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    int fd = open("/dev/null", O_RDONLY);
    ASSERT_GE(fd, 0);
    ASSERT_TRUE(data.WriteFileDescriptor(fd));
    close(fd);
    ASSERT_EQ(mockProxy->SendRequest(0, data, reply, option), NO_ERROR);
    ASSERT_EQ(sendTid, callerTid);
}

/**
 * @tc.name: SendRequestReplyNotClonableDirect
 * @tc.desc: Sync calls whose reply may carry objects (e.g. GET_BITMAP) stay on the direct path.
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SendRequestReplyNotClonableDirect, TestSize.Level1)
{
    sptr<IRemoteObjectMock> remoteObject = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToRenderConnectionProxy>(remoteObject);
    auto callerTid = std::this_thread::get_id();
    std::thread::id sendTid;
    EXPECT_CALL(*remoteObject, SendRequest(_, _, _, _))
        .WillOnce([&](uint32_t, MessageParcel&, MessageParcel&, MessageOption&) {
            sendTid = std::this_thread::get_id();
            return NO_ERROR;
        });
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToRenderConnectionInterfaceCode::GET_BITMAP);
    ASSERT_EQ(mockProxy->SendRequest(code, data, reply, option), NO_ERROR);
    ASSERT_EQ(sendTid, callerTid);
}

#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
/**
 * @tc.name: SendRequestTimeoutExemptDirect
 * @tc.desc: Sync calls exempt from timeout protection (e.g. SUBMIT_CANVAS_PRE_ALLOCATED_BUFFER)
 *           stay on the direct path.
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, SendRequestTimeoutExemptDirect, TestSize.Level1)
{
    sptr<IRemoteObjectMock> remoteObject = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToRenderConnectionProxy>(remoteObject);
    auto callerTid = std::this_thread::get_id();
    std::thread::id sendTid;
    EXPECT_CALL(*remoteObject, SendRequest(_, _, _, _))
        .WillOnce([&](uint32_t, MessageParcel&, MessageParcel&, MessageOption&) {
            sendTid = std::this_thread::get_id();
            return NO_ERROR;
        });
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code =
        static_cast<uint32_t>(RSIClientToRenderConnectionInterfaceCode::SUBMIT_CANVAS_PRE_ALLOCATED_BUFFER);
    ASSERT_EQ(mockProxy->SendRequest(code, data, reply, option), NO_ERROR);
    ASSERT_EQ(sendTid, callerTid);
}

/**
 * @tc.name: TransactionDataIndexSeed001
 * @tc.desc: Seed succeeds while the counter still holds the default value, Get returns it
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, TransactionDataIndexSeed001, TestSize.Level1)
{
    sptr<IRemoteObjectMock> remoteObject = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToRenderConnectionProxy>(remoteObject);
    ASSERT_EQ(mockProxy->GetTransactionDataIndex(), 0u);
    constexpr uint32_t seededIndex = 7;
    ASSERT_TRUE(mockProxy->SeedTransactionDataIndex(seededIndex));
    ASSERT_EQ(mockProxy->GetTransactionDataIndex(), seededIndex);
}
 
/**
 * @tc.name: TransactionDataIndexSeed002
 * @tc.desc: Seed fails once the counter has issued indices of its own, value is kept
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, TransactionDataIndexSeed002, TestSize.Level1)
{
    sptr<IRemoteObjectMock> remoteObject = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToRenderConnectionProxy>(remoteObject);
    constexpr uint32_t ownIndex = 3;
    constexpr uint32_t otherIndex = 9;
    ASSERT_TRUE(mockProxy->SeedTransactionDataIndex(ownIndex));
    ASSERT_FALSE(mockProxy->SeedTransactionDataIndex(otherIndex));
    ASSERT_EQ(mockProxy->GetTransactionDataIndex(), ownIndex);
}
#endif

namespace {
// Fields of a CreateDisplayNode request parcel, in wire order after the interface token.
struct DisplayNodeRequestFields {
    uint64_t nodeId = 0;
    uint64_t mirrorNodeId = 0;
    uint64_t screenId = 0;
    uint8_t displayMode = 0;
    uint32_t mirrorSourceRotation = 0;
    float positionZ = 0.f;
    bool isSceneBoard = false;
};

// Reads the fields written by RSClientToRenderConnectionProxy::CreateDisplayNode in wire
// order. ReadInterfaceToken consumes the strictModePolicy + workSource + string16 block
// written by WriteInterfaceToken; reading positionZ followed by isSceneBoard proves the
// new flag is marshalled after positionZ.
bool ParseDisplayNodeRequest(MessageParcel& data, DisplayNodeRequestFields& fields)
{
    if (data.ReadInterfaceToken().empty()) {
        return false;
    }
    return data.ReadUint64(fields.nodeId) && data.ReadUint64(fields.mirrorNodeId) &&
        data.ReadUint64(fields.screenId) && data.ReadUint8(fields.displayMode) &&
        data.ReadUint32(fields.mirrorSourceRotation) && data.ReadFloat(fields.positionZ) &&
        data.ReadBool(fields.isSceneBoard);
}
} // namespace

/**
 * @tc.name: CreateDisplayNodeIsSceneBoard001
 * @tc.desc: SendRequest succeeds and the isSceneBoard=true flag is marshalled after positionZ
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, CreateDisplayNodeIsSceneBoard001, TestSize.Level1)
{
    RSDisplayNodeConfig config;
    constexpr uint64_t testNodeId = 1;
    constexpr uint64_t testScreenId = 2;
    constexpr float testPositionZ = 3.5f;
    config.screenId = testScreenId;
    config.positionZ = testPositionZ;
    bool success = false;
    DisplayNodeRequestFields parsed;
    uint32_t capturedCode = 0;
    sptr<IRemoteObjectMock> mockRemote = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToRenderConnectionProxy>(mockRemote);
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillOnce([&](uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption&) {
            capturedCode = code;
            EXPECT_TRUE(ParseDisplayNodeRequest(data, parsed));
            EXPECT_TRUE(reply.WriteBool(true));
            return NO_ERROR;
        });
    ASSERT_EQ(mockProxy->CreateDisplayNode(config, testNodeId, success, true), ERR_OK);
    ASSERT_TRUE(success);
    constexpr uint32_t expectedCode =
        static_cast<uint32_t>(RSIClientToRenderConnectionInterfaceCode::CREATE_DISPLAY_NODE);
    ASSERT_EQ(capturedCode, expectedCode);
    ASSERT_EQ(parsed.nodeId, testNodeId);
    ASSERT_EQ(parsed.mirrorNodeId, config.mirrorNodeId);
    ASSERT_EQ(parsed.screenId, testScreenId);
    ASSERT_EQ(parsed.displayMode, static_cast<uint8_t>(config.displayMode));
    ASSERT_EQ(parsed.mirrorSourceRotation, config.mirrorSourceRotation);
    ASSERT_FLOAT_EQ(parsed.positionZ, testPositionZ);
    // isSceneBoard is read last, right after positionZ, so a successful sequential parse
    // proves the flag sits after positionZ on the wire and carries the requested value.
    ASSERT_TRUE(parsed.isSceneBoard);
}

/**
 * @tc.name: CreateDisplayNodeIsSceneBoard002
 * @tc.desc: Default isSceneBoard argument is marshalled as false after positionZ
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, CreateDisplayNodeIsSceneBoard002, TestSize.Level1)
{
    RSDisplayNodeConfig config;
    constexpr uint64_t testNodeId = 1;
    constexpr float testPositionZ = 1.5f;
    config.positionZ = testPositionZ;
    bool success = false;
    DisplayNodeRequestFields parsed;
    sptr<IRemoteObjectMock> mockRemote = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToRenderConnectionProxy>(mockRemote);
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillOnce([&](uint32_t, MessageParcel& data, MessageParcel& reply, MessageOption&) {
            EXPECT_TRUE(ParseDisplayNodeRequest(data, parsed));
            EXPECT_TRUE(reply.WriteBool(true));
            return NO_ERROR;
        });
    // Omit isSceneBoard to exercise the default false value declared in the proxy header.
    ASSERT_EQ(mockProxy->CreateDisplayNode(config, testNodeId, success), ERR_OK);
    ASSERT_TRUE(success);
    ASSERT_FLOAT_EQ(parsed.positionZ, testPositionZ);
    ASSERT_FALSE(parsed.isSceneBoard);
}

/**
 * @tc.name: CreateNodeAndSurfaceEmptyReply001
 * @tc.desc: SendRequest succeeds with an empty reply, ReadRemoteObject yields null and
 *           CreateNodeAndSurface returns ERR_INVALID_VALUE
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToRenderConnectionProxyTest, CreateNodeAndSurfaceEmptyReply001, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig config;
    sptr<Surface> surface = nullptr;
    uint32_t capturedCode = 0;
    sptr<IRemoteObjectMock> mockRemote = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToRenderConnectionProxy>(mockRemote);
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillOnce([&](uint32_t code, MessageParcel&, MessageParcel&, MessageOption&) {
            capturedCode = code;
            return NO_ERROR;
        });
    ASSERT_EQ(mockProxy->CreateNodeAndSurface(config, surface, false, true), ERR_INVALID_VALUE);
    constexpr uint32_t expectedCode =
        static_cast<uint32_t>(RSIClientToRenderConnectionInterfaceCode::CREATE_NODE_AND_SURFACE);
    ASSERT_EQ(capturedCode, expectedCode);
    ASSERT_TRUE(surface == nullptr);
}
} // namespace Rosen
} // namespace OHOS
