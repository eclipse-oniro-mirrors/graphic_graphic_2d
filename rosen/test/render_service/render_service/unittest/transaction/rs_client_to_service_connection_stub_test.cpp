/*
 * Copyright (c) 2022-2025 Huawei Device Co., Ltd.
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
#include "common/rs_background_thread.h"
#include <atomic>
#include <chrono>
#include <fcntl.h>
#include <future>
#include <iremote_stub.h>
#include <iservice_registry.h>
#include <message_option.h>
#include <message_parcel.h>
#include <parameters.h>
#include "binder_invoker.h"
#include "buffer_utils.h"
#include <system_ability_definition.h>

#include "gtest/gtest.h"
#include "accesstoken_kit.h"
#include "nativetoken_kit.h"
#include "token_setproc.h"
#include "limit_number.h"
#include "mock/mock_accesstoken_kit.h"
#include "mock_hdi_device.h"
#include "sandbox_utils.h"
#include "common/rs_special_layer_manager.h"
#include "ipc_callbacks/rs_frame_rate_linker_expected_fps_update_callback_stub.h"
#include "ipc_callbacks/rs_occlusion_change_callback_stub.h"
#include "ipc_callbacks/rs_iframe_rate_linker_expected_fps_update_callback_ipc_interface_code.h"
#include "ipc_callbacks/rs_iframe_rate_linker_expected_fps_update_callback.h"
#include "ipc_callbacks/rs_surface_occlusion_change_callback_stub.h"
#include "ipc_callbacks/rs_iexposed_event_callback.h"
#include "ipc_callbacks/rs_exposed_event_callback_stub.h"
#include "ipc_callbacks/screen_change_callback_stub.h"
#include "ipc_callbacks/brightness_info_change_callback_stub.h"
#include "ipc_callbacks/screen_supported_hdr_formats_callback.h"
#include "ipc_callbacks/screen_switching_notify_callback_stub.h"
#include "ipc_skeleton.h"
#include "ipc_thread_skeleton.h"
#include "pipeline/render_thread/rs_composer_adapter.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "transaction/rs_client_to_render_connection.h"
#include "render_server/transaction/rs_client_to_service_connection.h"
#include "pipeline/render_thread/rs_render_engine.h"
#include "pipeline/rs_logical_display_render_node.h"
#include "pipeline/rs_render_node_gc.h"
#include "pipeline/rs_screen_render_node.h"
#include "pipeline/rs_uni_render_judgement.h"
#include "pipeline/rs_surface_buffer_callback_manager.h"
#include "ipc_callbacks/rs_transaction_data_callback_stub.h"
#include "platform/ohos/transaction/zidl/rs_irender_service.h"
#include "screen_manager/screen_types.h"
#include "screen_manager/touch_screen.h"
#include "transaction/zidl/rs_client_to_render_connection_stub.h"
#include "render_server/transaction/zidl/rs_client_to_service_connection_stub.h"
#include "screen_manager/rs_screen.h"
#include "screen_manager/rs_virtual_screen_option.h"
#include "multiscreen_param.h"
#include "feature/capture/rs_capture_pixelmap_manager.h"
#include "feature/color_picker/rs_color_picker_thread.h"
#include "render/rs_typeface_cache.h"
#include "render_process/transaction/rs_service_to_render_connection.h"
#include "render_server/transaction/rs_render_to_service_connection.h"
#include "vsync_iconnection_token.h"
#include "render_service/composer/composer_client/connection/rs_composer_to_render_connection.h"
#include "transaction/rs_connect_to_render_process.h"
#include "gfx/fps_info/rs_surface_fps_manager.h"
#include "ipc_callbacks/surface_capture_callback_stub.h"
#include "rs_profiler.h"
#include "transaction/rs_hrp_service.h"
#ifdef RS_ENABLE_VK
#include "vulkan_context/rs_vulkan_context.h"
#endif
#include <system_ability_definition.h>
#include <iservice_registry.h>
#include "file_ex.h"
#include "common/rs_live_direct_def.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::Security::AccessToken;

namespace {
constexpr const int DEFAULT_WIDTH = 2160;
constexpr const int DEFAULT_HEIGHT = 1080;
constexpr const int INVALID_PIDLIST_SIZE = 200;
constexpr const int WAIT_HANDLER_TIME = 1; // 1s
constexpr const int WAIT_HANDLER_TIME_COUNT = 5;
constexpr const size_t PARCEL_MAX_CAPACITY = 2000 * 1024;
};

namespace OHOS::Rosen {
namespace {
class MockRSBrightnessInfoChangeCallback : public IRemoteProxy<RSIBrightnessInfoChangeCallback> {
public:
    explicit MockRSBrightnessInfoChangeCallback() : IRemoteProxy<RSIBrightnessInfoChangeCallback>(nullptr) {};
    virtual ~MockRSBrightnessInfoChangeCallback() noexcept = default;

    void OnBrightnessInfoChange(ScreenId screenId, const BrightnessInfo& brightnessInfo) override {}
};

class MockRSScreenSupportedHdrFormatsCallback : public IRemoteProxy<RSIScreenSupportedHdrFormatsCallback> {
public:
    explicit MockRSScreenSupportedHdrFormatsCallback() : IRemoteProxy<RSIScreenSupportedHdrFormatsCallback>(nullptr) {};
    virtual ~MockRSScreenSupportedHdrFormatsCallback() noexcept = default;

    void OnScreenSupportedHDRFormatsUpdate(ScreenId id, std::vector<ScreenHDRFormat>& hdrFormats) override {}
};


class RSSingleRenderProcessManagerMock : public RSRenderProcessManager {
public:
    RSSingleRenderProcessManagerMock(RSRenderService& renderService) : RSRenderProcessManager(renderService)
    {
        // step1: Create renderPipeline and Following Connections
        auto renderServiceAgent = sptr<RSRenderServiceAgent>::MakeSptr(renderService);
        auto renderProcessManagerAgent =
            sptr<RSRenderProcessManagerAgent>::MakeSptr(renderService.renderProcessManager_);
        auto screenManagerAgent = sptr<RSScreenManagerAgent>::MakeSptr(renderService.screenManager_);
        renderToServiceConnection_ = sptr<RSRenderToServiceConnection>::MakeSptr(renderServiceAgent,
            renderProcessManagerAgent, screenManagerAgent);
        renderService.renderPipeline_ = std::make_shared<RSRenderPipeline>();

        auto mainThread = RSMainThread::Instance();
        mainThread->RegisterScreenSwitchFinishCallback(renderToServiceConnection_);
        renderService.renderPipeline_->mainThread_ = mainThread;
        renderService.renderPipeline_->mainThread_->handler_ = renderService.handler_;

        renderService.renderPipeline_->uniRenderThread_ = &(RSUniRenderThread::Instance());
        auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
        renderService.renderPipeline_->uniRenderThread_->runner_ = runner;
        renderService.renderPipeline_->uniRenderThread_->handler_ =
            std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
        renderService.renderPipeline_->uniRenderThread_->runner_->Run();

        auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(renderService.renderPipeline_);
        serviceToRenderConnection_ = sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
        composerToRenderConnection_ = sptr<RSComposerToRenderConnection>::MakeSptr();

        renderService.renderPipeline_->uniRenderThread_->uniRenderEngine_ = std::make_shared<RSRenderEngine>();
        renderService.renderPipeline_->uniRenderThread_->uniRenderEngine_->renderContext_ = RenderContext::Create();
        // step2:
        connectToRenderConnection_ = sptr<RSConnectToRenderProcess>::MakeSptr(renderPipelineAgent);
    };

    ~RSSingleRenderProcessManagerMock() noexcept override = default;

    sptr<IRemoteObject> OnScreenConnected(ScreenId screenId,
        const std::shared_ptr<HdiOutput>& output, const sptr<RSScreenProperty>& property)
    {
        auto composerConn = renderService_.rsRenderComposerManager_->GetRSComposerConnection(property->GetScreenId());
        renderService_.renderPipeline_->OnScreenConnected(property, composerConn, composerToRenderConnection_, output);
        return connectToRenderConnection_->AsObject();
    }

    void OnScreenDisconnected(ScreenId id)
    {
        renderService_.renderPipeline_->OnScreenDisconnected(id);
    }

    void OnScreenPropertyChanged(
        ScreenId id, ScreenPropertyType type, const sptr<ScreenPropertyBase>& property)
    {
        renderService_.renderPipeline_->OnScreenPropertyChanged(id, type, property);
    }
    
    void OnScreenRefresh(ScreenId id)
    {
        renderService_.renderPipeline_->OnScreenRefresh(id);
    }

    void OnVirtualScreenConnected(ScreenId id, ScreenId associatedScreenId,
        const sptr<RSScreenProperty>& property)
    {
        renderService_.renderPipeline_->OnScreenConnected(property, nullptr, nullptr, nullptr);
    }

    void OnVirtualScreenDisconnected(ScreenId id)
    {
        renderService_.renderPipeline_->OnScreenDisconnected(id);
    }

    sptr<RSIServiceToRenderConnection> GetServiceToRenderConn(ScreenId screenId) const override 
    {
        return serviceToRenderConnection_;
    }

    std::vector<sptr<RSIServiceToRenderConnection>> GetServiceToRenderConns() const override 
    {
        return { serviceToRenderConnection_ };
    }

    sptr<RSIServiceToRenderConnection> GetServiceToRenderConnByPid(pid_t pid) const override
    {
        return serviceToRenderConnection_;
    }

    sptr<RSIConnectToRenderProcess> GetConnectToRenderConnection(ScreenId screenId) const override
    {
        return connectToRenderConnection_;
    }
    sptr<IRemoteObject> CreateRenderToServiceConnection(pid_t callingPid) override { return nullptr; }
    int32_t SendTransfer(const std::shared_ptr<RSIpcTransferBase>& transfer) override { return RS_CONNECTION_ERROR; }
    sptr<RSIServiceToRenderConnection> serviceToRenderConnection_ = nullptr;
    sptr<IRSComposerToRenderConnection> composerToRenderConnection_ = nullptr;
    sptr<RSIRenderToServiceConnection> renderToServiceConnection_ = nullptr;
    sptr<RSIConnectToRenderProcess> connectToRenderConnection_ = nullptr;
};


class MockNativeToken {
public:
    explicit MockNativeToken(const std::string& process);
    ~MockNativeToken()
    {
        SetSelfTokenID(selfToken_);
    }
private:
    uint64_t selfToken_;
    AccessTokenID GetNativeTokenIdFromProcess(const std::string& process);
};

MockNativeToken::MockNativeToken(const std::string& process)
{
    selfToken_ = GetSelfTokenID();
    uint32_t targetTokenId = GetNativeTokenIdFromProcess(process);
    SetSelfTokenID(targetTokenId);
}

AccessTokenID MockNativeToken::GetNativeTokenIdFromProcess(const std::string &process)
{
    std::string dumpInfo;
    AtmToolsParamInfo info;
    info.processName = process;
    AccessTokenKit::DumpTokenInfo(info, dumpInfo);
    size_t pos = dumpInfo.find("\"tokenID\": ");
    if (pos == std::string::npos) {
        return 0;
    }
    pos += std::string("\"tokenID\": ").length();
    std::string numStr;
    while (pos < dumpInfo.length() && std::isdigit(dumpInfo[pos])) {
        numStr += dumpInfo[pos];
        ++pos;
    }

    std::istringstream iss(numStr);
    AccessTokenID tokenID;
    iss >> tokenID;
    return tokenID;
}
} // namespace
class RSClientToServiceConnectionStubTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    void CreateComposerAdapterWithScreenInfo(uint32_t width = 2560, uint32_t height = 1080,
        ScreenColorGamut colorGamut = ScreenColorGamut::COLOR_GAMUT_SRGB,
        ScreenState state = ScreenState::UNKNOWN,
        ScreenRotation rotation = ScreenRotation::ROTATION_0);
    int OnRemoteRequestTestGetRefreshInfoToSP(uint32_t code);
    static void WaitHandlerTask();
    static inline Mock::HdiDeviceMock* hdiDeviceMock_;
    static inline std::unique_ptr<RSComposerAdapter> composerAdapter_;
    static inline sptr<RSScreenManager> screenManager_;
    static inline std::shared_ptr<HdiOutput> hdiOutput_;
    float mirrorAdaptiveCoefficient = 1.0f;
    static uint32_t screenId_;
    static std::shared_ptr<RSSurfaceRenderNode> surfaceNode_;
private:
    int OnRemoteRequestTest(uint32_t code);
    static inline sptr<RSIConnectionToken> token_;
    static inline sptr<RSClientToServiceConnection> connectionStub_;
    static inline sptr<RSRenderServiceAgent> renderServiceAgent_;
    static inline sptr<RSRenderProcessManagerAgent> renderProcessManagerAgent_;
    static inline RSRenderService renderService_;
    static inline sptr<RSScreenManagerAgent> screenManagerAgent_;
    static inline sptr<VSyncDistributor> appVSyncDistributor_;
};

uint32_t RSClientToServiceConnectionStubTest::screenId_ = 0;
std::shared_ptr<RSSurfaceRenderNode> RSClientToServiceConnectionStubTest::surfaceNode_ =
    std::shared_ptr<RSSurfaceRenderNode>(new RSSurfaceRenderNode(10003, std::make_shared<RSContext>(), true),
    RSRenderNodeGC::NodeDestructor);

void RSClientToServiceConnectionStubTest::SetUpTestCase()
{
#ifdef RS_PROFILER_ENABLED
    RSProfiler::SetHrpServiceEnabled(true);
#endif
    hdiOutput_ = HdiOutput::CreateHdiOutput(screenId_);
    auto rsScreen = std::make_shared<RSScreen>(screenId_);
    screenManager_ = sptr<RSScreenManager>::MakeSptr();;
    screenManager_->MockHdiScreenConnected(rsScreen);
    hdiDeviceMock_ = Mock::HdiDeviceMock::GetInstance();
    EXPECT_CALL(*hdiDeviceMock_, RegHotPlugCallback(_, _)).WillRepeatedly(testing::Return(0));
    EXPECT_CALL(*hdiDeviceMock_, RegHwcDeadCallback(_, _)).WillRepeatedly(testing::Return(false));
    EXPECT_CALL(*hdiDeviceMock_, RegRefreshCallback(_, _)).WillRepeatedly(testing::Return(0));

    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    renderService_.handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    if (auto mgr = HgmCore::Instance().GetFrameRateMgr()) {
        auto func = [](bool forceUpdate, ScreenId activeScreenId) {};
        auto rsDistributor = sptr<VSyncDistributor>::MakeSptr(nullptr, "rs");
        auto appDistributor = sptr<VSyncDistributor>::MakeSptr(nullptr, "app");
        auto runner2 = OHOS::AppExecFwk::EventRunner::Create(true);
        auto handler = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner2);
        renderService_.hgmContext_ = std::make_shared<HgmContext>(handler, mgr, func, appDistributor, rsDistributor);
    }
    runner->Run();
    renderService_.renderProcessManager_ = sptr<RSSingleRenderProcessManagerMock>::MakeSptr(renderService_);

    renderServiceAgent_ = sptr<RSRenderServiceAgent>::MakeSptr(renderService_);
    renderProcessManagerAgent_ = sptr<RSRenderProcessManagerAgent>::MakeSptr(renderService_.renderProcessManager_);
    screenManagerAgent_ = sptr<RSScreenManagerAgent>::MakeSptr(screenManager_);

    renderService_.vsyncManager_ = sptr<RSVsyncManager>::MakeSptr();
    renderService_.vsyncManager_->init(screenManager_);
    renderService_.rsRenderComposerManager_ = std::make_shared<RSRenderComposerManager>(renderService_.handler_);
    token_ = sptr<OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>>::MakeSptr();
    connectionStub_ =
        sptr<RSClientToServiceConnection>::MakeSptr(0, renderServiceAgent_,
            renderProcessManagerAgent_, screenManagerAgent_, token_->AsObject(),
            renderService_.vsyncManager_->GetVsyncManagerAgent());
}

void RSClientToServiceConnectionStubTest::TearDownTestCase()
{
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    auto renderServiceAgent = connection->renderServiceAgent_;
    connection->renderServiceAgent_ = nullptr;
    connection->CleanAll(true);
    connection->renderServiceAgent_ = renderServiceAgent;
    auto hgmContext = connection->hgmContext_;
    if (connection->hgmContext_) {
        connection->hgmContext_ = nullptr;
    }
    connection->CleanAll(true);

    std::this_thread::sleep_for(std::chrono::milliseconds(110));
    RSBackgroundThread::Instance().gpuContext_ = nullptr;
    RSBackgroundThread::Instance().renderContext_ = nullptr;
    RSBackgroundThread::Instance().runner_->Stop();
    RSBackgroundThread::Instance().runner_ = nullptr;
    RSBackgroundThread::Instance().handler_ = nullptr;

    RSColorPickerThread::Instance().gpuContext_ = nullptr;
    RSColorPickerThread::Instance().renderContext_ = nullptr;
    RSColorPickerThread::Instance().runner_->Stop();
    RSColorPickerThread::Instance().runner_ = nullptr;
    RSColorPickerThread::Instance().handler_ = nullptr;

    WaitHandlerTask();
    renderService_.handler_->eventRunner_->Stop();
    renderService_.renderPipeline_->mainThread_->handler_->eventRunner_->Stop();
    renderService_.renderPipeline_->uniRenderThread_->runner_->Stop();

    renderService_.renderPipeline_->mainThread_->handler_ = nullptr;
    renderService_.renderPipeline_->mainThread_->receiver_ = nullptr;
    if (renderService_.renderPipeline_->mainThread_->renderEngine_) {
        auto* engine = renderService_.renderPipeline_->mainThread_->renderEngine_.get();
        if (engine->renderContext_) {
            engine->renderContext_->drGPUContext_ = nullptr;
        }
        if (engine->protectedRenderContext_) {
            engine->protectedRenderContext_->drGPUContext_ = nullptr;
        }
        engine->skContext_ = nullptr;
        engine->renderContext_ = nullptr;
        engine->protectedRenderContext_ = nullptr;
        engine->imageManager_ = nullptr;
        engine->gpuCacheManager_ = nullptr;
#ifdef USE_VIDEO_PROCESSING_ENGINE
        engine->colorSpaceConverterDisplay_ = nullptr;
#endif
    }
    renderService_.renderPipeline_->mainThread_->renderEngine_ = nullptr;

    renderService_.renderPipeline_->uniRenderThread_->handler_ = nullptr;
    renderService_.renderPipeline_->uniRenderThread_->runner_ = nullptr;
    if (renderService_.renderPipeline_->uniRenderThread_->uniRenderEngine_) {
        auto* engine = renderService_.renderPipeline_->uniRenderThread_->uniRenderEngine_.get();
        if (engine->renderContext_) {
            engine->renderContext_->drGPUContext_ = nullptr;
        }
        if (engine->protectedRenderContext_) {
            engine->protectedRenderContext_->drGPUContext_ = nullptr;
        }
        engine->skContext_ = nullptr;
        engine->renderContext_ = nullptr;
        engine->protectedRenderContext_ = nullptr;
        engine->imageManager_ = nullptr;
        engine->gpuCacheManager_ = nullptr;
#ifdef USE_VIDEO_PROCESSING_ENGINE
        engine->colorSpaceConverterDisplay_ = nullptr;
#endif
    }
    renderService_.renderPipeline_->uniRenderThread_->uniRenderEngine_ = nullptr;
    renderService_.renderPipeline_->uniRenderThread_ = nullptr;
    renderService_.rsRenderComposerManager_ = nullptr;
    renderService_.renderPipeline_ = nullptr;
    renderService_.vsyncManager_ = nullptr;
    renderService_.renderProcessManager_ = nullptr;
    renderService_.hgmContext_ = nullptr;
    hdiOutput_ = nullptr;
    composerAdapter_ = nullptr;
    screenManagerAgent_ = nullptr;
    screenManager_ = nullptr;
    hdiDeviceMock_ = nullptr;
    token_ = nullptr;
    connectionStub_ = nullptr;
}

void RSClientToServiceConnectionStubTest::SetUp()
{
    CreateComposerAdapterWithScreenInfo(DEFAULT_WIDTH, DEFAULT_HEIGHT,
        ScreenColorGamut::COLOR_GAMUT_SRGB, ScreenState::UNKNOWN, ScreenRotation::ROTATION_0);
}
void RSClientToServiceConnectionStubTest::TearDown() {}

void RSClientToServiceConnectionStubTest::WaitHandlerTask()
{
    auto count = 0;
    auto isMainThreadRunning = !renderService_.renderPipeline_->mainThread_->handler_->IsIdle();
    auto isUniRenderThreadRunning = !renderService_.renderPipeline_->uniRenderThread_->handler_->IsIdle();
    while (count < WAIT_HANDLER_TIME_COUNT && (isMainThreadRunning || isUniRenderThreadRunning)) {
        std::this_thread::sleep_for(std::chrono::seconds(WAIT_HANDLER_TIME));
        count++;
    }
    if (count >= WAIT_HANDLER_TIME_COUNT) {
        renderService_.renderPipeline_->mainThread_->handler_->RemoveAllEvents();
        renderService_.renderPipeline_->uniRenderThread_->handler_->RemoveAllEvents();
    }   
}

int RSClientToServiceConnectionStubTest::OnRemoteRequestTest(uint32_t code)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    return connectionStub_->OnRemoteRequest(code, data, reply, option);
}

int RSClientToServiceConnectionStubTest::OnRemoteRequestTestGetRefreshInfoToSP(uint32_t code)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(1);
    return connectionStub_->OnRemoteRequest(code, data, reply, option);
}

class RSScreenChangeCallbackStubMock : public RSScreenChangeCallbackStub {
public:
    RSScreenChangeCallbackStubMock() = default;
    virtual ~RSScreenChangeCallbackStubMock() = default;
    void OnScreenChanged(ScreenId id, ScreenEvent event,
        ScreenChangeReason reason, sptr<IRemoteObject> obj = nullptr) override {};
};

class RSIOcclusionChangeCallbackMock : public RSOcclusionChangeCallbackStub {
public:
    RSIOcclusionChangeCallbackMock() = default;
    virtual ~RSIOcclusionChangeCallbackMock() = default;
    void OnOcclusionVisibleChanged(std::shared_ptr<RSOcclusionData> occlusionData) override {};
};
 
class RSSurfaceOcclusionChangeCallbackStubMock : public RSSurfaceOcclusionChangeCallbackStub {
public:
    RSSurfaceOcclusionChangeCallbackStubMock() = default;
    virtual ~RSSurfaceOcclusionChangeCallbackStubMock() = default;
    void OnSurfaceOcclusionVisibleChanged(float visibleAreaRatio) override {};
};

class RSScreenSwitchingNotifyCallbackStubMock : public RSScreenSwitchingNotifyCallbackStub {
public:
    RSScreenSwitchingNotifyCallbackStubMock() = default;
    virtual ~RSScreenSwitchingNotifyCallbackStubMock() = default;
    void OnScreenSwitchingNotify(bool status) override {};
};

class RSExposedEventCallbackStubMock : public RSExposedEventCallbackStub {
public:
    RSExposedEventCallbackStubMock() = default;
    virtual ~RSExposedEventCallbackStubMock() = default;
    void OnDisplayEvent(const std::shared_ptr<RSExposedEventDataBase> data) override {};
};

class RSFrameRateLinkerExpectedFpsUpdateCallbackStubMock : public RSFrameRateLinkerExpectedFpsUpdateCallbackStub {
public:
    RSFrameRateLinkerExpectedFpsUpdateCallbackStubMock() = default;
    virtual ~RSFrameRateLinkerExpectedFpsUpdateCallbackStubMock() = default;
    void OnFrameRateLinkerExpectedFpsUpdate(pid_t dstPid,
        const std::string& xcomponentId, int32_t expectedFps) override {};
};

void RSClientToServiceConnectionStubTest::CreateComposerAdapterWithScreenInfo(uint32_t width, uint32_t height,
    ScreenColorGamut colorGamut, ScreenState state, ScreenRotation rotation)
{
    ScreenInfo info;
    info.phyWidth = width;
    info.phyHeight = height;
    info.colorGamut = colorGamut;
    info.width = width;
    info.height = height;
    info.state = state;
    info.rotation = rotation;
    composerAdapter_ = std::make_unique<RSComposerAdapter>();
    composerAdapter_->Init(info, mirrorAdaptiveCoefficient, nullptr, nullptr);
    composerAdapter_->SetHdiBackendDevice(hdiDeviceMock_);

    sptr<RSClientToServiceConnection>::MakeSptr(
        0, nullptr, nullptr, nullptr, nullptr, renderService_.vsyncManager_->GetVsyncManagerAgent());
}

static void SetLeftSize(Parcel& parcel, uint32_t leftSize)
{
    parcel.SetMaxCapacity(PARCEL_MAX_CAPACITY);
    size_t useSize = PARCEL_MAX_CAPACITY - leftSize;
    size_t writeInt32Count = useSize / 4;
    size_t writeBoolCount = useSize % 4;

    for (size_t i = 0; i < writeInt32Count; i++) {
        parcel.WriteInt32(0);
    }

    for (size_t j = 0; j < writeBoolCount; j++) {
        parcel.WriteBoolUnaligned(false);
    }
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub002
 * @tc.desc: Test screen related transaction, with non empty data.
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub002, TestSize.Level1)
{
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_DEFAULT_SCREEN_ID)), ERR_NONE);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_ACTIVE_SCREEN_ID)), ERR_NONE);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_ALL_SCREEN_IDS)), ERR_NONE);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_CHANGE_CALLBACK)), ERR_NULL_OBJECT);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_SWITCHING_NOTIFY_CALLBACK)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_ACTIVE_MODE)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_REFRESH_RATE)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_CURRENT_REFRESH_RATE)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_REFRESH_RATES)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_POWER_STATUS)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_BACK_LIGHT)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_ACTIVE_MODE)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_CORRECTION)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_POST_PROCESSING_SHADER)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_TYPE)), ERR_INVALID_DATA);
}

/**
 * @tc.name: OnRemoteRequest_GetVirtualScreenHDRMode_Test001
 * @tc.desc: Test GET_VIRTUAL_SCREEN_HDR_MODE with an existing physical screen
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_GetVirtualScreenHDRMode_Test001, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_VIRTUAL_SCREEN_HDR_MODE);
    MessageOption option;

    // physical screen: GetVirtualScreenHDRMode is rejected with SCREEN_TYPE_ERROR, the result is
    // written and ret is ERR_UNKNOWN_REASON
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(screenId_);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_UNKNOWN_REASON);
    int32_t result = StatusCode::SUCCESS;
    ASSERT_TRUE(reply.ReadInt32(result));
    ASSERT_EQ(result, StatusCode::SCREEN_TYPE_ERROR);
}

/**
 * @tc.name: OnRemoteRequest_GetVirtualScreenHDRMode_Test002
 * @tc.desc: Test GET_VIRTUAL_SCREEN_HDR_MODE with a nonexistent screen
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_GetVirtualScreenHDRMode_Test002, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_VIRTUAL_SCREEN_HDR_MODE);
    MessageOption option;

    // screen not found: result is written and ret is ERR_UNKNOWN_REASON
    MessageParcel dataNotFound;
    MessageParcel replyNotFound;
    dataNotFound.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    dataNotFound.WriteUint64(INVALID_SCREEN_ID);
    ASSERT_EQ(ERR_UNKNOWN_REASON, connectionStub_->OnRemoteRequest(code, dataNotFound, replyNotFound, option));
}

/**
 * @tc.name: OnRemoteRequest_GetVirtualScreenHDRMode_Test003
 * @tc.desc: Test GET_VIRTUAL_SCREEN_HDR_MODE when writing the result to the reply fails
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_GetVirtualScreenHDRMode_Test003, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_VIRTUAL_SCREEN_HDR_MODE);
    MessageOption option;

    // reply write failed
    MessageParcel dataWriteFail;
    MessageParcel replyWriteFail;
    replyWriteFail.writable_ = false;
    replyWriteFail.data_ = nullptr;
    dataWriteFail.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    dataWriteFail.WriteUint64(screenId_);
    ASSERT_EQ(ERR_INVALID_REPLY, connectionStub_->OnRemoteRequest(code, dataWriteFail, replyWriteFail, option));
}

/**
 * @tc.name: OnRemoteRequest_GetVirtualScreenHDRMode_Test004
 * @tc.desc: Test GET_VIRTUAL_SCREEN_HDR_MODE when the reply has room for the result but not the mode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_GetVirtualScreenHDRMode_Test004, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_VIRTUAL_SCREEN_HDR_MODE);
    MessageOption option;

    // reply has room for the result but not for mode: fill the parcel leaving exactly 4 bytes
    // (WriteUint32 writes 4 bytes). A virtual screen is required here: a physical screen is
    // rejected with SCREEN_TYPE_ERROR before the mode is written.
    constexpr size_t PARCEL_CAPACITY = 200 * 1024; // 200K, minimum capacity accepted by SetMaxCapacity
    std::vector<uint8_t> fillBuffer(PARCEL_CAPACITY - 4, 0xFF);
    MessageParcel dataWriteModeFail;
    MessageParcel replyWriteModeFail;
    replyWriteModeFail.SetMaxCapacity(PARCEL_CAPACITY);
    ASSERT_TRUE(replyWriteModeFail.WriteBuffer(fillBuffer.data(), fillBuffer.size()));
    dataWriteModeFail.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    constexpr ScreenId virtualScreenId = 0xFFFFFFFF;
    VirtualScreenConfigs configs;
    configs.id = virtualScreenId;
    configs.name = "hdr_mode_ut";
    configs.width = 0;
    configs.height = 0;
    configs.associatedScreenId = INVALID_SCREEN_ID;
    auto virtualScreen = std::make_shared<RSScreen>(configs);
    ASSERT_NE(virtualScreen, nullptr);
    ASSERT_TRUE(virtualScreen->IsVirtual());
    screenManager_->MockHdiScreenConnected(virtualScreen);
    screenManagerAgent_->screenManager_ = screenManager_;
    static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr())->screenManagerAgent_ = screenManagerAgent_;
    dataWriteModeFail.WriteUint64(virtualScreenId);
    int res = connectionStub_->OnRemoteRequest(code, dataWriteModeFail, replyWriteModeFail, option);
    ASSERT_EQ(res, ERR_INVALID_REPLY);
    screenManager_->screens_.erase(virtualScreenId);
}

/**
 * @tc.name: OnRemoteRequest_SetVirtualScreenHDRMode_Test001
 * @tc.desc: Test SET_VIRTUAL_SCREEN_HDR_MODE with valid parcel, invalid mode and failed reply
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_SetVirtualScreenHDRMode_Test001, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_HDR_MODE);
    MessageOption option;

    // id is read but mode is missing
    MessageParcel dataNoMode;
    MessageParcel replyNoMode;
    dataNoMode.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    dataNoMode.WriteUint64(screenId_);
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, dataNoMode, replyNoMode, option));

    // mode is out of range: rejected before reaching the screen
    MessageParcel dataInvalidMode;
    MessageParcel replyInvalidMode;
    dataInvalidMode.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    dataInvalidMode.WriteUint64(screenId_);
    dataInvalidMode.WriteUint32(static_cast<uint32_t>(HDRMode::HDR_MODE_BUTT));
    ASSERT_EQ(ERR_INVALID_DATA,
        connectionStub_->OnRemoteRequest(code, dataInvalidMode, replyInvalidMode, option));

    // physical screen: not a virtual screen, result is SCREEN_TYPE_ERROR
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(screenId_);
    data.WriteUint32(static_cast<uint32_t>(HDRMode::HDR_DYNAMIC));
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
    int32_t result = StatusCode::SUCCESS;
    ASSERT_TRUE(reply.ReadInt32(result));
    ASSERT_EQ(result, StatusCode::SCREEN_TYPE_ERROR);

    // reply write failed
    MessageParcel dataWriteFail;
    MessageParcel replyWriteFail;
    replyWriteFail.writable_ = false;
    replyWriteFail.data_ = nullptr;
    dataWriteFail.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    dataWriteFail.WriteUint64(screenId_);
    dataWriteFail.WriteUint32(static_cast<uint32_t>(HDRMode::HDR_DYNAMIC));
    res = connectionStub_->OnRemoteRequest(code, dataWriteFail, replyWriteFail, option);
    ASSERT_EQ(res, ERR_INVALID_REPLY);
}

/**
 * @tc.name: VirtualScreenHDRModeNullAgentTest001
 * @tc.desc: Test SetVirtualScreenHDRMode and GetVirtualScreenHDRMode of RSClientToServiceConnection
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, VirtualScreenHDRModeNullAgentTest001, TestSize.Level1)
{
    auto connection = sptr<RSClientToServiceConnection>::MakeSptr(0, renderServiceAgent_,
        renderProcessManagerAgent_, screenManagerAgent_, nullptr,
        renderService_.vsyncManager_->GetVsyncManagerAgent());
    ASSERT_NE(connection, nullptr);

    HDRMode mode = HDRMode::HDR_DYNAMIC;
    // screenManagerAgent_ is nullptr: both return SCREEN_NOT_FOUND
    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    ASSERT_EQ(connection->SetVirtualScreenHDRMode(INVALID_SCREEN_ID, mode), StatusCode::SCREEN_NOT_FOUND);
    ASSERT_EQ(connection->GetVirtualScreenHDRMode(INVALID_SCREEN_ID, mode), StatusCode::SCREEN_NOT_FOUND);
    // forwarding to the agent: no screen for INVALID_SCREEN_ID
    connection->screenManagerAgent_ = screenManagerAgent;
    ASSERT_EQ(connection->SetVirtualScreenHDRMode(INVALID_SCREEN_ID, mode), StatusCode::SCREEN_NOT_FOUND);
    ASSERT_EQ(connection->GetVirtualScreenHDRMode(INVALID_SCREEN_ID, mode), StatusCode::SCREEN_NOT_FOUND);
}
 /**
 * @tc.name: SetPostProcessingShader_001
 * @tc.desc: Test SET_POST_PROCESSING_SHADER interface code with valid parcel
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetPostProcessingShader_001, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::SET_POST_PROCESSING_SHADER);
    MessageOption option;

    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(1);
    data.WriteUInt8Vector({ 1, 2, 3 });
    MessageParcel reply;
    EXPECT_EQ(connectionStub_->OnRemoteRequest(code, data, reply, option), ERR_NONE);
}

/**
 * @tc.name: SetPostProcessingShader_002
 * @tc.desc: Test RSClientToServiceConnection::SetPostProcessingShader when screenManagerAgent_ is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetPostProcessingShader_002, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    ASSERT_NE(connection, nullptr);
    auto screenManagerAgent = connection->screenManagerAgent_;
    ASSERT_NE(screenManagerAgent, nullptr);

    connection->screenManagerAgent_ = nullptr;
    std::vector<uint8_t> param = { 1, 2, 3 };
    EXPECT_EQ(connection->SetPostProcessingShader(1, param),
        static_cast<int32_t>(StatusCode::SCREEN_NOT_FOUND));
    connection->screenManagerAgent_ = screenManagerAgent;
}

/**
 * @tc.name: SetPostProcessingShader_003
 * @tc.desc: Test SET_POST_PROCESSING_SHADER interface code when reply is not writable
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetPostProcessingShader_003, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::SET_POST_PROCESSING_SHADER);
    MessageOption option;

    MessageParcel data;
    MessageParcel reply;
    reply.writable_ = false;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(1);
    data.WriteUInt8Vector({ 1, 2, 3 });
    EXPECT_EQ(connectionStub_->OnRemoteRequest(code, data, reply, option), ERR_INVALID_REPLY);
}

/**
 * @tc.name: SetPostProcessingShader_004
 * @tc.desc: Test SET_POST_PROCESSING_SHADER when ReadUInt8Vector fails by invalid (negative) length
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetPostProcessingShader_004, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::SET_POST_PROCESSING_SHADER);
    MessageOption option;

    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(1);
    data.WriteInt32(-1);
    MessageParcel reply;
    EXPECT_EQ(connectionStub_->OnRemoteRequest(code, data, reply, option), ERR_INVALID_DATA);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub003
 * @tc.desc: Test virtual screen related transaction, with non empty data.
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub003, TestSize.Level1)
{
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_SURFACE)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_BLACKLIST)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
                  RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_SECURITY_EXEMPTION_LIST)),
        ERR_INVALID_STATE);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_CAST_SCREEN_ENABLE_SKIP_WINDOW)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REMOVE_VIRTUAL_SCREEN)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::DISABLE_RENDER_CONTROL_SCREEN)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_VIRTUAL_SCREEN_RESOLUTION)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_MIRROR_SCREEN_CANVAS_ROTATION)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_AUTO_ROTATION)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_MIRROR_SCREEN_SCALE_MODE)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_USING_STATUS)),
        ERR_INVALID_DATA);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub004
 * @tc.desc: Test refresh rate related transaction, with non empty data.
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub004, TestSize.Level1)
{
    EXPECT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_REFRESH_RATE_MODE)), ERR_INVALID_DATA);
    EXPECT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_CURRENT_REFRESH_RATE_MODE)),
        ERR_NONE);
    EXPECT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::GET_SHOW_REFRESH_RATE_ENABLED)), ERR_NONE);
    EXPECT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::SET_SHOW_REFRESH_RATE_ENABLED)), ERR_INVALID_DATA);
    EXPECT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::GET_REALTIME_REFRESH_RATE)), ERR_INVALID_DATA);
    EXPECT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_REFRESH_INFO)), ERR_INVALID_DATA);
    EXPECT_EQ(OnRemoteRequestTest(
        static_cast<uint64_t>(RSIClientToServiceConnectionInterfaceCode::GET_REFRESH_INFO_TO_SP)), ERR_INVALID_DATA);
    EXPECT_EQ(OnRemoteRequestTestGetRefreshInfoToSP(
         static_cast<uint64_t>(RSIClientToServiceConnectionInterfaceCode::GET_REFRESH_INFO_TO_SP)), ERR_NONE);
}

/**
 * @tc.name: RenderServiceCreateConnection001
 * @tc.desc: RenderServiceCreateConnection001.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RenderServiceCreateConnection001, TestSize.Level1)
{
    auto token = sptr<OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>>::MakeSptr();
    auto [conn, renderConn] = renderService_.CreateConnection(token, false);
    EXPECT_EQ(conn != nullptr, true);
    renderService_.CreateConnection(token, false);
    auto cnt = renderService_.pidConnectionCounts_[getpid()];
    renderService_.pidConnectionCounts_[getpid()] = MAX_CONNECTION_COUNT_PER_PID;
    auto token1 = sptr<OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>>::MakeSptr();
    auto [newconn, newrenderConn] = renderService_.CreateConnection(token1, false);
    EXPECT_EQ(newconn, nullptr);
    renderService_.pidConnectionCounts_[getpid()] = cnt;
}

/**
 * @tc.name: GetShowRefreshRateEnabled001
 * @tc.desc: Test GetShowRefreshRateEnabled when renderProcessManagerAgent is nullptr.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetShowRefreshRateEnabled001, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);

    // Cast to RSClientToServiceConnection to access renderProcessManagerAgent_
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());

    // Save original agent
    auto orgRenderProcessManagerAgent = connection->renderProcessManagerAgent_;

    // Set renderProcessManagerAgent to nullptr to simulate failure
    connection->renderProcessManagerAgent_ = nullptr;

    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SHOW_REFRESH_RATE_ENABLED);

    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);

    // Restore original agent
    connection->renderProcessManagerAgent_ = orgRenderProcessManagerAgent;

    EXPECT_EQ(res, ERR_INVALID_REPLY);
}

/**
 * @tc.name: GetShowRefreshRateEnabled002
 * @tc.desc: Test GetShowRefreshRateEnabled when reply.WriteBool fails.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetShowRefreshRateEnabled002, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);

    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SHOW_REFRESH_RATE_ENABLED);

    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());

    // Set reply capacity to 0 to make WriteBool fail
    SetLeftSize(reply, 0);

    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);

    EXPECT_EQ(res, ERR_INVALID_REPLY);
}

/**
 * @tc.name: SetShowRefreshRateEnabled001
 * @tc.desc: Test SetShowRefreshRateEnabled with valid data (enabled=true, type=0).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetShowRefreshRateEnabled001, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);

    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SHOW_REFRESH_RATE_ENABLED);

    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteBool(true); // enabled = true
    data.WriteInt32(0);   // type = 0

    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);

    EXPECT_EQ(res, ERR_NONE);

    MessageParcel data2;
    MessageParcel reply2;
    MessageOption option2;

    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteBool(false); // enabled = false
    data2.WriteInt32(1);   // type = 1

    int res2 = connectionStub_->OnRemoteRequest(code, data2, reply2, option2);

    EXPECT_EQ(res2, ERR_NONE);
}

/**
 * @tc.name: SetShowRefreshRateEnabled002
 * @tc.desc: Test SetShowRefreshRateEnabled with partial data (only bool, missing int32).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetShowRefreshRateEnabled002, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);

    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SHOW_REFRESH_RATE_ENABLED);

    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteBool(true); // enabled = true
    // Missing: data.WriteInt32(type);

    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);

    EXPECT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: GetRealtimeRefreshRate001
 * @tc.desc: Test GetRealtimeRefreshRate with valid ScreenId.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetRealtimeRefreshRate001, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);

    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_REALTIME_REFRESH_RATE);

    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0); // ScreenId = 0

    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);

    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: GetRealtimeRefreshRate002
 * @tc.desc: Test GetRealtimeRefreshRate when reply.WriteUint32 fails.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetRealtimeRefreshRate002, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);

    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_REALTIME_REFRESH_RATE);

    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0); // ScreenId = 0

    // Set reply capacity to 0 to make WriteUint32 fail
    SetLeftSize(reply, 0);

    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);

    EXPECT_EQ(res, ERR_INVALID_REPLY);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub005
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub005, TestSize.Level1)
{
    EXPECT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NEED_REGISTER_TYPEFACE)), ERR_INVALID_DATA);
    EXPECT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_REFRESH_RATE)),
        ERR_INVALID_DATA);
    EXPECT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_WATERMARK)), ERR_INVALID_DATA);
    EXPECT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_LIGHT_FACTOR_STATUS)), ERR_INVALID_DATA);
    EXPECT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VMA_CACHE_STATUS)), ERR_INVALID_DATA);
    EXPECT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_STATUS)), ERR_INVALID_DATA);
    EXPECT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_LAYER_TOP)), ERR_INVALID_STATE);
    EXPECT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(
            RSIClientToServiceConnectionInterfaceCode::SET_HDR_FORCE_HWC_ENABLED)), ERR_INVALID_STATE);
    EXPECT_EQ(OnRemoteRequestTest(
                  static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ADD_VIRTUAL_SCREEN_BLACKLIST)),
        ERR_INVALID_DATA);
    EXPECT_EQ(OnRemoteRequestTest(
                  static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REMOVE_VIRTUAL_SCREEN_BLACKLIST)),
        ERR_INVALID_DATA);
    EXPECT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_FORCE_REFRESH)), ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub006
 * @tc.desc: Test register/unregister callback related transaction, with non empty data.
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub006, TestSize.Level1)
{
    EXPECT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REGISTER_HGM_CFG_CALLBACK)), ERR_NULL_OBJECT);
    EXPECT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::REFRESH_RATE_MODE_CHANGE_CALLBACK)), ERR_NULL_OBJECT);
    EXPECT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REFRESH_RATE_UPDATE_CALLBACK)),
        ERR_INVALID_DATA);
    EXPECT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ON_FIRST_FRAME_COMMIT)),
        ERR_INVALID_DATA);
    EXPECT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::REGISTER_UIEXTENSION_CALLBACK)), ERR_INVALID_DATA);
}

/*
 * @tc.name: AuthorizeUIExtensionPidTest001
 * @tc.desc: Test AUTHORIZE_UIEXTENSION_PID interface code path
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, AuthorizeUIExtensionPidTest001, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::AUTHORIZE_UIEXTENSION_PID);
    MessageOption option;

    // case 1: parcel too short, read params failed -> OnRemoteRequest returns ERR_INVALID_DATA
    MessageParcel data1;
    data1.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    MessageParcel reply1;
    EXPECT_EQ(connectionStub_->OnRemoteRequest(code, data1, reply1, option), ERR_INVALID_DATA);

    // case 2: caller is not the owner of the NodeId, denied before forwarding
    // OnRemoteRequest returns ERR_NONE; the denial status is written into reply
    constexpr pid_t otherHostPid = 1; // differs from the test process pid
    NodeId foreignNodeId = (static_cast<NodeId>(otherHostPid) << 32) | 1;
    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint64(foreignNodeId);
    data2.WriteInt32(otherHostPid + 1);
    data2.WriteBool(true);
    MessageParcel reply2;
    EXPECT_EQ(connectionStub_->OnRemoteRequest(code, data2, reply2, option), ERR_NONE);
    int32_t status2 = 0;
    EXPECT_TRUE(reply2.ReadInt32(status2));
    EXPECT_EQ(status2, ERR_INVALID_DATA);

    // case 3: owner passes the ownership check; result depends on render process connections
    // Direct call (no binder): GetCallingPid()=0, fallback to remotePid_=0,
    // so nodeId must embed pid=0 for ExtractPid to match callingPid
    NodeId nodeId = 1; // (0 << 32) | 1
    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteUint64(nodeId);
    data3.WriteInt32(static_cast<int32_t>(1));
    data3.WriteBool(true);
    MessageParcel reply3;
    EXPECT_EQ(connectionStub_->OnRemoteRequest(code, data3, reply3, option), ERR_NONE);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub007
 * @tc.desc: Test render pipeline related transaction (node/dirty region/hwc etc.), with non empty data.
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub007, TestSize.Level1)
{
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_UNI_RENDER_ENABLED)), ERR_NONE);    
    ASSERT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::MARK_POWER_OFF_NEED_PROCESS_ONE_FRAME)), ERR_NONE);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::CREATE_VSYNC_CONNECTION)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::CREATE_PIXEL_MAP_FROM_SURFACE_BUFFER)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_TOUCH_EVENT)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::SET_ROTATION_CACHE_ENABLED)), IPC_STUB_INVALID_DATA_ERR);
#ifdef TP_FEATURE_ENABLE
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_TP_FEATURE_CONFIG)), ERR_INVALID_DATA);
#endif
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REGISTER_TYPEFACE)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::UNREGISTER_TYPEFACE)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REGISTER_SHARED_TYPEFACE)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_CURTAIN_SCREEN_USING_STATUS)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_ACTIVE_DIRTY_REGION_INFO)), ERR_NONE);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_GLOBAL_DIRTY_REGION_INFO)), ERR_NONE);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_LAYER_COMPOSE_INFO)), ERR_NONE);
    ASSERT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::GET_HARDWARE_COMPOSE_DISABLED_REASON_INFO)), ERR_NONE);
}

/**
 * @tc.name: GetGlobalDirtyRegionInfoWriteFail
 * @tc.desc: Test GET_GLOBAL_DIRTY_REGION_INFO when reply parcel cannot hold the data
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetGlobalDirtyRegionInfoWriteFail, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_GLOBAL_DIRTY_REGION_INFO);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    SetLeftSize(reply, 0);
    EXPECT_EQ(connectionStub_->OnRemoteRequest(code, data, reply, option), ERR_INVALID_REPLY);
}

/**
 * @tc.name: GetLayerComposeInfoWriteFail
 * @tc.desc: Test GET_LAYER_COMPOSE_INFO when reply parcel cannot hold the data
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetLayerComposeInfoWriteFail, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_LAYER_COMPOSE_INFO);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    SetLeftSize(reply, 0);
    EXPECT_EQ(connectionStub_->OnRemoteRequest(code, data, reply, option), ERR_INVALID_REPLY);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub008
 * @tc.desc: Test performance/memory related ipc, with non empty data.
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub008, TestSize.Level1)
{
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_MEMORY_GRAPHIC)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_MEMORY_GRAPHICS)), ERR_NONE);
    ASSERT_EQ(OnRemoteRequestTest(
          static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_TOTAL_APP_MEM_SIZE)), ERR_NONE);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REPORT_JANK_STATS)), ERR_NONE);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REPORT_EVENT_RESPONSE)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REPORT_EVENT_COMPLETE)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REPORT_EVENT_JANK_FRAME)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REPORT_EVENT_GAMESTATE)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
                  static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::UNREGISTER_FRAME_RATE_LINKER)),
        ERR_INVALID_DATA);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub009
 * @tc.desc: Test if the code not exists.
 * @tc.type: FUNC
 * @tc.require: issueIABHAX
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub009, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    int res = connectionStub_->OnRemoteRequest(-1, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub011
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub011, TestSize.Level1)
{
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_BACK_LIGHT)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_DATA)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_GAMUTS)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_METADATAKEYS)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_GAMUT)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_GAMUT)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
                  RSIClientToServiceConnectionInterfaceCode::GET_VIRTUAL_SCREEN_HDR_MODE)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
                  RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_HDR_MODE)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_GAMUT_MAP)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_GAMUT_MAP)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_PIXEL_FORMAT)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_PIXEL_FORMAT)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_HDR_FORMATS)),
        ERR_INVALID_DATA);
    if (RSUniRenderJudgement::IsUniRender()) {
        ASSERT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
                      RSIClientToServiceConnectionInterfaceCode::REGISTER_SELF_DRAWING_NODE_RECT_CHANGE_CALLBACK)),
            ERR_INVALID_REPLY);
    }
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub012
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub012, TestSize.Level1)
{
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_HDR_FORMAT)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_HDR_FORMAT)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_COLORSPACES)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_COLORSPACE)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_COLORSPACE)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_SKIP_FRAME_INTERVAL)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::RESIZE_VIRTUAL_SCREEN)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_PACKAGE_EVENT)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::NOTIFY_WINDOW_MODE_TYPE_EVENT)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_APP_STRATEGY_CONFIG_CHANGE_EVENT)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_REFRESH_RATE_EVENT)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_WINDOW_EXPECTED_BY_WINDOW_ID)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_WINDOW_EXPECTED_BY_VSYNC_NAME)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_SOFT_VSYNC_EVENT)), ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_SOFT_VSYNC_RATE_DISCOUNT_EVENT)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_XCOMPONENT_EXPECTED_FRAMERATE)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::REGISTER_FRAME_RATE_LINKER_EXPECTED_FPS_CALLBACK)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_PIXELMAP_BY_PROCESSID)), ERR_INVALID_DATA);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub013
 * @tc.desc: Test if the code not exists.
 * @tc.type: FUNC
 * @tc.require: issueIBJFIK
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub013, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_SCREEN_SWITCHED);
    connectionStub_->OnRemoteRequest(code, data, reply, option);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub014
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub014, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::DISABLE_RENDER_CONTROL_SCREEN);
    data.WriteUint64(1);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub015
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub015, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::DISABLE_RENDER_CONTROL_SCREEN);
    data.WriteUint64(1);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub016
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub016, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ADD_VIRTUAL_SCREEN_BLACKLIST);
    data.WriteUint64(1);
    data.WriteUInt64Vector({1});
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub017
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub017, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REMOVE_VIRTUAL_SCREEN_BLACKLIST);
    data.WriteUint64(1);
    data.WriteUInt64Vector({1});
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub018
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub018, TestSize.Level1)
{
    screenManagerAgent_->screenManager_ = screenManager_;
    static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr())->screenManagerAgent_ = screenManagerAgent_;

    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_CHANGE_CALLBACK);
    sptr<RSScreenChangeCallbackStubMock> callback = new RSScreenChangeCallbackStubMock();
    data.WriteRemoteObject(callback->AsObject());
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);

    MessageParcel reply1;
    reply1.writable_ = false;
    reply1.data_ = nullptr;
    res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_STATE);
}

/**
 * @tc.name: RegisterExposedEventCallbackTest001
 * @tc.desc: Test RegisterExposedEventCallback with valid callback
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterExposedEventCallbackTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ON_EXPOSED_EVENT);
    data.WriteUint32(static_cast<uint32_t>(RSExposedEventType::EXT_SCREEN_UNSUPPORT));
    data.WriteBool(true);
    sptr<RSExposedEventCallbackStubMock> callback = new RSExposedEventCallbackStubMock();
    data.WriteRemoteObject(callback->AsObject());
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: RegisterExposedEventCallbackTest002
 * @tc.desc: Test RegisterExposedEventCallback with nullptr callback
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterExposedEventCallbackTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ON_EXPOSED_EVENT);
    data.WriteUint32(static_cast<uint32_t>(RSExposedEventType::EXT_SCREEN_UNSUPPORT));
    data.WriteBool(false);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: RegisterExposedEventCallbackTest003
 * @tc.desc: Test RegisterExposedEventCallback with ReadBool failed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterExposedEventCallbackTest003, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ON_EXPOSED_EVENT);
    data.WriteUint32(static_cast<uint32_t>(RSExposedEventType::EXT_SCREEN_UNSUPPORT));
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: RegisterExposedEventCallbackTest004
 * @tc.desc: Test RegisterExposedEventCallback with invalid reply
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterExposedEventCallbackTest004, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    reply.writable_ = false;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ON_EXPOSED_EVENT);
    data.WriteUint32(static_cast<uint32_t>(RSExposedEventType::EXT_SCREEN_UNSUPPORT));
    data.WriteBool(true);
    sptr<RSExposedEventCallbackStubMock> callback = new RSExposedEventCallbackStubMock();
    data.WriteRemoteObject(callback->AsObject());
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_REPLY);
}

/**
 * @tc.name: RegisterExposedEventCallbackTest005
 * @tc.desc: Test RegisterExposedEventCallback with ReadUint32 failed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterExposedEventCallbackTest005, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ON_EXPOSED_EVENT);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: TestRSRenderServiceConnectionStub019
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub019, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_ACTIVE_MODE);
    data.WriteUint64(0);
    data.WriteUint32(1);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
    // for reply write fail branch
    MessageParcel reply1;
    MessageParcel data1;
    data1.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data1.WriteUint64(0);
    data1.WriteUint32(1);
    reply1.writable_ = false;
    reply1.data_ = nullptr;
    res = connectionStub_->OnRemoteRequest(code, data1, reply1, option);
    ASSERT_EQ(res, ERR_INVALID_REPLY);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub020
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub020, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_REFRESH_RATE);
    data.WriteUint64(0);
    data.WriteUint32(1);
    data.WriteUint32(0);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub021
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub021, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::UNREGISTER_FRAME_RATE_LINKER);
    data.WriteUint64(0);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub022
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub022, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::UNREGISTER_FRAME_RATE_LINKER);
    pid_t pid = GetRealPid();
    uint32_t curId = 1;
    NodeId id = ((NodeId)pid << 32) | curId;
    data.WriteUint64(id);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub023
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub023, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_CURRENT_REFRESH_RATE);
    data.WriteUint64(1);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub024
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub024, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_REFRESH_RATES);
    data.WriteUint64(1);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub029
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub029, TestSize.Level1)
{
    int32_t dstPid = 1;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::REGISTER_FRAME_RATE_LINKER_EXPECTED_FPS_CALLBACK);
    sptr<RSFrameRateLinkerExpectedFpsUpdateCallbackStubMock> callback =
        new RSFrameRateLinkerExpectedFpsUpdateCallbackStubMock();

    data.WriteInt32(dstPid);
    data.WriteBool(true);
    data.WriteRemoteObject(callback->AsObject());
    int32_t res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub031
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub031, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::REGISTER_FRAME_RATE_LINKER_EXPECTED_FPS_CALLBACK);
    sptr<RSFrameRateLinkerExpectedFpsUpdateCallbackStubMock> callback =
        new RSFrameRateLinkerExpectedFpsUpdateCallbackStubMock();
    data.WriteBool(true);
    int32_t res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_NE(res, NO_ERROR);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub032
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub032, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::REGISTER_FRAME_RATE_LINKER_EXPECTED_FPS_CALLBACK);
    sptr<RSFrameRateLinkerExpectedFpsUpdateCallbackStubMock> callback =
        new RSFrameRateLinkerExpectedFpsUpdateCallbackStubMock();
    data.WriteInt32(0);
    data.WriteBool(true);
    data.WriteRemoteObject(callback->AsObject());
    int32_t res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub033
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub033, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::REGISTER_FRAME_RATE_LINKER_EXPECTED_FPS_CALLBACK);
    sptr<RSFrameRateLinkerExpectedFpsUpdateCallbackStubMock> callback =
        new RSFrameRateLinkerExpectedFpsUpdateCallbackStubMock();

    data.WriteInt32(0);
    data.WriteBool(false);
    data.WriteRemoteObject(callback->AsObject());
    int32_t res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub042
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub042, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::REGISTER_FRAME_RATE_LINKER_EXPECTED_FPS_CALLBACK);
    sptr<RSFrameRateLinkerExpectedFpsUpdateCallbackStubMock> callback =
        new RSFrameRateLinkerExpectedFpsUpdateCallbackStubMock();

    data.WriteInt32(0);
    data.WriteBool(true);
    data.WriteRemoteObject(nullptr);
    int32_t res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub036
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub036, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIFrameRateLinkerExpectedFpsUpdateCallback::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIFrameRateLinkerExpectedFpsUpdateCallbackInterfaceCode::ON_FRAME_RATE_LINKER_EXPECTED_FPS_UPDATE);
    sptr<RSFrameRateLinkerExpectedFpsUpdateCallbackStubMock> callback =
        new RSFrameRateLinkerExpectedFpsUpdateCallbackStubMock();
 
    data.WriteInt32(0);
    data.WriteString("");
    data.WriteInt32(0);
    int32_t res = callback->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}
 
/**
 * @tc.name: TestRSClientToServiceConnectionStub037
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub037, TestSize.Level1)
{
    int32_t dstPid = 1;
    int32_t expectedFps = 60;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIFrameRateLinkerExpectedFpsUpdateCallback::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIFrameRateLinkerExpectedFpsUpdateCallbackInterfaceCode::ON_FRAME_RATE_LINKER_EXPECTED_FPS_UPDATE);
    sptr<RSFrameRateLinkerExpectedFpsUpdateCallbackStubMock> callback =
        new RSFrameRateLinkerExpectedFpsUpdateCallbackStubMock();
 
    data.WriteInt32(dstPid);
    data.WriteString("xcomponentId");
    data.WriteInt32(expectedFps);
    int32_t res = callback->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub034
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub034, TestSize.Level1)
{
    int32_t dstPid = 1;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::NOTIFY_XCOMPONENT_EXPECTED_FRAMERATE);
    sptr<RSScreenChangeCallbackStubMock> callback = new RSScreenChangeCallbackStubMock();
    data.WriteString("xcomponent");
    data.WriteInt32(dstPid);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub035
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub035, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::NOTIFY_XCOMPONENT_EXPECTED_FRAMERATE);
    sptr<RSScreenChangeCallbackStubMock> callback = new RSScreenChangeCallbackStubMock();

    data.WriteString("xcomponent");
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_NE(res, NO_ERROR);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub030
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub030, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_FORCE_REFRESH);
    data.WriteString("surface01");
    data.WriteBool(true);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub038
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub038, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_SWITCHING_NOTIFY_CALLBACK);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub039
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub039, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_SWITCHING_NOTIFY_CALLBACK);
    data.WriteBool(false);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub040
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub040, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_SWITCHING_NOTIFY_CALLBACK);

    data.WriteBool(true);
    sptr<RSScreenSwitchingNotifyCallbackStubMock> callback = new RSScreenSwitchingNotifyCallbackStubMock();
    data.WriteRemoteObject(callback->AsObject());
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: TestRSClientToServiceConnectionStub041
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToServiceConnectionStub041, TestSize.Level1)
{
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_ACTIVE_RECT)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_MODES)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_CAPABILITY)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_POWER_STATUS)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_DISPLAY_IDENTIFICATION_DATA)),
        ERR_INVALID_DATA);
    ASSERT_EQ(OnRemoteRequestTest(
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_OFFSET)),
        ERR_INVALID_DATA);
}

/**
 * @tc.name: TestRSClientToRenderServiceConnectionStub043
 * @tc.desc: Test NOTIFY_XCOMPONENT_EXPECTED_FRAMERATE with oversize id
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToRenderServiceConnectionStub043, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::NOTIFY_XCOMPONENT_EXPECTED_FRAMERATE);
    static constexpr uint32_t MAX_ID_LIMIT = 256;
    std::string oversizeId(MAX_ID_LIMIT + 1, 'x');
    data.WriteString(oversizeId);
    data.WriteInt32(60);
    int32_t res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: TestRSClientToRenderServiceConnectionStub044
 * @tc.desc: Test NOTIFY_PAGE_NAME with oversize packageName pageName
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestRSClientToRenderServiceConnectionStub044, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_PAGE_NAME);
    static constexpr uint32_t MAX_NAME_LIMIT = 256;
    std::string oversizeName(MAX_NAME_LIMIT + 1, 'p');
    data.WriteString(oversizeName);
    data.WriteString("test");
    data.WriteBool(true);
    int32_t res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data2;
    MessageParcel reply2;
    MessageOption option2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteString("test");
    data2.WriteString(oversizeName);
    data2.WriteBool(true);
    res = connectionStub_->OnRemoteRequest(code, data2, reply2, option2);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data3;
    MessageParcel reply3;
    MessageOption option3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteString("test");
    data3.WriteString("test");
    data3.WriteBool(true);
    res = connectionStub_->OnRemoteRequest(code, data3, reply3, option3);
    EXPECT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: GetMemoryGraphic001
 * @tc.desc: Test GetMemoryGraphic
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetMemoryGraphic001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel dataParcel;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_MEMORY_GRAPHIC);
    int32_t pid = 0;
    dataParcel.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    dataParcel.WriteInt32(pid);
    connectionStub_->OnRemoteRequest(code, dataParcel, reply, option);
}

/**
 * @tc.name: GetMemoryGraphic002
 * @tc.desc: Test GetMemoryGraphic
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetMemoryGraphic002, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel dataParcel;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_MEMORY_GRAPHIC);
    int32_t pid = getpid();
    dataParcel.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    dataParcel.WriteInt32(pid);
    connectionStub_->OnRemoteRequest(code, dataParcel, reply, option);
}

/**
 * @tc.name: GetMemoryGraphic003
 * @tc.desc: GetMemoryGraphic
 * @tc.type: FUNC
 * @tc.require:issueI590LM
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetMemoryGraphic003, TestSize.Level1)
{
    MemoryGraphic mem1 = connectionStub_->GetMemoryGraphic(123);
    ASSERT_EQ(mem1.GetGpuMemorySize(), 0);
    MemoryGraphic mem2 = connectionStub_->GetMemoryGraphic(0);
    ASSERT_EQ(mem2.GetGpuMemorySize(), 0);
}

/**
 * @tc.name: GetMemoryGraphic004
 * @tc.desc: GetMemoryGraphic
 * @tc.type: FUNC
 * @tc.require:issueI590LM
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetMemoryGraphic004, TestSize.Level1)
{
    std::vector<MemoryGraphic> memoryGraphics = connectionStub_->GetMemoryGraphics();
    RS_LOGE("nzj memoryGraphics.size(): %{public}s", std::to_string(memoryGraphics.size()).c_str());
    ASSERT_EQ(memoryGraphics.size(), 0);
}

/**
 * @tc.name: TestGetRefreshInfoByPidAndUniqueId001
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestGetRefreshInfoByPidAndUniqueId001, TestSize.Level1)
{
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        uint32_t code =
            static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_REFRESH_INFO_BY_PID_AND_UNIQUEID);
        int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
        ASSERT_EQ(res, ERR_INVALID_STATE);
    }

    {
        EXPECT_EQ(OnRemoteRequestTest(static_cast<uint32_t>(
                      RSIClientToServiceConnectionInterfaceCode::GET_REFRESH_INFO_BY_PID_AND_UNIQUEID)),
            ERR_INVALID_DATA);
    }

    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data.WriteInt32(1000);
        uint32_t code =
            static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_REFRESH_INFO_BY_PID_AND_UNIQUEID);
        int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
        ASSERT_EQ(res, ERR_INVALID_DATA);
    }
    
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data.WriteInt32(1000);
        data.WriteUint64(0);
        uint32_t code =
            static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_REFRESH_INFO_BY_PID_AND_UNIQUEID);
        int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
        ASSERT_EQ(res, ERR_OK);
    }
}

/**
 * @tc.name: TestGetRefreshInfoByPidAndUniqueId002
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestGetRefreshInfoByPidAndUniqueId002, TestSize.Level1)
{
    pid_t newPid = 1003;
    NodeId nodeId = (static_cast<uint64_t>(newPid) << 32) | 0x00001031;
    sptr<RSClientToServiceConnection> clientToServiceConnection =
        iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(clientToServiceConnection, nullptr);
    std::string res = clientToServiceConnection->GetRefreshInfoByPidAndUniqueId(newPid, 0);
    ASSERT_EQ(res, "");

    RSSurfaceFpsManager& surfaceFpsManager = RSSurfaceFpsManager::GetInstance();
    std::string name = "surfacefps0";
    uint64_t uniqueId = 1000;
    surfaceFpsManager.RegisterSurfaceFps(nodeId, name, uniqueId);
    res = clientToServiceConnection->GetRefreshInfoByPidAndUniqueId(newPid, uniqueId);
    ASSERT_NE(res, "");

    surfaceFpsManager.UnregisterSurfaceFps(nodeId);
}

/**
 * @tc.name: TestGetRefreshInfoByPidAndUniqueId003
 * @tc.desc: Test Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TestGetRefreshInfoByPidAndUniqueId003, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteInt32(1000);
    data.WriteUint64(0);
    uint32_t code =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_REFRESH_INFO_BY_PID_AND_UNIQUEID);
    reply.writable_ = false;
    reply.data_ = nullptr;
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_REPLY);
}

/**
 * @tc.name: NotifyWindowExpectedByWindowIDTest001
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, NotifyWindowExpectedByWindowIDTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_WINDOW_EXPECTED_BY_WINDOW_ID);
    data.WriteUint32(120);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: NotifyWindowExpectedByWindowIDTest002
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, NotifyWindowExpectedByWindowIDTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_WINDOW_EXPECTED_BY_WINDOW_ID);
    data.WriteUint32(1);
    data.WriteUint64(0);
    EventInfo eventInfo = {"VOTER1", true, 60, 120, "SCENE1"};
    eventInfo.Serialize(data);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: NotifyWindowExpectedByVsyncNameTest001
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, NotifyWindowExpectedByVsyncNameTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_WINDOW_EXPECTED_BY_VSYNC_NAME);
    data.WriteUint32(120);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: NotifyWindowExpectedByVsyncNameTest002
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, NotifyWindowExpectedByVsyncNameTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_WINDOW_EXPECTED_BY_VSYNC_NAME);
    data.WriteUint32(1);
    data.WriteString("vsync1");
    EventInfo eventInfo = {"VOTER1", true, 60, 120, "SCENE1"};
    eventInfo.Serialize(data);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: OnRemoteRequest_CreateVirtualScreen_Test001
 * @tc.desc: OnRemoteRequest_CreateVirtualScreen_Test001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_CreateVirtualScreen_Test001, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::CREATE_VIRTUAL_SCREEN);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));

    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    ASSERT_NE(connection, nullptr);
    auto screenManagerAgent = connection->screenManagerAgent_;
    ASSERT_NE(screenManagerAgent, nullptr);
    connection->screenManagerAgent_ = nullptr;
    {
        RSVirtualScreenOption option;
        option.name = "test";
        option.associatedScreenId = INVALID_SCREEN_ID;
        int32_t errorCode = StatusCode::SUCCESS;
        connection->CreateVirtualScreen(option, errorCode);
    }
    connection->CleanVirtualScreens();
    connection->screenManagerAgent_ = screenManagerAgent;
    auto screenManager = connection->screenManagerAgent_->screenManager_;
    connection->screenManagerAgent_->screenManager_ = nullptr;
    {
        RSVirtualScreenOption option;
        option.name = "test";
        option.associatedScreenId = INVALID_SCREEN_ID;
        int32_t errorCode = StatusCode::SUCCESS;
        connection->CreateVirtualScreen(option, errorCode);
    }
    connection->screenManagerAgent_->screenManager_ = screenManager;
    connection->CleanVirtualScreens();
}

/**
 * @tc.name: OnRemoteRequest_CreateVirtualScreen_Test002
 * @tc.desc: OnRemoteRequest_CreateVirtualScreen_Test002
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_CreateVirtualScreen_Test002, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::CREATE_VIRTUAL_SCREEN);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("name");
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_CreateVirtualScreen_Test003
 * @tc.desc: OnRemoteRequest_CreateVirtualScreen_Test003
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_CreateVirtualScreen_Test003, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::CREATE_VIRTUAL_SCREEN);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("name");
    data.WriteUint32(1920);
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_CreateVirtualScreen_Test004
 * @tc.desc: OnRemoteRequest_CreateVirtualScreen_Test004
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_CreateVirtualScreen_Test004, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::CREATE_VIRTUAL_SCREEN);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("name");
    data.WriteUint32(1920);
    data.WriteUint32(1080);
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_CreateVirtualScreen_Test005
 * @tc.desc: OnRemoteRequest_CreateVirtualScreen_Test005
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_CreateVirtualScreen_Test005, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::CREATE_VIRTUAL_SCREEN);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("name");
    data.WriteUint32(1920);
    data.WriteUint32(1080);
    data.WriteBool(false);
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_CreateVirtualScreen_Test006
 * @tc.desc: OnRemoteRequest_CreateVirtualScreen_Test006
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_CreateVirtualScreen_Test006, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::CREATE_VIRTUAL_SCREEN);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("name");
    data.WriteUint32(1920);
    data.WriteUint32(1080);
    data.WriteBool(false);
    data.WriteUint64(64);
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_CreateVirtualScreen_Test007
 * @tc.desc: OnRemoteRequest_CreateVirtualScreen_Test007
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_CreateVirtualScreen_Test007, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::CREATE_VIRTUAL_SCREEN);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("name");
    data.WriteUint32(1920);
    data.WriteUint32(1080);
    data.WriteBool(false);
    data.WriteUint64(64);
    data.WriteUint32(32);
    data.WriteUInt32Vector({static_cast<uint32_t>(1000)});
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_CreateVirtualScreen_Test008
 * @tc.desc: OnRemoteRequest_CreateVirtualScreen_Test008
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_CreateVirtualScreen_Test008, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    screenManager_->Init(nullptr);
    screenManagerAgent_->screenManager_ = screenManager_;
    static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr())->screenManagerAgent_ = screenManagerAgent_;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::CREATE_VIRTUAL_SCREEN);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("name");
    data.WriteUint32(1920);
    data.WriteUint32(1080);
    data.WriteBool(false);
    data.WriteUint64(64);
    data.WriteUint32(32);
    data.WriteUInt64Vector({64});
    data.WriteUint32(static_cast<uint32_t>(HDRMode::NONE));
    ASSERT_EQ(ERR_NONE, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_CreateVirtualScreen_Test009
 * @tc.desc: OnRemoteRequest_CreateVirtualScreen_Test009
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_CreateVirtualScreen_Test009, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::CREATE_VIRTUAL_SCREEN);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("name");
    data.WriteUint32(1920);
    data.WriteUint32(1080);
    data.WriteBool(true);
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_CreateVirtualScreen_Test010
 * @tc.desc: OnRemoteRequest_CreateVirtualScreen_Test010
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_CreateVirtualScreen_Test010, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::CREATE_VIRTUAL_SCREEN);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("name");
    data.WriteUint32(1920);
    data.WriteUint32(1080);
    data.WriteBool(true);
    sptr<RSScreenSwitchingNotifyCallbackStubMock> callback = new RSScreenSwitchingNotifyCallbackStubMock();
    data.WriteRemoteObject(callback->AsObject());
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_SetVirtualScreenResolution_Test001
 * @tc.desc: OnRemoteRequest_SetVirtualScreenResolution_Test001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_SetVirtualScreenResolution_Test001, TestSize.Level1)
{
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_RESOLUTION);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));

    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    connection->SetVirtualScreenResolution(INVALID_SCREEN_ID, 0, 0);
    connection->screenManagerAgent_ = screenManagerAgent;
}

/**
 * @tc.name: OnRemoteRequest_SetVirtualScreenResolution_Test002
 * @tc.desc: OnRemoteRequest_SetVirtualScreenResolution_Test002
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_SetVirtualScreenResolution_Test002, TestSize.Level1)
{
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_RESOLUTION);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(64);
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_SetVirtualScreenResolution_Test003
 * @tc.desc: OnRemoteRequest_SetVirtualScreenResolution_Test003
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_SetVirtualScreenResolution_Test003, TestSize.Level1)
{
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_RESOLUTION);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(64);
    data.WriteUint32(32);
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_SetVirtualScreenResolution_Test004
 * @tc.desc: OnRemoteRequest_SetVirtualScreenResolution_Test004
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_SetVirtualScreenResolution_Test004, TestSize.Level1)
{
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_RESOLUTION);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(64);
    data.WriteUint32(1920);
    data.WriteUint32(1080);
    ASSERT_EQ(ERR_NONE, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_GetScreenBacklight_Test001
 * @tc.desc: OnRemoteRequest_GetScreenBacklight_Test001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_GetScreenBacklight_Test001, TestSize.Level1)
{
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_BACK_LIGHT);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_GetScreenBacklight_Test002
 * @tc.desc: OnRemoteRequest_GetScreenBacklight_Test002
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_GetScreenBacklight_Test002, TestSize.Level1)
{
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_BACK_LIGHT);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(64);
    ASSERT_EQ(ERR_NONE, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_GetScreenSupportedMetaDataKeys_Test001
 * @tc.desc: OnRemoteRequest_GetScreenSupportedMetaDataKeys_Test001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_GetScreenSupportedMetaDataKeys_Test001, TestSize.Level1)
{
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_METADATAKEYS);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_GetScreenSupportedMetaDataKeys_Test002
 * @tc.desc: OnRemoteRequest_GetScreenSupportedMetaDataKeys_Test002
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_GetScreenSupportedMetaDataKeys_Test002, TestSize.Level1)
{
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_METADATAKEYS);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(64);
    ASSERT_EQ(ERR_UNKNOWN_REASON, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_ResizeVirtualScreen_Test001
 * @tc.desc: OnRemoteRequest_ResizeVirtualScreen_Test001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_ResizeVirtualScreen_Test001, TestSize.Level1)
{
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::RESIZE_VIRTUAL_SCREEN);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_ResizeVirtualScreen_Test002
 * @tc.desc: OnRemoteRequest_ResizeVirtualScreen_Test002
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_ResizeVirtualScreen_Test002, TestSize.Level1)
{
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::RESIZE_VIRTUAL_SCREEN);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(64);
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_ResizeVirtualScreen_Test003
 * @tc.desc: OnRemoteRequest_ResizeVirtualScreen_Test003
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_ResizeVirtualScreen_Test003, TestSize.Level1)
{
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::RESIZE_VIRTUAL_SCREEN);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(64);
    data.WriteUint32(32);
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_ResizeVirtualScreen_Test004
 * @tc.desc: OnRemoteRequest_ResizeVirtualScreen_Test004
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_ResizeVirtualScreen_Test004, TestSize.Level1)
{
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::RESIZE_VIRTUAL_SCREEN);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(64);
    data.WriteUint32(1920);
    data.WriteUint32(1080);
    ASSERT_EQ(ERR_NONE, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: GetPanelPowerStatus001
 * @tc.desc: Test GetPanelPowerStatus
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetPanelPowerStatus001, TestSize.Level1)
{
    constexpr uint64_t SCREEN_ID = 0;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_PANEL_POWER_STATUS);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(SCREEN_ID);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.name: GetPanelPowerStatus002
 * @tc.desc: Test GetPanelPowerStatus with empty data condition
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetPanelPowerStatus002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_PANEL_POWER_STATUS);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: GetPanelPowerStatus003
 * @tc.desc: Test GetPanelPowerStatus with fail reply
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetPanelPowerStatus003, TestSize.Level1)
{
    constexpr uint64_t SCREEN_ID = 0;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_PANEL_POWER_STATUS);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(SCREEN_ID);
    reply.writable_ = false;
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_REPLY);
}

/**
 * @tc.name: GetPanelPowerStatus004
 * @tc.desc: Test inner API (clientToServiceConnection::GetPanelPowerStatus)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetPanelPowerStatus004, TestSize.Level1)
{
    constexpr uint64_t SCREEN_ID = 0;
    sptr<RSClientToServiceConnection> clientToServiceConnection =
        iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(clientToServiceConnection, nullptr);

    // empty screen manager
    PanelPowerStatus status = PanelPowerStatus::INVALID_PANEL_POWER_STATUS;
    auto screenManagerAgent = clientToServiceConnection->screenManagerAgent_;
    clientToServiceConnection->screenManagerAgent_ = nullptr;
    int ret = clientToServiceConnection->GetPanelPowerStatus(SCREEN_ID, status);
    EXPECT_EQ(ret, ERR_INVALID_OPERATION);

    // restore screenManagerAgent
    clientToServiceConnection->screenManagerAgent_ = screenManagerAgent;
    ASSERT_NE(clientToServiceConnection->screenManagerAgent_, nullptr);
}

/**
 * @tc.name: OnRemoteRequest_SetScreenSkipFrameInterval_Test001
 * @tc.desc: OnRemoteRequest_SetScreenSkipFrameInterval_Test001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_SetScreenSkipFrameInterval_Test001, TestSize.Level1)
{
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_SKIP_FRAME_INTERVAL);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_SetScreenSkipFrameInterval_Test002
 * @tc.desc: OnRemoteRequest_SetScreenSkipFrameInterval_Test002
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_SetScreenSkipFrameInterval_Test002, TestSize.Level1)
{
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_SKIP_FRAME_INTERVAL);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(64);
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_SetScreenSkipFrameInterval_Test003
 * @tc.desc: OnRemoteRequest_SetScreenSkipFrameInterval_Test003
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_SetScreenSkipFrameInterval_Test003, TestSize.Level1)
{
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_SKIP_FRAME_INTERVAL);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(64);
    data.WriteUint32(32);
    ASSERT_EQ(ERR_NONE, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: GetPidGpuMemoryInMBTest001
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:issuesICE0QR
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetPidGpuMemoryInMBTest001, TestSize.Level1)
{
    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::GET_PID_GPU_MEMORY_IN_MB);
    data.WriteUint32(1001);
    MessageParcel reply;
    MessageOption option;
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
}
 
/**
 * @tc.name: AvcodecVideoStartTest001
 * @tc.desc: Test AvcodecVideoStart
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, AvcodecVideoStartTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::AVCODEC_VIDEO_START);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: AvcodecVideoStartTest002
 * @tc.desc: Test AvcodecVideoStart
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, AvcodecVideoStartTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::AVCODEC_VIDEO_START);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(123);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: AvcodecVideoStartTest003
 * @tc.desc: Test AvcodecVideoStart
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, AvcodecVideoStartTest003, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::AVCODEC_VIDEO_START);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(123);
    data.WriteString("surfaceName");
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: AvcodecVideoStartTest004
 * @tc.desc: Test AvcodecVideoStart
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, AvcodecVideoStartTest004, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::AVCODEC_VIDEO_START);

    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(123);
    data.WriteString("surfaceName");
    data.WriteUint32(60);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: AvcodecVideoStartTest005
 * @tc.desc: Test AvcodecVideoStart
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, AvcodecVideoStartTest005, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::AVCODEC_VIDEO_START);

    std::vector<uint64_t> uniqueIdList = {1};
    std::vector<std::string> surfaceNameList = {"surface1"};
    uint32_t fps = 120;
    uint64_t reportTime = 16;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUInt64Vector(uniqueIdList);
    data.WriteStringVector(surfaceNameList);
    data.WriteUint32(fps);
    data.WriteUint64(reportTime);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: AvcodecVideoStopTest001
 * @tc.desc: Test AvcodecVideoStop
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, AvcodecVideoStopTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::AVCODEC_VIDEO_STOP);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: AvcodecVideoStopTest002
 * @tc.desc: Test AvcodecVideoStop
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, AvcodecVideoStopTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::AVCODEC_VIDEO_STOP);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(123);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: AvcodecVideoStopTest003
 * @tc.desc: Test AvcodecVideoStop
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, AvcodecVideoStopTest003, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::AVCODEC_VIDEO_STOP);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(123);
    data.WriteString("surfaceName");
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: AvcodecVideoStopTest004
 * @tc.desc: Test AvcodecVideoStop
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, AvcodecVideoStopTest004, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::AVCODEC_VIDEO_STOP);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    std::vector<uint64_t> uniqueIdList = {1};
    std::vector<std::string> surfaceNameList = {"surface1"};
    uint32_t fps = 120;
    data.WriteUInt64Vector(uniqueIdList);
    data.WriteStringVector(surfaceNameList);
    data.WriteUint32(fps);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: AvcodecVideoGetTest001
 * @tc.desc: Test AvcodecVideoGet
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, AvcodecVideoGetTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::AVCODEC_VIDEO_GET);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint64_t uniqueId = 1;
    data.WriteUint64(uniqueId);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: AvcodecVideoGetRecentTest001
 * @tc.desc: Test AvcodecVideoGetRecent
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, AvcodecVideoGetRecentTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::AVCODEC_VIDEO_GET_RECENT);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: RegisterSelfDrawingNodeRectChangeCallbackTest
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterSelfDrawingNodeRectChangeCallbackTest, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REGISTER_SELF_DRAWING_NODE_RECT_CHANGE_CALLBACK);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t size = 1;
    data.WriteUint64(size);
    int32_t pid = 0;
    data.WriteInt32(pid);
    data.WriteInt32(0);
    data.WriteInt32(0);
    data.WriteInt32(0);
    data.WriteInt32(0);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NULL_OBJECT);
}

/**
 * @tc.name: UnRegisterSelfDrawingNodeRectChangeCallbackTest
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, UnRegisterSelfDrawingNodeRectChangeCallbackTest, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::UNREGISTER_SELF_DRAWING_NODE_RECT_CHANGE_CALLBACK);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: RegisterSelfDrawingNodeRectChangeCallbackTest002
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterSelfDrawingNodeRectChangeCallbackTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REGISTER_SELF_DRAWING_NODE_RECT_CHANGE_CALLBACK);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t size = UINT32_MAX;
    data.WriteUint64(size);
    int32_t pid = 0;
    data.WriteInt32(pid);
    data.WriteInt32(0);
    data.WriteInt32(0);
    data.WriteInt32(0);
    data.WriteInt32(0);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: GetPixelMapByProcessIdTest
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetPixelMapByProcessIdTest001, TestSize.Level1)
{
    pid_t newPid = getpid();
    ASSERT_EQ(connectionStub_ != nullptr, true);

    // auto backgroundThread = RSBackgroundThread::Instance();

    NodeId nodeId = (static_cast<uint64_t>(newPid) << 32) | 0x00001031;
    auto selfDrawingNode = std::shared_ptr<RSSurfaceRenderNode>(new RSSurfaceRenderNode(nodeId, std::make_shared<RSContext>(), true),
     RSRenderNodeGC::NodeDestructor);
    auto& nodeMap = RSMainThread::Instance()->GetContext().GetMutableNodeMap();
    nodeMap.RegisterRenderNode(selfDrawingNode);
    selfDrawingNode->isOnTheTree_ = true;
    selfDrawingNode->SetSurfaceNodeType(RSSurfaceNodeType::SELF_DRAWING_NODE);
    auto surfaceHandler = selfDrawingNode->GetMutableRSSurfaceHandler();
    auto& surfaceBuffer = surfaceHandler->buffer_.buffer;
    surfaceBuffer = SurfaceBuffer::Create();
    selfDrawingNode->name_ = "selfDrawingNodeTest";
    auto& properties = selfDrawingNode->GetMutableRenderProperties();
    properties.boundsGeo_->absRect_ = { 0, 0, 512, 1024 };

    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_PIXELMAP_BY_PROCESSID);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());

    pid_t pid = newPid;
    data.WriteUint64(pid);

    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
    auto originbuffer = surfaceBuffer;
    surfaceBuffer = nullptr;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(pid);
    res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
    surfaceBuffer = originbuffer;
    surfaceBuffer->SetSurfaceBufferTransform(GraphicTransformType::GRAPHIC_ROTATE_90);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(pid);
    res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
    surfaceBuffer = originbuffer;
    surfaceBuffer->SetSurfaceBufferTransform(GraphicTransformType::GRAPHIC_ROTATE_180);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(pid);
    res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);

    surfaceBuffer = originbuffer;
    surfaceBuffer->SetSurfaceBufferTransform(GraphicTransformType::GRAPHIC_ROTATE_270);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(pid);
    res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: SetScreenPowerStatusTest001
 * @tc.desc: Test SetScreenPowerStatus when status is invalid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenPowerStatusTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_POWER_STATUS);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    data.WriteUint32(static_cast<uint32_t>(ScreenPowerStatus::INVALID_POWER_STATUS) + 1);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetScreenPowerStatusTest002
 * @tc.desc: Test SetScreenPowerStatus when status is valid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenPowerStatusTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_POWER_STATUS);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    data.WriteUint32(static_cast<uint32_t>(ScreenPowerStatus::INVALID_POWER_STATUS));
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_OK);

    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    auto screenManagerAgent = connection->screenManagerAgent_;
    ASSERT_NE(screenManagerAgent, nullptr);
    auto renderServiceAgent = connection->renderServiceAgent_;
    ASSERT_NE(renderServiceAgent, nullptr);
    connection->screenManagerAgent_ = nullptr;
    connection->SetScreenPowerStatus(INVALID_SCREEN_ID, ScreenPowerStatus::INVALID_POWER_STATUS);
    connection->screenManagerAgent_ = screenManagerAgent;
    connection->renderServiceAgent_ = nullptr;
    connection->SetScreenPowerStatus(INVALID_SCREEN_ID, ScreenPowerStatus::INVALID_POWER_STATUS);
    connection->renderServiceAgent_ = renderServiceAgent;
}

/**
 * @tc.name: SetScreenPowerStatusTest003
 * @tc.desc: Test SetScreenPowerStatus when hgm is disabled
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenPowerStatusTest003, TestSize.Level1)
{
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr())->screenManagerAgent_ = screenManagerAgent_;
    auto preRenderType = RSUniRenderJudgement::uniRenderEnabledType_;
    auto preHgmContext_ = connection->hgmContext_;
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
    ASSERT_NE(connection->renderServiceAgent_, nullptr);
    connection->hgmContext_ = nullptr;
    RSUniRenderJudgement::uniRenderEnabledType_ = UniRenderEnabledType::UNI_RENDER_ENABLED_FOR_ALL;
    connection->SetScreenPowerStatus(INVALID_SCREEN_ID, ScreenPowerStatus::INVALID_POWER_STATUS);
    RSUniRenderJudgement::uniRenderEnabledType_ = preRenderType;
    connection->hgmContext_ = preHgmContext_;
}

/**
 * @tc.name: SetScreenPowerStatusTest004
 * @tc.desc: Test SetScreenPowerStatus when IsSkipScreenPowerOffing enabled and status is OFF
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenPowerStatusTest004, TestSize.Level1)
{
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
    ASSERT_NE(connection->renderServiceAgent_, nullptr);
    auto preRenderType = RSUniRenderJudgement::uniRenderEnabledType_;
    RSUniRenderJudgement::uniRenderEnabledType_ = UniRenderEnabledType::UNI_RENDER_ENABLED_FOR_ALL;
    MultiScreenParam::SetSkipScreenPowerOffing(true);
    connection->SetScreenPowerStatus(INVALID_SCREEN_ID, ScreenPowerStatus::POWER_STATUS_OFF);
    MultiScreenParam::SetSkipScreenPowerOffing(false);
    RSUniRenderJudgement::uniRenderEnabledType_ = preRenderType;
}

/**
 * @tc.name: SetScreenPowerStatusTest005
 * @tc.desc: Test SetScreenPowerStatus when status is not OFF, pre-power-off branch is skipped
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenPowerStatusTest005, TestSize.Level1)
{
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
    ASSERT_NE(connection->renderServiceAgent_, nullptr);
    auto preRenderType = RSUniRenderJudgement::uniRenderEnabledType_;
    RSUniRenderJudgement::uniRenderEnabledType_ = UniRenderEnabledType::UNI_RENDER_ENABLED_FOR_ALL;
    MultiScreenParam::SetSkipScreenPowerOffing(true);
    connection->SetScreenPowerStatus(INVALID_SCREEN_ID, ScreenPowerStatus::POWER_STATUS_ON);
    MultiScreenParam::SetSkipScreenPowerOffing(false);
    RSUniRenderJudgement::uniRenderEnabledType_ = preRenderType;
}
 
/**
 * @tc.name: SetScreenPowerStatusTest006
 * @tc.desc: Test SetScreenPowerStatus when IsSkipScreenPowerOffing is false, pre-power-off branch is skipped
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenPowerStatusTest006, TestSize.Level1)
{
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
    ASSERT_NE(connection->renderServiceAgent_, nullptr);
    auto preRenderType = RSUniRenderJudgement::uniRenderEnabledType_;
    RSUniRenderJudgement::uniRenderEnabledType_ = UniRenderEnabledType::UNI_RENDER_ENABLED_FOR_ALL;
    MultiScreenParam::SetSkipScreenPowerOffing(false);
    connection->SetScreenPowerStatus(INVALID_SCREEN_ID, ScreenPowerStatus::POWER_STATUS_OFF);
    RSUniRenderJudgement::uniRenderEnabledType_ = preRenderType;
}

/**
 * @tc.name: SetRogScreenResolutionTest001
 * @tc.desc: Test SetRogScreenResolution
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetRogScreenResolutionTest001, TestSize.Level1)
{
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    connection->SetRogScreenResolution(INVALID_SCREEN_ID, 0, 0, ScreenSamplingMode::DEVICE_DSS);
    connection->screenManagerAgent_ = screenManagerAgent;

    constexpr uint32_t FOUNDATION_UID = 5523;

    // To run this unittest with foundation permissions
    // create a invoker with specified foundation Uid_
    BinderInvoker *invoker = new BinderInvoker();
    invoker->status_ = IRemoteInvoker::ACTIVE_INVOKER;
    invoker->callerUid_ = FOUNDATION_UID;
    IPCThreadSkeleton *current = IPCThreadSkeleton::GetCurrent();
    current->invokers_[IRemoteObject::IF_PROT_DEFAULT] = invoker;
    ASSERT_EQ(OHOS::IPCSkeleton::GetCallingUid(), FOUNDATION_UID);

    constexpr uint64_t SCREEN_ID = 0;
    uint32_t width{1920};
    uint32_t height{1080};
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_ROG_SCREEN_RESOLUTION);
    
    // case 1: entire pipeline
    MessageParcel data;
    MessageParcel reply;
    MessageOption option(MessageOption::TF_SYNC);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(SCREEN_ID);
    data.WriteUint32(width);
    data.WriteUint32(height);
    data.WriteUint32(static_cast<uint32_t>(ScreenSamplingMode::DEVICE_DSS));
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_OK);

    {
        // case 2: Read parcel failed
        MessageParcel data2;
        MessageParcel reply2;
        data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        res = connectionStub_->OnRemoteRequest(code, data2, reply2, option);
        MessageParcel data3;
        MessageParcel reply3;
        data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data3.WriteUint64(SCREEN_ID);
        res = connectionStub_->OnRemoteRequest(code, data3, reply3, option);
        MessageParcel data4;
        MessageParcel reply4;
        data4.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data4.WriteUint64(SCREEN_ID);
        data4.WriteUint32(width);
        res = connectionStub_->OnRemoteRequest(code, data4, reply4, option);
        MessageParcel data5;
        MessageParcel reply5;
        data5.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data5.WriteUint64(SCREEN_ID);
        data5.WriteUint32(width);
        data5.WriteUint32(height);
        res = connectionStub_->OnRemoteRequest(code, data5, reply5, option);
        ASSERT_EQ(res, ERR_INVALID_DATA);
    }

    // case 3: Write parcel failed
    MessageParcel data3;
    MessageParcel reply3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteUint64(SCREEN_ID);
    data3.WriteUint32(width);
    data3.WriteUint32(height);
    data3.WriteUint32(static_cast<uint32_t>(ScreenSamplingMode::DEVICE_DSS));
    reply3.writable_= false;
    res = connectionStub_->OnRemoteRequest(code, data3, reply3, option);
    ASSERT_EQ(res, ERR_INVALID_REPLY);

    // remove the invoker
    current->invokers_[IRemoteObject::IF_PROT_DEFAULT] = nullptr;
    delete invoker;
}

/**
 * @tc.name: GetRogScreenResolutionTest001
 * @tc.desc: Test GetRogScreenResolution
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetRogScreenResolutionTest001, TestSize.Level1)
{
    constexpr uint64_t SCREEN_ID = 0;
    int32_t status{0};
    uint32_t width{0};
    uint32_t height{0};
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_ROG_SCREEN_RESOLUTION);
    
    // case 1: entire pipeline
    MessageParcel data;
    MessageParcel reply;
    MessageOption option(MessageOption::TF_SYNC);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(SCREEN_ID);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_OK);
    ASSERT_EQ(reply.ReadInt32(status), static_cast<bool>(true));
    ASSERT_EQ(reply.ReadUint32(width), static_cast<bool>(true));
    ASSERT_EQ(reply.ReadUint32(height), static_cast<bool>(true));

    // case 2: Read parcel failed
    MessageParcel data2;
    MessageParcel reply2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    res = connectionStub_->OnRemoteRequest(code, data2, reply2, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);

    // case 3: Write parcel failed
    MessageParcel data3;
    MessageParcel reply3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteUint64(SCREEN_ID);
    reply3.writable_= false;
    res = connectionStub_->OnRemoteRequest(code, data3, reply3, option);
    ASSERT_EQ(res, IPC_STUB_WRITE_PARCEL_ERR);

    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    connection->GetRogScreenResolution(INVALID_SCREEN_ID, width, height);
    connection->screenManagerAgent_ = screenManagerAgent;
}

/**
 * @tc.name: SetScreenGamutMapTest001
 * @tc.desc: Test SetScreenGamutMap when ReadUint64 failed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenGamutMapTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_GAMUT_MAP);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("str");
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetScreenGamutMapTest002
 * @tc.desc: Test SetScreenGamutMap when mode is invalid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenGamutMapTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_GAMUT_MAP);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetScreenGamutMapTest003
 * @tc.desc: Test SetScreenGamutMap when mode is invalid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenGamutMapTest003, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_GAMUT_MAP);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    data.WriteUint32(static_cast<uint32_t>(ScreenGamutMap::GAMUT_MAP_HDR_EXTENSION) + 1);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetScreenGamutMapTest004
 * @tc.desc: Test SetScreenGamutMap success
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenGamutMapTest004, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_GAMUT_MAP);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    data.WriteUint32(static_cast<uint32_t>(ScreenGamutMap::GAMUT_MAP_HDR_EXTENSION));
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_OK);
}

/**
 * @tc.name: SetBrightnessInfoChangeCallbackTest
 * @tc.desc: Test SetBrightnessInfoChangeCallback
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetBrightnessInfoChangeCallbackTest, TestSize.Level2)
{
    // case 1: no data
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        auto code = RSIClientToServiceConnectionInterfaceCode::SET_BRIGHTNESS_INFO_CHANGE_CALLBACK;
        auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(code), data, reply, option);
        EXPECT_EQ(res, ERR_INVALID_DATA);
    }

    // case 2: readRemoteObject false
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data.WriteBool(false);
        auto code = RSIClientToServiceConnectionInterfaceCode::SET_BRIGHTNESS_INFO_CHANGE_CALLBACK;
        auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(code), data, reply, option);
        EXPECT_EQ(res, ERR_NONE);
    }

    // case 3: remoteObject null
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data.WriteBool(true);
        data.WriteRemoteObject(nullptr);
        auto code = RSIClientToServiceConnectionInterfaceCode::SET_BRIGHTNESS_INFO_CHANGE_CALLBACK;
        auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(code), data, reply, option);
        EXPECT_EQ(res, ERR_NONE);
    }

    // case 4: remoteObject not null
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data.WriteBool(true);
        MockRSBrightnessInfoChangeCallback callback;
        data.WriteRemoteObject(callback.AsObject());
        auto code = RSIClientToServiceConnectionInterfaceCode::SET_BRIGHTNESS_INFO_CHANGE_CALLBACK;
        auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(code), data, reply, option);
        EXPECT_EQ(res, ERR_NONE);
    }
}

/**
 * @tc.name: GetPixelFormatTest001
 * @tc.desc: Test GetPixelFormat
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetPixelFormatTest001, TestSize.Level2)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto code = RSIClientToServiceConnectionInterfaceCode::GET_PIXEL_FORMAT;
    auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(code), data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: GetPixelFormatTest003
 * @tc.desc: Test GetPixelFormat
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetPixelFormatTest003, TestSize.Level2)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(screenId_);
    auto code = RSIClientToServiceConnectionInterfaceCode::GET_PIXEL_FORMAT;
    auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(code), data, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: SetPixelFormatTest001
 * @tc.desc: Test SetPixelFormat
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetPixelFormatTest001, TestSize.Level2)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto code = RSIClientToServiceConnectionInterfaceCode::SET_PIXEL_FORMAT;
    auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(code), data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetPixelFormatTest003
 * @tc.desc: Test SetPixelFormat
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetPixelFormatTest003, TestSize.Level2)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(screenId_);
    data.WriteBool(false);
    auto code = RSIClientToServiceConnectionInterfaceCode::SET_PIXEL_FORMAT;
    auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(code), data, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: SetPixelFormatTest004
 * @tc.desc: Test SetPixelFormat
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetPixelFormatTest004, TestSize.Level2)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(screenId_);
    data.WriteInt32(static_cast<int32_t>(GraphicPixelFormat::GRAPHIC_PIXEL_FMT_RGBA_8888));
    auto code = RSIClientToServiceConnectionInterfaceCode::SET_PIXEL_FORMAT;
    auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(code), data, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: GetScreenHDRFormat001
 * @tc.desc: Test GetScreenHDRFormat
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenHDRFormat001, TestSize.Level2)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto code = RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_HDR_FORMAT;
    auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(code), data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: GetScreenHDRFormat002
 * @tc.desc: Test GetScreenHDRFormat
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenHDRFormat002, TestSize.Level2)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(screenId_);
    auto code = RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_HDR_FORMAT;
    auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(code), data, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: SetScreenCorrectionTest001
 * @tc.desc: Test SetScreenCorrection when ReadUint64 failed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenCorrectionTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_CORRECTION);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("str");
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetScreenCorrectionTest002
 * @tc.desc: Test SetScreenCorrection when screenRotation is invalid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenCorrectionTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_CORRECTION);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetScreenCorrectionTest003
 * @tc.desc: Test SetScreenCorrection when screenRotation is invalid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenCorrectionTest003, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_CORRECTION);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    data.WriteUint32(static_cast<uint32_t>(ScreenRotation::INVALID_SCREEN_ROTATION) + 1);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetScreenCorrectionTest004
 * @tc.desc: Test SetScreenCorrection success
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenCorrectionTest004, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_CORRECTION);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    data.WriteUint32(static_cast<uint32_t>(ScreenRotation::INVALID_SCREEN_ROTATION));
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_OK);
}

/**
 * @tc.name: SetScreenCorrectionTest004
 * @tc.desc: Test SetScreenCorrection success
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenCorrectionTest005, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_CORRECTION);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    data.WriteUint32(static_cast<uint32_t>(ScreenRotation::INVALID_SCREEN_ROTATION));
    reply.writable_ = false;
    reply.data_ = nullptr;
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_REPLY);
}

/**
 * @tc.name: SetOptimizeCanvasDirtyPidListTest001
 * @tc.desc: Test SetOptimizeCanvasDirtyPidList when data is invalid
 * @tc.type: FUNC
 * @tc.require: issueICSPON
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetOptimizeCanvasDirtyPidListTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_OPTIMIZE_CANVAS_DIRTY_ENABLED_PIDLIST);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteInt32(-1);
    int ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(ret, ERR_INVALID_REPLY);
}

/**
 * @tc.name: SetOptimizeCanvasDirtyPidListTest002
 * @tc.desc: Test SetOptimizeCanvasDirtyPidList when data is valid
 * @tc.type: FUNC
 * @tc.require: issueICSPON
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetOptimizeCanvasDirtyPidListTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_OPTIMIZE_CANVAS_DIRTY_ENABLED_PIDLIST);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    std::vector<int32_t> pidList = {1};
    data.WriteInt32Vector(pidList);
    int ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetOptimizeCanvasDirtyPidListTest003
 * @tc.desc: Test SetOptimizeCanvasDirtyPidList when pidlist is invalid
 * @tc.type: FUNC
 * @tc.require: issueICSPON
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetOptimizeCanvasDirtyPidListTest003, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_OPTIMIZE_CANVAS_DIRTY_ENABLED_PIDLIST);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    std::vector<int32_t> pidList(INVALID_PIDLIST_SIZE, 0);
    data.WriteInt32Vector(pidList);
    int ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(ret, ERR_INVALID_VALUE);
}

/**
 * @tc.name: SetVirtualScreenStatusTest001
 * @tc.desc: Test SetScreenGamutMap when ReadUint64 failed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetVirtualScreenStatusTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_STATUS);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("str");
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetVirtualScreenStatusTest002
 * @tc.desc: Test SetScreenGamutMap when mode is invalid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetVirtualScreenStatusTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_STATUS);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetVirtualScreenStatusTest003
 * @tc.desc: Test SetScreenGamutMap when mode is invalid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetVirtualScreenStatusTest003, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_STATUS);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    data.WriteUint32(static_cast<uint32_t>(VirtualScreenStatus::VIRTUAL_SCREEN_INVALID_STATUS) + 1);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetVirtualScreenStatusTest004
 * @tc.desc: Test SetScreenGamutMap success
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetVirtualScreenStatusTest004, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_STATUS);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    data.WriteUint32(static_cast<uint32_t>(VirtualScreenStatus::VIRTUAL_SCREEN_INVALID_STATUS));
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_OK);
}

/**
 * @tc.name: ShowWatermarkTest
 * @tc.desc: Test ShowWatermark
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ShowWatermarkTest, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SHOW_WATERMARK);
    bool isShow = true;
    int width = 10;
    int height = 10;
    Media::InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    std::shared_ptr<Media::PixelMap> pixelmap = Media::PixelMap::Create(opts);
    EXPECT_NE(pixelmap, nullptr);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteParcelable(pixelmap.get());
    data.WriteBool(isShow);
    connectionStub_->OnRemoteRequest(code, data, reply, option);
}

/**
 * @tc.name: SetVirtualMirrorScreenScaleMode001
 * @tc.desc: Test SetVirtualMirrorScreenScaleMode when status is invalid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetVirtualMirrorScreenScaleMode001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_MIRROR_SCREEN_SCALE_MODE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(1);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}
/**
 * @tc.name: SetVirtualMirrorScreenScaleMode002
 * @tc.desc: Test SetVirtualMirrorScreenScaleMode when status is invalid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetVirtualMirrorScreenScaleMode002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_MIRROR_SCREEN_SCALE_MODE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(1);
    data.WriteUint32(1);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}
 
/**
 * @tc.name: SetScreenHDRFormat
 * @tc.desc: Test SetScreenPowerStatus when status is invalid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenHDRFormat001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_HDR_FORMAT);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(1);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}
 
/**
 * @tc.name: SetScreenHDRFormat
 * @tc.desc: Test SetScreenPowerStatus when status is invalid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenHDRFormat002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_HDR_FORMAT);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(1);
    data.WriteUint32(1);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
}

/**
 * @tc.name: AddVirtualScreenWhiteListTest001
 * @tc.desc: Test AddVirtualScreenWhiteList
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSClientToServiceConnectionStubTest, AddVirtualScreenWhiteListTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    // ADD_VIRTUAL_SCREEN_WHITELIST is restricted to foundation calling, mock the caller uid
    constexpr uint32_t FOUNDATION_UID = 5523;
    BinderInvoker *invoker = new BinderInvoker();
    invoker->status_ = IRemoteInvoker::ACTIVE_INVOKER;
    invoker->callerUid_ = FOUNDATION_UID;
    IPCThreadSkeleton *current = IPCThreadSkeleton::GetCurrent();
    current->invokers_[IRemoteObject::IF_PROT_DEFAULT] = invoker;
    ASSERT_EQ(OHOS::IPCSkeleton::GetCallingUid(), FOUNDATION_UID);

    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ADD_VIRTUAL_SCREEN_WHITELIST);
    ScreenId id = INVALID_SCREEN_ID;
    std::vector<NodeId> whiteList;

    MessageParcel data1;
    data1.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data1, reply, option);
    EXPECT_NE(res, ERR_NONE);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint64(id);
    data2.WriteUInt64Vector(whiteList);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_NONE);

    // remove the invoker
    current->invokers_[IRemoteObject::IF_PROT_DEFAULT] = nullptr;
    delete invoker;
}

/**
 * @tc.name: AddVirtualScreenWhiteListTest002
 * @tc.desc: Test AddVirtualScreenWhiteList
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSClientToServiceConnectionStubTest, AddVirtualScreenWhiteListTest002, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->screenManagerAgent_, nullptr);

    std::vector<NodeId> whiteList;
    int32_t repCode = 0;
    auto res = connection->AddVirtualScreenWhiteList(INVALID_SCREEN_ID, whiteList, repCode);
    ASSERT_EQ(res, ERR_OK);

    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    res = connection->AddVirtualScreenWhiteList(INVALID_SCREEN_ID, whiteList, repCode);
    EXPECT_EQ(res, ERR_INVALID_VALUE);

    // restore screenManagerAgent
    connection->screenManagerAgent_ = screenManagerAgent;
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
}

/**
 * @tc.name: SetScreenActiveModeTest001
 * @tc.desc: Test SetScreenActiveMode
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenActiveModeTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->screenManagerAgent_, nullptr);

    ScreenId screenId = INVALID_SCREEN_ID;
    uint32_t modeId = 0;
    auto res = connection->SetScreenActiveMode(screenId, modeId);
    ASSERT_EQ(res, StatusCode::SCREEN_NOT_FOUND);

    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    res = connection->SetScreenActiveMode(screenId, modeId);
    EXPECT_EQ(res, StatusCode::SCREEN_NOT_FOUND);

    // restore screenManagerAgent
    connection->screenManagerAgent_ = screenManagerAgent;
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
}

/**
 * @tc.name: SetScreenChangeCallbackTest001
 * @tc.desc: Test SetScreenChangeCallback
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenChangeCallbackTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->screenManagerAgent_, nullptr);

    auto res = connection->SetScreenChangeCallback(nullptr);
    ASSERT_EQ(res, 0);

    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    res = connection->SetScreenChangeCallback(nullptr);
    EXPECT_EQ(res, StatusCode::SCREEN_NOT_FOUND);

    // restore screenManagerAgent
    connection->screenManagerAgent_ = screenManagerAgent;
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
}

/**
 * @tc.name: SetScreenChangeCallbackTest002
 * @tc.desc: Test SetScreenChangeCallback when the main thread is stuck, bounded wait times out
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenChangeCallbackTest002, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
    ASSERT_NE(connection->renderServiceAgent_, nullptr);
    // agent bound to a handler whose runner is never started: the scheduled task never
    // executes, so the bounded wait must time out and report MAIN_THREAD_NULL
    RSRenderService stuckService;
    auto stuckRunner = OHOS::AppExecFwk::EventRunner::Create(false);
    stuckService.handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(stuckRunner);
    auto stuckAgent = sptr<RSRenderServiceAgent>::MakeSptr(stuckService);
    auto origAgent = connection->renderServiceAgent_;
    connection->renderServiceAgent_ = stuckAgent;
    auto res = connection->SetScreenChangeCallback(nullptr);
    EXPECT_EQ(res, StatusCode::MAIN_THREAD_NULL);
    connection->renderServiceAgent_ = origAgent;
    // the late task is still queued on the stuck runner and never runs; no dangling refs
    // are touched because the result is returned by value
}

/**
 * @tc.name: SetScreenPowerStatusTimeoutTest001
 * @tc.desc: Test SetScreenPowerStatus non-uni-render branch when the main thread is stuck
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenPowerStatusTimeoutTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
    ASSERT_NE(connection->renderServiceAgent_, nullptr);
    RSRenderService stuckService;
    auto stuckRunner = OHOS::AppExecFwk::EventRunner::Create(false);
    stuckService.handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(stuckRunner);
    auto stuckAgent = sptr<RSRenderServiceAgent>::MakeSptr(stuckService);
    auto origAgent = connection->renderServiceAgent_;
    auto preRenderType = RSUniRenderJudgement::uniRenderEnabledType_;
    RSUniRenderJudgement::uniRenderEnabledType_ = UniRenderEnabledType::UNI_RENDER_DISABLED;
    connection->renderServiceAgent_ = stuckAgent;
    // bounded wait instead of blocking the binder thread forever
    connection->SetScreenPowerStatus(INVALID_SCREEN_ID, ScreenPowerStatus::INVALID_POWER_STATUS);
    RSUniRenderJudgement::uniRenderEnabledType_ = preRenderType;
    connection->renderServiceAgent_ = origAgent;
}

/**
 * @tc.name: SyncFrameRateRangeTimeoutTest001
 * @tc.desc: Test SyncFrameRateRange bounded wait when the main thread is stuck
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SyncFrameRateRangeTimeoutTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    ASSERT_NE(connection, nullptr);
    RSRenderService stuckService;
    auto stuckRunner = OHOS::AppExecFwk::EventRunner::Create(false);
    stuckService.handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(stuckRunner);
    // dummy context: the scheduled task never runs on the stuck handler so it is not touched
    auto dummyHandler = std::make_shared<OHOS::AppExecFwk::EventHandler>(stuckRunner);
    auto dummyContext = std::make_shared<HgmContext>(dummyHandler, nullptr, nullptr, nullptr, nullptr);
    auto stuckAgent = sptr<RSRenderServiceAgent>::MakeSptr(stuckService);
    auto origAgent = connection->renderServiceAgent_;
    auto origContext = connection->hgmContext_;
    connection->renderServiceAgent_ = stuckAgent;
    connection->hgmContext_ = dummyContext;
    FrameRateRange range;
    connection->SyncFrameRateRange(0, range, 0);
    connection->UnregisterFrameRateLinker(0);
    connection->renderServiceAgent_ = origAgent;
    connection->hgmContext_ = origContext;
}

/**
 * @tc.name: SetScreenPowerStatusNonUniRenderTest001
 * @tc.desc: Test SetScreenPowerStatus non-uni-render branch with a live main handler: the
 *           scheduled task executes within the bounded wait (success path)
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenPowerStatusNonUniRenderTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
    ASSERT_NE(connection->renderServiceAgent_, nullptr);
    auto preRenderType = RSUniRenderJudgement::uniRenderEnabledType_;
    RSUniRenderJudgement::uniRenderEnabledType_ = UniRenderEnabledType::UNI_RENDER_DISABLED;
    // live agent on the fixture's running main handler: bounded wait completes successfully
    connection->SetScreenPowerStatus(INVALID_SCREEN_ID, ScreenPowerStatus::INVALID_POWER_STATUS);
    RSUniRenderJudgement::uniRenderEnabledType_ = preRenderType;
}

/**
 * @tc.name: CreateVSyncConnectionTimeoutTest001
 * @tc.desc: Test CreateVSyncConnection hgm linker creation when the main thread is stuck
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSClientToServiceConnectionStubTest, CreateVSyncConnectionTimeoutTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->vsyncManagerAgent_, nullptr);
    // id 0: ExtractPid(0) == remotePid_(0), so the isLinkerPid branch schedules the hgm linker
    // creation to the (stuck) main handler and the bounded wait times out
    RSRenderService stuckService;
    auto stuckRunner = OHOS::AppExecFwk::EventRunner::Create(false);
    stuckService.handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(stuckRunner);
    auto stuckAgent = sptr<RSRenderServiceAgent>::MakeSptr(stuckService);
    auto dummyHandler = std::make_shared<OHOS::AppExecFwk::EventHandler>(stuckRunner);
    auto dummyContext = std::make_shared<HgmContext>(dummyHandler, nullptr, nullptr, nullptr, nullptr);
    auto origAgent = connection->renderServiceAgent_;
    auto origContext = connection->hgmContext_;
    connection->renderServiceAgent_ = stuckAgent;
    connection->hgmContext_ = dummyContext;
    sptr<VSyncIConnectionToken> vsyncToken = new IRemoteStub<VSyncIConnectionToken>();
    sptr<IVSyncConnection> vsyncConn = nullptr;
    // VsyncConnParam
    uint64_t id = 0;
    NodeId windowNodeId = 0;
    bool fromXcomponent = false;
    vsyncConn = connection->CreateVSyncConnection("timeoutTest", vsyncToken, id, windowNodeId, fromXcomponent);
    // the vsync connection itself is created; only the deferred linker creation times out
    EXPECT_NE(vsyncConn, nullptr);
    connection->renderServiceAgent_ = origAgent;
    connection->hgmContext_ = origContext;
}

/**
 * @tc.name: SetPhysicalScreenResolutionTest001
 * @tc.desc: Test SetPhysicalScreenResolution
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetPhysicalScreenResolutionTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->screenManagerAgent_, nullptr);

    ScreenId screenId = INVALID_SCREEN_ID;
    uint32_t width = 0;
    uint32_t height = 0;
    auto res = connection->SetPhysicalScreenResolution(screenId, width, height);
    ASSERT_EQ(res, SCREEN_NOT_FOUND);

    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    res = connection->SetPhysicalScreenResolution(screenId, width, height);
    EXPECT_EQ(res, SCREEN_NOT_FOUND);

    // restore screenManagerAgent
    connection->screenManagerAgent_ = screenManagerAgent;
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
}

/**
 * @tc.name: CreateVirtualScreenTest002
 * @tc.desc: Test CreateVirtualScreen with non-null surface triggers NotifyRefreshRateEvent
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, CreateVirtualScreenTest002, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->screenManagerAgent_, nullptr);

    string name = "TestVirtualScreen";
    uint32_t width = 100;
    uint32_t height = 100;
    ScreenId associatedScreenId = 0;
    int32_t flags = 0;
    std::vector<NodeId> whiteList;

    auto consumer = Surface::CreateSurfaceAsConsumer("CreateVirtualScreenTest002");
    ASSERT_NE(consumer, nullptr);
    auto producer = consumer->GetProducer();
    ASSERT_NE(producer, nullptr);
    auto surface = Surface::CreateSurfaceAsProducer(producer);
    ASSERT_NE(surface, nullptr);

    int32_t errorCode = StatusCode::SUCCESS;
    RSVirtualScreenOption option;
    option.name = name;
    option.width = width;
    option.height = height;
    option.surface = surface;
    option.associatedScreenId = associatedScreenId;
    option.flags = flags;
    option.whiteList = whiteList;
    auto res = connection->CreateVirtualScreen(option, errorCode);
    if (res != INVALID_SCREEN_ID) {
        SUCCEED();
    }
}

/**
 * @tc.name: CreateVirtualScreenTest003
 * @tc.desc: Test CreateVirtualScreen with non-null surface but INVALID screenId skips NotifyRefreshRateEvent
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, CreateVirtualScreenTest003, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->screenManagerAgent_, nullptr);

    string name = "TestVirtualScreen";
    uint32_t width = 65537;
    uint32_t height = 65537;
    ScreenId associatedScreenId = 0;
    int32_t flags = 0;
    std::vector<NodeId> whiteList;

    auto consumer = Surface::CreateSurfaceAsConsumer("CreateVirtualScreenTest003");
    ASSERT_NE(consumer, nullptr);
    auto producer = consumer->GetProducer();
    ASSERT_NE(producer, nullptr);
    auto surface = Surface::CreateSurfaceAsProducer(producer);
    ASSERT_NE(surface, nullptr);

    int32_t errorCode = StatusCode::SUCCESS;
    RSVirtualScreenOption option;
    option.name = name;
    option.width = width;
    option.height = height;
    option.surface = surface;
    option.associatedScreenId = associatedScreenId;
    option.flags = flags;
    option.whiteList = whiteList;
    auto res = connection->CreateVirtualScreen(option, errorCode);
    EXPECT_EQ(res, INVALID_SCREEN_ID);
}

/**
 * @tc.name: CreateVirtualScreenTest004
 * @tc.desc: Test CreateVirtualScreen writes back errorCode when the delegate rejects the option
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, CreateVirtualScreenTest004, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->screenManagerAgent_, nullptr);

    // width/height exceed MAX_VIRTUAL_SCREEN_WIDTH/HEIGHT, ValidateVirtualScreenLimits rejects it.
    RSVirtualScreenOption option;
    option.name = "TestVirtualScreen";
    option.width = 65537;
    option.height = 65537;
    option.associatedScreenId = 0;
    int32_t errorCode = StatusCode::SUCCESS;
    auto res = connection->CreateVirtualScreen(option, errorCode);
    EXPECT_EQ(res, INVALID_SCREEN_ID);
    EXPECT_EQ(errorCode, StatusCode::INVALID_ARGUMENTS);
}

/**
 * @tc.name: OnRemoteRequest_CreateVirtualScreen_HdrMode_Test001
 * @tc.desc: Test CREATE_VIRTUAL_SCREEN stub reads hdrMode successfully and replies id + errorCode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_CreateVirtualScreen_HdrMode_Test001, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::CREATE_VIRTUAL_SCREEN);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("name");
    data.WriteUint32(1920);
    data.WriteUint32(1080);
    data.WriteBool(false);
    data.WriteUint64(64);
    data.WriteUint32(32);
    data.WriteUInt64Vector({64});
    data.WriteUint32(static_cast<uint32_t>(HDRMode::HDR_STATIC));
    ASSERT_EQ(ERR_NONE, connectionStub_->OnRemoteRequest(code, data, reply, option));
    // The stub must write back the virtual screen id and the errorCode from the delegate.
    ScreenId id = INVALID_SCREEN_ID;
    ASSERT_TRUE(reply.ReadUint64(id));
    int32_t errorCode = StatusCode::SUCCESS;
    ASSERT_TRUE(reply.ReadInt32(errorCode));
    EXPECT_GE(errorCode, 0);
}

/**
 * @tc.name: OnRemoteRequest_CreateVirtualScreen_HdrMode_Test002
 * @tc.desc: Test CREATE_VIRTUAL_SCREEN stub rejects an out-of-range hdrMode (HDR_MODE_BUTT)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_CreateVirtualScreen_HdrMode_Test002, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::CREATE_VIRTUAL_SCREEN);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("name");
    data.WriteUint32(1920);
    data.WriteUint32(1080);
    data.WriteBool(false);
    data.WriteUint64(64);
    data.WriteUint32(32);
    data.WriteUInt64Vector({64});
    data.WriteUint32(static_cast<uint32_t>(HDRMode::HDR_MODE_BUTT));
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_CreateVirtualScreen_HdrMode_Test003
 * @tc.desc: Test CREATE_VIRTUAL_SCREEN stub rejects a parcel that ends before the hdrMode field
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_CreateVirtualScreen_HdrMode_Test003, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::CREATE_VIRTUAL_SCREEN);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("name");
    data.WriteUint32(1920);
    data.WriteUint32(1080);
    data.WriteBool(false);
    data.WriteUint64(64);
    data.WriteUint32(32);
    data.WriteUInt64Vector({64});
    // hdrMode is intentionally omitted; ReadUint32 fails so the stub returns ERR_INVALID_DATA.
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: SetAsMainScreenTest001
 * @tc.desc: Test SetAsMainScreen
 * @tc.type: FUNC
 * @tc.require: #23043
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetAsMainScreenTest001, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t interfaceCode = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_AS_MAIN_SCREEN);

    // case 1: only write descriptor
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        auto res = connectionStub_->OnRemoteRequest(interfaceCode, data, reply, option);
        EXPECT_NE(res, ERR_NONE);
    }

    // case 2: write descriptor and screenId
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        ScreenId id = 0;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data.WriteUint64(id);
        auto res = connectionStub_->OnRemoteRequest(interfaceCode, data, reply, option);
        EXPECT_NE(res, ERR_NONE);
    }

    // case 3: write descriptor, screenId and isMainScreen
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        ScreenId id = 0;
        bool isMainScreen = true;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data.WriteUint64(id);
        data.WriteBool(isMainScreen);
        auto res = connectionStub_->OnRemoteRequest(interfaceCode, data, reply, option);
        EXPECT_EQ(res, ERR_NONE);
    }

    // case 4: reply write failed
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        ScreenId id = 0;
        bool isMainScreen = true;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data.WriteUint64(id);
        data.WriteBool(isMainScreen);
        reply.writable_ = false;
        reply.data_ = nullptr;
        auto res = connectionStub_->OnRemoteRequest(interfaceCode, data, reply, option);
        EXPECT_NE(res, ERR_NONE);
    }
}

/**
 * @tc.name: SetAsMainScreenTest002
 * @tc.desc: Test SetAsMainScreen with screenManagerAgent null
 * @tc.type: FUNC
 * @tc.require: #23043
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetAsMainScreenTest002, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    ScreenId id = 0;
    int32_t res = connection->SetAsMainScreen(id, false);

    // restore
    connection->screenManagerAgent_ = screenManagerAgent;
    EXPECT_NE(res, StatusCode::SUCCESS);
}

/**
 * @tc.name: GetMainScreenIdTest001
 * @tc.desc: Test GetMainScreenId
 * @tc.type: FUNC
 * @tc.require: #23043
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetMainScreenIdTest001, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t interfaceCode = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_MAIN_SCREEN);

    // case 1: only write descriptor
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        auto res = connectionStub_->OnRemoteRequest(interfaceCode, data, reply, option);
        EXPECT_EQ(res, ERR_NONE);
    }

    // case 2: reply write failed
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        reply.writable_ = false;
        reply.data_ = nullptr;
        auto res = connectionStub_->OnRemoteRequest(interfaceCode, data, reply, option);
        EXPECT_NE(res, ERR_NONE);
    }
}

/**
 * @tc.name: GetMainScreenIdTest002
 * @tc.desc: Test GetMainScreenId with screenManagerAgent null
 * @tc.type: FUNC
 * @tc.require: #23043
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetMainScreenIdTest002, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    ScreenId screenId = connection->GetMainScreenId();

    // restore
    connection->screenManagerAgent_ = screenManagerAgent;
    EXPECT_NE(screenId, StatusCode::SUCCESS);
}

/**
 * @tc.name: RemoveVirtualScreenWhiteList001
 * @tc.desc: Test RemoveVirtualScreenWhiteList
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RemoveVirtualScreenWhiteList001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    // REMOVE_VIRTUAL_SCREEN_WHITELIST is restricted to foundation calling, mock the caller uid
    constexpr uint32_t FOUNDATION_UID = 5523;
    BinderInvoker *invoker = new BinderInvoker();
    invoker->status_ = IRemoteInvoker::ACTIVE_INVOKER;
    invoker->callerUid_ = FOUNDATION_UID;
    IPCThreadSkeleton *current = IPCThreadSkeleton::GetCurrent();
    current->invokers_[IRemoteObject::IF_PROT_DEFAULT] = invoker;
    ASSERT_EQ(OHOS::IPCSkeleton::GetCallingUid(), FOUNDATION_UID);

    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REMOVE_VIRTUAL_SCREEN_WHITELIST);
    ScreenId id = INVALID_SCREEN_ID;
    std::vector<NodeId> whiteList;

    MessageParcel data1;
    data1.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data1, reply, option);
    EXPECT_NE(res, ERR_NONE);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint64(id);
    data2.WriteUInt64Vector(whiteList);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_NONE);

    // remove the invoker
    current->invokers_[IRemoteObject::IF_PROT_DEFAULT] = nullptr;
    delete invoker;
}

/**
 * @tc.name: SetVirtualScreenBlackListTest001
 * @tc.desc: Test SetVirtualScreenBlackList
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetVirtualScreenBlackListTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_BLACKLIST);
    ScreenId id = INVALID_SCREEN_ID;
    std::vector<NodeId> blackList;

    MessageParcel data1;
    data1.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data1, reply, option);
    EXPECT_NE(res, ERR_NONE);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint64(id);
    data2.WriteUInt64Vector(blackList);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: SetVirtualScreenBlackListTest002
 * @tc.desc: Test SetVirtualScreenBlackList when screenManagerAgent_ is nullptr
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetVirtualScreenBlackListTest002, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->screenManagerAgent_, nullptr);

    std::vector<NodeId> blackList;
    auto res = connection->SetVirtualScreenBlackList(INVALID_SCREEN_ID, blackList);
    ASSERT_EQ(res, ERR_OK);

    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    res = connection->SetVirtualScreenBlackList(INVALID_SCREEN_ID, blackList);
    EXPECT_EQ(res, StatusCode::SCREEN_NOT_FOUND);

    // restore screenManagerAgent
    connection->screenManagerAgent_ = screenManagerAgent;
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
}

/**
 * @tc.name: GetDefaultScreenIdTest002
 * @tc.desc: Test GetDefaultScreenId when screenManagerAgent_ is nullptr
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetDefaultScreenIdTest002, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->screenManagerAgent_, nullptr);

    ScreenId screenId = INVALID_SCREEN_ID;
    auto res = connection->GetDefaultScreenId(screenId);
    ASSERT_EQ(res, ERR_OK);

    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    res = connection->GetDefaultScreenId(screenId);
    EXPECT_EQ(res, ERR_INVALID_OPERATION);

    // restore screenManagerAgent
    connection->screenManagerAgent_ = screenManagerAgent;
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
}

/**
 * @tc.name: CreateVirtualScreenTest001
 * @tc.desc: Test CreateVirtualScreen when screenManagerAgent_ is nullptr
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSClientToServiceConnectionStubTest, CreateVirtualScreenTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->screenManagerAgent_, nullptr);

    string name;
    uint32_t width = 0;
    uint32_t height = 0;
    ScreenId associatedScreenId = 0;
    int32_t flags = 0;
    std::vector<NodeId> whiteList;

    int32_t errorCode = StatusCode::SUCCESS;
    RSVirtualScreenOption option;
    option.name = name;
    option.width = width;
    option.height = height;
    option.surface = nullptr;
    option.associatedScreenId = associatedScreenId;
    option.flags = flags;
    option.whiteList = whiteList;
    auto res = connection->CreateVirtualScreen(option, errorCode);
    ASSERT_NE(res, 0);
    option.width = 65537;
    option.height = 65537;
    res = connection->CreateVirtualScreen(option, errorCode);
    ASSERT_EQ(res, INVALID_SCREEN_ID);

    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    res = connection->CreateVirtualScreen(option, errorCode);
    EXPECT_EQ(res, INVALID_SCREEN_ID);

    // restore screenManagerAgent
    connection->screenManagerAgent_ = screenManagerAgent;
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
}

/**
 * @tc.name: AddVirtualScreenBlackListTest001
 * @tc.desc: Test AddVirtualScreenBlackList when screenManagerAgent_ is nullptr
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSClientToServiceConnectionStubTest, AddVirtualScreenBlackListTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->screenManagerAgent_, nullptr);

    std::vector<NodeId> blackList;
    int32_t repCode = 0;
    auto res = connection->AddVirtualScreenBlackList(INVALID_SCREEN_ID, blackList, repCode);
    ASSERT_EQ(res, ERR_OK);

    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    res = connection->AddVirtualScreenBlackList(INVALID_SCREEN_ID, blackList, repCode);
    EXPECT_EQ(res, ERR_INVALID_VALUE);

    // restore screenManagerAgent
    connection->screenManagerAgent_ = screenManagerAgent;
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
}

/**
 * @tc.name: RemoveVirtualScreenBlackListTest001
 * @tc.desc: Test RemoveVirtualScreenBlackList when screenManagerAgent_ is nullptr
 * @tc.type: FUNC
 * @tc.require: issue21114
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RemoveVirtualScreenBlackListTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->screenManagerAgent_, nullptr);

    std::vector<NodeId> blackList;
    int32_t repCode = 0;
    auto res = connection->RemoveVirtualScreenBlackList(INVALID_SCREEN_ID, blackList, repCode);
    ASSERT_EQ(res, ERR_OK);

    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    res = connection->RemoveVirtualScreenBlackList(INVALID_SCREEN_ID, blackList, repCode);
    EXPECT_EQ(res, ERR_INVALID_VALUE);

    // restore screenManagerAgent
    connection->screenManagerAgent_ = screenManagerAgent;
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
}

/**
 * @tc.name: SetVirtualScreenCursorModeTest001
 * @tc.desc: Test SET_VIRTUAL_SCREEN_CURSOR_MODE parcel parsing and mode range check in OnRemoteRequest
 * @tc.type: FUNC
 * @tc.require: issue20886
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetVirtualScreenCursorModeTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_CURSOR_MODE);
    ScreenId id = INVALID_SCREEN_ID;

    // case 1: interface token only, ReadUint64 fails
    MessageParcel data1;
    data1.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data1, reply, option);
    EXPECT_NE(res, ERR_NONE);

    // case 2: truncated parcel carrying no uint8, ReadUint8 fails instead of being taken as 0
    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint64(id);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_NE(res, ERR_NONE);

    // case 3: mode out of range is rejected before reaching the screen manager
    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteUint64(id);
    data3.WriteUint8(static_cast<uint8_t>(RSVirtualScreenCursorMode::MODE_MAX));
    res = connectionStub_->OnRemoteRequest(code, data3, reply, option);
    EXPECT_NE(res, ERR_NONE);

    // case 4: complete parcel
    MessageParcel data4;
    data4.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data4.WriteUint64(id);
    data4.WriteUint8(static_cast<uint8_t>(RSVirtualScreenCursorMode::HIDE));
    res = connectionStub_->OnRemoteRequest(code, data4, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: SetVirtualScreenCursorModeTest002
 * @tc.desc: Test SetVirtualScreenCursorMode when screenManagerAgent_ of connection is nullptr
 * @tc.type: FUNC
 * @tc.require: issue20886
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetVirtualScreenCursorModeTest002, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);

    ScreenId screenId = INVALID_SCREEN_ID;
    int32_t repCode = StatusCode::SUCCESS;

    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    auto res = connection->SetVirtualScreenCursorMode(screenId, RSVirtualScreenCursorMode::HIDE, repCode);
    ASSERT_EQ(res, ERR_INVALID_VALUE);
    ASSERT_EQ(repCode, StatusCode::SCREEN_NOT_FOUND);

    // restore screenManagerAgent
    connection->screenManagerAgent_ = screenManagerAgent;
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
}

/**
 * @tc.name: SetVirtualScreenCursorModeRepCodeSuccessTest001
 * @tc.desc: Test the repCode SUCCESS branch of every cursor mode in OnRemoteRequest
 * @tc.type: FUNC
 * @tc.require: issue26241
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetVirtualScreenCursorModeRepCodeSuccessTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel reply;
    MessageOption option;
    auto code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIRTUAL_SCREEN_CURSOR_MODE);

    // case 1: HIDE on the registered screen, repCode is SUCCESS
    MessageParcel data1;
    data1.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data1.WriteUint64(screenId_);
    data1.WriteUint8(static_cast<uint8_t>(RSVirtualScreenCursorMode::HIDE));
    auto res = connectionStub_->OnRemoteRequest(code, data1, reply, option);
    EXPECT_EQ(res, ERR_NONE);

    // case 2: FORCE_RENDER on the registered screen, repCode is SUCCESS
    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint64(screenId_);
    data2.WriteUint8(static_cast<uint8_t>(RSVirtualScreenCursorMode::FORCE_RENDER));
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_NONE);

    // restore the screen state to the default mode
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    int32_t repCode = StatusCode::SUCCESS;
    connection->SetVirtualScreenCursorMode(screenId_, RSVirtualScreenCursorMode::DEFAULT, repCode);
    EXPECT_EQ(repCode, StatusCode::SUCCESS);
}

/**
 * @tc.name: AddVirtualScreenBlackListRepCodeSuccessTest001
 * @tc.desc: Test ADD_VIRTUAL_SCREEN_BLACKLIST repCode SUCCESS branch in OnRemoteRequest
 * @tc.type: FUNC
 * @tc.require: issue26241
 */
HWTEST_F(RSClientToServiceConnectionStubTest, AddVirtualScreenBlackListRepCodeSuccessTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ADD_VIRTUAL_SCREEN_BLACKLIST);

    // the registered screen exists, AddBlackList returns SUCCESS
    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(screenId_);
    std::vector<NodeId> blackList { 1 };
    data.WriteUInt64Vector(blackList);
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_NONE);

    // remove the added node to restore the screen state
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    int32_t repCode = StatusCode::SUCCESS;
    connection->RemoveVirtualScreenBlackList(screenId_, blackList, repCode);
    EXPECT_EQ(repCode, StatusCode::SUCCESS);
}

/**
 * @tc.name: RemoveVirtualScreenBlackListRepCodeSuccessTest001
 * @tc.desc: Test REMOVE_VIRTUAL_SCREEN_BLACKLIST repCode SUCCESS branch in OnRemoteRequest
 * @tc.type: FUNC
 * @tc.require: issue26241
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RemoveVirtualScreenBlackListRepCodeSuccessTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);

    // prepare: add one node into the blacklist of the registered screen
    std::vector<NodeId> blackList { 1 };
    int32_t repCode = StatusCode::SUCCESS;
    connection->AddVirtualScreenBlackList(screenId_, blackList, repCode);
    ASSERT_EQ(repCode, StatusCode::SUCCESS);

    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::REMOVE_VIRTUAL_SCREEN_BLACKLIST);
    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(screenId_);
    data.WriteUInt64Vector(blackList);
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: AddRemoveVirtualScreenWhiteListRepCodeSuccessTest001
 * @tc.desc: Test ADD/REMOVE_VIRTUAL_SCREEN_WHITELIST repCode SUCCESS branch in OnRemoteRequest
 * @tc.type: FUNC
 * @tc.require: issue26241
 */
HWTEST_F(RSClientToServiceConnectionStubTest, AddRemoveVirtualScreenWhiteListRepCodeSuccessTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    // whitelist interfaces are restricted to foundation calling, mock the caller uid
    constexpr uint32_t FOUNDATION_UID = 5523;
    BinderInvoker *invoker = new BinderInvoker();
    invoker->status_ = IRemoteInvoker::ACTIVE_INVOKER;
    invoker->callerUid_ = FOUNDATION_UID;
    IPCThreadSkeleton *current = IPCThreadSkeleton::GetCurrent();
    current->invokers_[IRemoteObject::IF_PROT_DEFAULT] = invoker;
    ASSERT_EQ(OHOS::IPCSkeleton::GetCallingUid(), FOUNDATION_UID);

    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    // width/height use a valid value so that ValidateVirtualScreenLimits passes and a real
    // virtualScreenId is returned, otherwise the subsequent whitelist IPC would be skipped.
    RSVirtualScreenOption vsOption;
    vsOption.name = "ut_whitelist";
    vsOption.width = 100;
    vsOption.height = 100;
    vsOption.associatedScreenId = INVALID_SCREEN_ID;
    int32_t errorCode = StatusCode::SUCCESS;
    ScreenId virtualScreenId = connection->CreateVirtualScreen(vsOption, errorCode);
    ASSERT_NE(virtualScreenId, INVALID_SCREEN_ID);

    MessageParcel reply;
    MessageOption option;
    std::vector<NodeId> whiteList { 1 };

    MessageParcel addData;
    addData.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    addData.WriteUint64(virtualScreenId);
    addData.WriteUInt64Vector(whiteList);
    uint32_t addCode = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ADD_VIRTUAL_SCREEN_WHITELIST);
    auto res = connectionStub_->OnRemoteRequest(addCode, addData, reply, option);
    EXPECT_EQ(res, ERR_NONE);

    MessageParcel removeData;
    removeData.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    removeData.WriteUint64(virtualScreenId);
    removeData.WriteUInt64Vector(whiteList);
    uint32_t removeCode =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REMOVE_VIRTUAL_SCREEN_WHITELIST);
    res = connectionStub_->OnRemoteRequest(removeCode, removeData, reply, option);
    EXPECT_EQ(res, ERR_NONE);

    connection->CleanVirtualScreens();
    // remove the invoker
    current->invokers_[IRemoteObject::IF_PROT_DEFAULT] = nullptr;
    delete invoker;
}

/**
 * @tc.name: SetScreenActiveRectTest001
 * @tc.desc: Test SetScreenActiveRect when data is invalid
 * @tc.type: FUNC
 * @tc.require: issueICSPON
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenActiveRectTest001, TestSize.Level1)
{
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_ACTIVE_RECT);
    MessageParcel data1;
    data1.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data1.WriteUint64(0);
    int ret = connectionStub_->OnRemoteRequest(code, data1, reply, option);
    ASSERT_EQ(ret, ERR_INVALID_DATA);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint64(0);
    data2.WriteInt32(0);
    ret = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    ASSERT_EQ(ret, ERR_INVALID_DATA);

    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteUint64(0);
    data3.WriteInt32(0);
    data3.WriteInt32(0);
    ret = connectionStub_->OnRemoteRequest(code, data3, reply, option);
    ASSERT_EQ(ret, ERR_INVALID_DATA);

    MessageParcel data4;
    data4.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data4.WriteUint64(0);
    data4.WriteInt32(0);
    data4.WriteInt32(0);
    data4.WriteInt32(0);
    ret = connectionStub_->OnRemoteRequest(code, data4, reply, option);
    ASSERT_EQ(ret, ERR_INVALID_DATA);

    MessageParcel data5;
    data5.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data5.WriteUint64(0);
    data5.WriteInt32(0);
    data5.WriteInt32(0);
    data5.WriteInt32(0);
    data5.WriteInt32(0);
    ret = connectionStub_->OnRemoteRequest(code, data5, reply, option);
    ASSERT_EQ(ret, ERR_NONE);
}

/**
 * @tc.name: SetScreenActiveRectTest002
 * @tc.desc: Test SetScreenActiveRect when hgmContext is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenActiveRectTest002, TestSize.Level1)
{
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_ACTIVE_RECT);
    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    data.WriteInt32(0);
    data.WriteInt32(0);
    data.WriteInt32(0);
    data.WriteInt32(0);

    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    auto orgHgmContext = connection->hgmContext_;
    connection->hgmContext_ = nullptr;

    int ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(ret, ERR_NONE);

    connection->hgmContext_ = orgHgmContext;
}

/**
 * @tc.name: GetDefaultScreenIdTest001
 * @tc.desc: Test GetDefaultScreenId when data is invalid
 * @tc.type: FUNC
 * @tc.require: issueICSPON
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetDefaultScreenIdTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_DEFAULT_SCREEN_ID);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    reply.writable_ = false;
    reply.data_ = nullptr;
    int ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(ret, ERR_INVALID_REPLY);
}

/**
 * @tc.name: GetActiveScreenIdTest001
 * @tc.desc: Test GetActiveScreenId when data is invalid
 * @tc.type: FUNC
 * @tc.require: issueICSPON
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetActiveScreenIdTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_ACTIVE_SCREEN_ID);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    reply.writable_ = false;
    reply.data_ = nullptr;
    int ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(ret, ERR_INVALID_REPLY);
}

/**
 * @tc.name: GetAllScreenIdsTest001
 * @tc.desc: Test GetAllScreenIds when data is invalid
 * @tc.type: FUNC
 * @tc.require: issueICSPON
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetAllScreenIdsTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_ALL_SCREEN_IDS);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    reply.writable_ = false;
    reply.data_ = nullptr;
    int ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(ret, ERR_INVALID_REPLY);
}

/**
 * @tc.name: SetScreenBacklightTest001
 * @tc.desc: Test SetScreenBacklight when data is invalid
 * @tc.type: FUNC
 * @tc.require: issueICSPON
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenBacklightTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_BACK_LIGHT);
    RsScreenBrightnessData brightnessData(0, 1000);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    RSMarshallingHelper::Marshalling(data, brightnessData);
    int ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(ret, ERR_NONE);
}

/**
 * @tc.name: GetScreenActiveModeTest001
 * @tc.desc: Test GetScreenActiveMode when data is invalid
 * @tc.type: FUNC
 * @tc.require: issueICSPON
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenActiveModeTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_ACTIVE_MODE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    int ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(ret, ERR_NONE);
}

/**
 * @tc.name: GetScreenSupportedModesTest001
 * @tc.desc: Test GetScreenSupportedModes when data is invalid
 * @tc.type: FUNC
 * @tc.require: issueICSPON
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenSupportedModesTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_MODES);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    reply.writable_ = false;
    reply.data_ = nullptr;
    int ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(ret, ERR_INVALID_REPLY);
}

/**
 * @tc.name: GetScreenCapabilityTest001
 * @tc.desc: Test GetScreenCapability when data is invalid
 * @tc.type: FUNC
 * @tc.require: issueICSPON
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenCapabilityTest001, TestSize.Level1)
{
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_CAPABILITY);
    MessageParcel data1;
    data1.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    int ret = connectionStub_->OnRemoteRequest(code, data1, reply, option);
    ASSERT_EQ(ret, ERR_INVALID_DATA);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint64(0);
    ret = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    ASSERT_EQ(ret, ERR_NONE);

    MessageParcel data3;
    MessageParcel reply1;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteUint64(0);
    reply1.writable_ = false;
    reply1.data_ = nullptr;
    ret = connectionStub_->OnRemoteRequest(code, data3, reply1, option);
    ASSERT_EQ(ret, ERR_INVALID_REPLY);
}

/**
 * @tc.name: GetScreenPowerStatusTest001
 * @tc.desc: Test GetScreenPowerStatus when data is invalid
 * @tc.type: FUNC
 * @tc.require: issueICSPON
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenPowerStatusTest001, TestSize.Level1)
{
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_POWER_STATUS);
    MessageParcel data1;
    data1.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    int ret = connectionStub_->OnRemoteRequest(code, data1, reply, option);
    ASSERT_EQ(ret, ERR_INVALID_DATA);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint64(0);
    ret = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    ASSERT_EQ(ret, ERR_NONE);

    MessageParcel reply1;
    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteUint64(0);
    reply1.writable_ = false;
    reply1.data_ = nullptr;
    ret = connectionStub_->OnRemoteRequest(code, data3, reply1, option);
    ASSERT_EQ(ret, ERR_INVALID_REPLY);
}

/**
 * @tc.name: GetScreenBacklightTest001
 * @tc.desc: Test GetScreenBacklight when data is invalid
 * @tc.type: FUNC
 * @tc.require: issueICSPON
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenBacklightTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_BACK_LIGHT);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    int ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(ret, ERR_NONE);

    MessageParcel reply1;
    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint64(0);
    reply1.writable_ = false;
    reply1.data_ = nullptr;
    ret = connectionStub_->OnRemoteRequest(code, data2, reply1, option);
    ASSERT_EQ(ret, ERR_INVALID_REPLY);
}

/**
 * @tc.name: GetScreenDataTest001
 * @tc.desc: Test GetScreenData when data is invalid
 * @tc.type: FUNC
 * @tc.require: issueICSPON
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenDataTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_DATA);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    int ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(ret, ERR_NONE);

    MessageParcel data1;
    MessageParcel reply1;
    data1.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data1.WriteUint64(0);
    reply1.writable_ = false;
    reply1.data_ = nullptr;
    ret = connectionStub_->OnRemoteRequest(code, data1, reply1, option);
    ASSERT_EQ(ret, ERR_INVALID_REPLY);
}

/**
 * @tc.name: SetScreenOffsetTest001
 * @tc.desc: Test SetScreenOffset when data is invalid
 * @tc.type: FUNC
 * @tc.require: issueICSPON
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenOffsetTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_OFFSET);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    data.WriteInt32(100);
    data.WriteInt32(100);
    int ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(ret, ERR_NONE);
}

/**
 * @tc.name: GetDisplayIdentificationDataTest001
 * @tc.desc: Test GetDisplayIdentificationData when data is invalid
 * @tc.type: FUNC
 * @tc.require: issueICSPON
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetDisplayIdentificationDataTest001, TestSize.Level1)
{
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_DISPLAY_IDENTIFICATION_DATA);
    MessageParcel data1;
    data1.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    int ret = connectionStub_->OnRemoteRequest(code, data1, reply, option);
    ASSERT_EQ(ret, ERR_INVALID_DATA);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint64(0);
    ret = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    ASSERT_EQ(ret, ERR_NONE);

    MessageParcel data3;
    MessageParcel reply1;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteUint64(0);
    reply1.writable_ = false;
    reply1.data_ = nullptr;
    ret = connectionStub_->OnRemoteRequest(code, data3, reply1, option);
    ASSERT_EQ(ret, IPC_STUB_WRITE_PARCEL_ERR);
}

/**
 * @tc.name: SetScreenOffsetTest001
 * @tc.desc: Test SetScreenOffset when data is invalid
 * @tc.type: FUNC
 * @tc.require: issueICSPON
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenOffsettTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_ACTIVE_RECT);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    int ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(ret, ERR_INVALID_DATA);

    data.WriteInt32(1000);
    data.WriteInt32(1000);
    ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(ret, ERR_INVALID_STATE);
}

/**
 * @tc.name: NotifyAppStrategyConfigChangeEventTest
 * @tc.desc: Test NotifyAppStrategyConfigChangeEvent
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, NotifyAppStrategyConfigChangeEventTest, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_APP_STRATEGY_CONFIG_CHANGE_EVENT);
    std::string pkgName = "testpkg";
    uint32_t listSize = 1;
    uint32_t errListSize = 100;
    std::string key = "testkey";
    std::string value = "testvalue";
    MessageParcel reply;
    MessageOption option;

    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteString(pkgName);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteString(pkgName);
    data3.WriteUint32(errListSize);
    res = connectionStub_->OnRemoteRequest(code, data3, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data5;
    data5.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data5.WriteString(pkgName);
    data5.WriteUint32(listSize);
    data5.WriteString(key);
    res = connectionStub_->OnRemoteRequest(code, data5, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data6;
    data6.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data6.WriteString(pkgName);
    data6.WriteUint32(listSize);
    data6.WriteString(key);
    data6.WriteString(value);
    res = connectionStub_->OnRemoteRequest(code, data6, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: NotifySoftVsyncRateDiscountEventTest
 * @tc.desc: Test NotifySoftVsyncRateDiscountEvent
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, NotifySoftVsyncRateDiscountEventTest, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_SOFT_VSYNC_RATE_DISCOUNT_EVENT);
    uint32_t pid = 0;
    std::string name = "test";
    uint32_t rateDiscount = 0;
    MessageParcel reply;
    MessageOption option;

    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint32(pid);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteUint32(pid);
    data3.WriteString(name);
    res = connectionStub_->OnRemoteRequest(code, data3, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data4;
    data4.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data4.WriteUint32(pid);
    data4.WriteString(name);
    data4.WriteUint32(rateDiscount);
    connectionStub_->OnRemoteRequest(code, data4, reply, option);
}

/**
 * @tc.name: SetWindowExpectedRefreshRateTest001
 * @tc.desc: Test SetWindowExpectedRefreshRate
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetWindowExpectedRefreshRateTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_WINDOW_EXPECTED_BY_WINDOW_ID);
    uint32_t mapSize = 1;
    uint32_t errMapSize = 200;
    uint64_t windowId = 0;
    std::string eventName = "testEvent";
    bool eventStatus = false;
    MessageParcel reply;
    MessageOption option;
    
    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint32(errMapSize);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteUint32(mapSize);
    res = connectionStub_->OnRemoteRequest(code, data3, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data4;
    data4.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data4.WriteUint32(mapSize);
    data4.WriteUint64(windowId);
    res = connectionStub_->OnRemoteRequest(code, data4, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data5;
    data5.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data5.WriteUint32(mapSize);
    data5.WriteUint64(windowId);
    data5.WriteString(eventName);
    res = connectionStub_->OnRemoteRequest(code, data5, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data6;
    data6.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data6.WriteUint32(mapSize);
    data6.WriteUint64(windowId);
    data6.WriteString(eventName);
    data6.WriteBool(eventStatus);
    res = connectionStub_->OnRemoteRequest(code, data6, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetWindowExpectedRefreshRateTest002
 * @tc.desc: Test SetWindowExpectedRefreshRate
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetWindowExpectedRefreshRateTest002, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_WINDOW_EXPECTED_BY_WINDOW_ID);
    uint32_t mapSize = 1;
    uint64_t windowId = 0;
    std::string eventName = "testEvent";
    bool eventStatus = false;
    uint32_t minRefreshRate = 60;
    uint32_t maxRefreshRate = 120;
    std::string description = "test";
    MessageParcel reply;
    MessageOption option;

    MessageParcel data7;
    data7.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data7.WriteUint32(mapSize);
    data7.WriteUint64(windowId);
    data7.WriteString(eventName);
    data7.WriteBool(eventStatus);
    data7.WriteUint32(minRefreshRate);
    auto res = connectionStub_->OnRemoteRequest(code, data7, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data8;
    data8.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data8.WriteUint32(mapSize);
    data8.WriteUint64(windowId);
    data8.WriteString(eventName);
    data8.WriteBool(eventStatus);
    data8.WriteUint32(minRefreshRate);
    data8.WriteUint32(maxRefreshRate);
    res = connectionStub_->OnRemoteRequest(code, data8, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data9;
    data9.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data9.WriteUint32(mapSize);
    data9.WriteUint64(windowId);
    data9.WriteString(eventName);
    data9.WriteBool(eventStatus);
    data9.WriteUint32(minRefreshRate);
    data9.WriteUint32(maxRefreshRate);
    data9.WriteString(description);
    res = connectionStub_->OnRemoteRequest(code, data9, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: SetWindowExpectedRefreshRateTest003
 * @tc.desc: Test SetWindowExpectedRefreshRate
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetWindowExpectedRefreshRateTest003, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_WINDOW_EXPECTED_BY_VSYNC_NAME);
    uint32_t mapSize = 1;
    uint32_t errMapSize = 200;
    std::string vsyncName = "testVsync";
    std::string eventName = "testEvent";
    bool eventStatus = false;
    MessageParcel reply;
    MessageOption option;

    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint32(errMapSize);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteUint32(mapSize);
    res = connectionStub_->OnRemoteRequest(code, data3, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data4;
    data4.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data4.WriteUint32(mapSize);
    data4.WriteString(vsyncName);
    res = connectionStub_->OnRemoteRequest(code, data4, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data5;
    data5.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data5.WriteUint32(mapSize);
    data5.WriteString(vsyncName);
    data5.WriteString(eventName);
    res = connectionStub_->OnRemoteRequest(code, data5, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data6;
    data6.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data6.WriteUint32(mapSize);
    data6.WriteString(vsyncName);
    data6.WriteString(eventName);
    data6.WriteBool(eventStatus);
    res = connectionStub_->OnRemoteRequest(code, data6, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetWindowExpectedRefreshRateTest004
 * @tc.desc: Test SetWindowExpectedRefreshRate
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetWindowExpectedRefreshRateTest004, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_WINDOW_EXPECTED_BY_VSYNC_NAME);
    uint32_t mapSize = 1;
    std::string vsyncName = "testVsync";
    std::string eventName = "testEvent";
    bool eventStatus = false;
    uint32_t minRefreshRate = 60;
    uint32_t maxRefreshRate = 120;
    std::string description = "test";
    MessageParcel reply;
    MessageOption option;

    MessageParcel data7;
    data7.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data7.WriteUint32(mapSize);
    data7.WriteString(vsyncName);
    data7.WriteString(eventName);
    data7.WriteBool(eventStatus);
    data7.WriteUint32(minRefreshRate);
    auto res = connectionStub_->OnRemoteRequest(code, data7, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data8;
    data8.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data8.WriteUint32(mapSize);
    data8.WriteString(vsyncName);
    data8.WriteString(eventName);
    data8.WriteBool(eventStatus);
    data8.WriteUint32(minRefreshRate);
    data8.WriteUint32(maxRefreshRate);
    res = connectionStub_->OnRemoteRequest(code, data8, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data9;
    data9.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data9.WriteUint32(mapSize);
    data9.WriteString(vsyncName);
    data9.WriteString(eventName);
    data9.WriteBool(eventStatus);
    data9.WriteUint32(minRefreshRate);
    data9.WriteUint32(maxRefreshRate);
    data9.WriteString(description);
    res = connectionStub_->OnRemoteRequest(code, data9, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: GetBackgroundRebuildEnabled001
 * @tc.desc: Test GET_BACKGROUND_REBUILD_ENABLED success path
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetBackgroundRebuildEnabled001, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_BACKGROUND_REBUILD_ENABLED);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: GetBackgroundRebuildEnabled002
 * @tc.desc: Test GET_BACKGROUND_REBUILD_ENABLED when reply.WriteUint8 fails
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetBackgroundRebuildEnabled002, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    
    SetLeftSize(reply, 0);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_BACKGROUND_REBUILD_ENABLED);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_REPLY);
}

/**
 * @tc.name: SetRefreshRateModeTest
 * @tc.desc: Test SetRefreshRateMode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetRefreshRateModeTest, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::SET_REFRESH_RATE_MODE);
    MessageParcel reply;
    MessageOption option;
    
    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    int32_t mode = 0;
    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteInt32(mode);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: SyncFrameRateRangeTest001
 * @tc.desc: Test SyncFrameRateRange
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SyncFrameRateRangeTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SYNC_FRAME_RATE_RANGE);
    uint64_t frameRateLinkerId = static_cast<uint64_t>(getpid()) << 32;
    uint32_t min = 0;
    uint32_t max = 0;
    uint32_t preferred = 0;
    MessageParcel reply;
    MessageOption option;

    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteInt64(frameRateLinkerId);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteUint64(frameRateLinkerId);
    data3.WriteUint32(min);
    res = connectionStub_->OnRemoteRequest(code, data3, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data4;
    data4.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data4.WriteUint64(frameRateLinkerId);
    data4.WriteUint32(min);
    data4.WriteUint32(max);
    res = connectionStub_->OnRemoteRequest(code, data4, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data5;
    data5.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data5.WriteUint64(frameRateLinkerId);
    data5.WriteUint32(min);
    data5.WriteUint32(max);
    data5.WriteUint32(preferred);
    res = connectionStub_->OnRemoteRequest(code, data5, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data6;
    frameRateLinkerId = 0;
    data6.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data6.WriteUint64(frameRateLinkerId);
    res = connectionStub_->OnRemoteRequest(code, data6, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SyncFrameRateRangeTest002
 * @tc.desc: Test SyncFrameRateRange
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SyncFrameRateRangeTest002, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SYNC_FRAME_RATE_RANGE);
    
    uint64_t frameRateLinkerId = static_cast<uint64_t>(getpid()) << 32;
    uint32_t min = 0;
    uint32_t max = 0;
    uint32_t preferred = 0;
    uint32_t type = 0;
    int32_t animatorExpectedFrameRate = 0;
    MessageParcel reply;
    MessageOption option;

    MessageParcel data6;
    data6.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data6.WriteUint64(frameRateLinkerId);
    data6.WriteUint32(min);
    data6.WriteUint32(max);
    data6.WriteUint32(preferred);
    data6.WriteUint32(type);
    auto res = connectionStub_->OnRemoteRequest(code, data6, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data7;
    data7.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data7.WriteUint64(frameRateLinkerId);
    data7.WriteUint32(min);
    data7.WriteUint32(max);
    data7.WriteUint32(preferred);
    data7.WriteUint32(type);
    data7.WriteInt32(animatorExpectedFrameRate);
    res = connectionStub_->OnRemoteRequest(code, data7, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: RegisterHgmConfigChangeCallbackTest
 * @tc.desc: Test RegisterHgmConfigChangeCallback
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterHgmConfigChangeCallbackTest, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REGISTER_HGM_CFG_CALLBACK);
    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    sptr<RSIHgmConfigChangeCallback> callback = iface_cast<RSIHgmConfigChangeCallback>(remoteObject);
    MessageParcel reply;
    MessageOption option;

    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_NULL_OBJECT);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteRemoteObject(callback->AsObject());
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: RegisterHgmRefreshRateModeChangeCallbackTest
 * @tc.desc: Test RegisterHgmRefreshRateModeChangeCallback
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterHgmRefreshRateModeChangeCallbackTest, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REFRESH_RATE_MODE_CHANGE_CALLBACK);
    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    sptr<RSIHgmConfigChangeCallback> callback = iface_cast<RSIHgmConfigChangeCallback>(remoteObject);

    MessageParcel reply;
    MessageOption option;
    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_NULL_OBJECT);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteRemoteObject(callback->AsObject());
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: RegisterHgmRefreshRateUpdateCallbackTest
 * @tc.desc: Test RegisterHgmRefreshRateUpdateCallback
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterHgmRefreshRateUpdateCallbackTest, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REFRESH_RATE_UPDATE_CALLBACK);
    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    sptr<RSIHgmConfigChangeCallback> rsIHgmConfigChangeCallback_ = iface_cast<RSIHgmConfigChangeCallback>(remoteObject);
    bool readRemoteObject = false;
    MessageParcel reply;
    MessageOption option;
    
    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteBool(readRemoteObject);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_NONE);

    readRemoteObject = true;
    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteBool(readRemoteObject);
    res = connectionStub_->OnRemoteRequest(code, data3, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    readRemoteObject = true;
    MessageParcel data4;
    data4.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data4.WriteBool(readRemoteObject);
    data4.WriteRemoteObject(rsIHgmConfigChangeCallback_->AsObject());
    res = connectionStub_->OnRemoteRequest(code, data4, reply, option);
    EXPECT_EQ(res, ERR_NONE);

    MessageParcel data5;
    data5.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data5.WriteBool(readRemoteObject);
    data5.WriteRemoteObject(nullptr);
    res = connectionStub_->OnRemoteRequest(code, data5, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: NotifyPackageEventTest001
 * @tc.desc: Test NotifyPackageEvent
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, NotifyPackageEventTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_PACKAGE_EVENT);
    uint32_t listSize = 1;
    uint32_t errListSize = 100;
    std::string package = "test:1:1";
    MessageParcel reply;
    MessageOption option;

    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint32(errListSize);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_INVALID_STATE);

    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteUint32(listSize);
    res = connectionStub_->OnRemoteRequest(code, data3, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
}

/**
* @tc.name: NotifyPackageEventTest002
* @tc.desc: Test NotifyPackageEvent when mainThread_ is nullptr
* @tc.type: FUNC
* @tc.require: issue
*/
HWTEST_F(RSClientToServiceConnectionStubTest, NotifyPackageEventTest002, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_PACKAGE_EVENT);
    uint32_t listSize = 1;
    std::string package = "test:1:1";
    MessageParcel reply;
    MessageOption option;
    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(listSize);
    connectionStub_->OnRemoteRequest(code, data, reply, option);
}

/**
 * @tc.name: NotifyRefreshRateEventTest
 * @tc.desc: Test NotifyRefreshRateEvent
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, NotifyRefreshRateEventTest, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_REFRESH_RATE_EVENT);
    std::string eventName = "testEvent";
    bool eventStatus = false;
    uint32_t minRefreshRate = 60;
    uint32_t maxRefreshRate = 120;
    std::string description = "test";
    MessageParcel reply;
    MessageOption option;

    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteString(eventName);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteString(eventName);
    data3.WriteBool(eventStatus);
    data3.WriteUint32(minRefreshRate);
    res = connectionStub_->OnRemoteRequest(code, data3, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data4;
    data4.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data4.WriteString(eventName);
    data4.WriteBool(eventStatus);
    data4.WriteUint32(minRefreshRate);
    data4.WriteUint32(maxRefreshRate);
    res = connectionStub_->OnRemoteRequest(code, data4, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data5;
    data5.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data5.WriteString(eventName);
    data5.WriteBool(eventStatus);
    res = connectionStub_->OnRemoteRequest(code, data5, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data6;
    data6.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data6.WriteString(eventName);
    data6.WriteBool(eventStatus);
    data6.WriteUint32(minRefreshRate);
    data6.WriteUint32(maxRefreshRate);
    data6.WriteString(description);
    res = connectionStub_->OnRemoteRequest(code, data6, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: NotifyDynamicModeEventTest
 * @tc.desc: Test NotifyDynamicModeEvent
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, NotifyDynamicModeEventTest, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_DYNAMIC_MODE_EVENT);
    MessageParcel reply;
    MessageOption option;
    bool enableDynamicMode = false;

    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteBool(enableDynamicMode);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: RegisterRemoteRefreshCallbackTest_Service
 * @tc.desc: Test RegisterRemoteRefreshCallback for RSClientToServiceConnection
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterRemoteRefreshCallbackTest_Service, TestSize.Level1)
{
    auto testToken = new IRemoteStub<RSIConnectionToken>();
    sptr<RSClientToServiceConnection> testConnection = sptr<RSClientToServiceConnection>::MakeSptr(
        0, renderServiceAgent_, renderProcessManagerAgent_, screenManagerAgent_, testToken->AsObject(),
        renderService_.vsyncManager_->GetVsyncManagerAgent());
    ASSERT_NE(testConnection, nullptr);

    // First call should create recipient
    testConnection->RegisterRemoteRefreshCallback();
    EXPECT_NE(testConnection->connRefreshRecipient_, nullptr);

    // Second call should not create new recipient
    auto firstRecipient = testConnection->connRefreshRecipient_;
    testConnection->RegisterRemoteRefreshCallback();
    EXPECT_EQ(testConnection->connRefreshRecipient_, firstRecipient);

    // Test with null token
    testConnection->token_ = nullptr;
    testConnection->connRefreshRecipient_ = nullptr;
    testConnection->RegisterRemoteRefreshCallback();
    // Should handle without crash
}

/**
 * @tc.name: CleanForRefreshTest001_Service
 * @tc.desc: Test CleanForRefresh when renderServiceAgent_ is nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, CleanForRefreshTest001_Service, TestSize.Level1)
{
    auto testToken = new IRemoteStub<RSIConnectionToken>();
    sptr<RSClientToServiceConnection> testConnection = sptr<RSClientToServiceConnection>::MakeSptr(
        0, nullptr, nullptr, nullptr, testToken->AsObject(),
        renderService_.vsyncManager_->GetVsyncManagerAgent());
    ASSERT_NE(testConnection, nullptr);
    ASSERT_EQ(testConnection->renderServiceAgent_, nullptr);

    // Should return early without crash when renderServiceAgent_ is nullptr
    testConnection->CleanForRefresh();
    // Verify connection state remains valid
    EXPECT_EQ(testConnection->renderServiceAgent_, nullptr);
    EXPECT_NE(testConnection->GetToken(), nullptr);
}

/**
 * @tc.name: CleanForRefreshTest002_Service
 * @tc.desc: Test CleanForRefresh normal path
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, CleanForRefreshTest002_Service, TestSize.Level1)
{
    auto testToken = new IRemoteStub<RSIConnectionToken>();
    sptr<RSClientToServiceConnection> testConnection = sptr<RSClientToServiceConnection>::MakeSptr(
        0, renderServiceAgent_, renderProcessManagerAgent_, screenManagerAgent_, testToken->AsObject(),
        renderService_.vsyncManager_->GetVsyncManagerAgent());
    ASSERT_NE(testConnection, nullptr);

    // Setup pidToBundleName_
    testConnection->pidToBundleName_[123] = "test.bundle";

    // Execute CleanForRefresh
    testConnection->CleanForRefresh();

    // Verify pidToBundleName_ is cleared
    EXPECT_TRUE(testConnection->pidToBundleName_.empty());
}

/**
 * @tc.name: RSConnectionRefreshRecipientTest001_Service
 * @tc.desc: Test RSConnectionRefreshRecipient::OnRemoteRefreshed with nullptr token
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RSConnectionRefreshRecipientTest001_Service, TestSize.Level1)
{
    auto testToken = new IRemoteStub<RSIConnectionToken>();
    sptr<RSClientToServiceConnection> testConnection = sptr<RSClientToServiceConnection>::MakeSptr(
        0, renderServiceAgent_, renderProcessManagerAgent_, screenManagerAgent_, testToken->AsObject(),
        renderService_.vsyncManager_->GetVsyncManagerAgent());
    ASSERT_NE(testConnection, nullptr);

    auto refreshRecipient = new RSClientToServiceConnection::RSConnectionRefreshRecipient(testConnection);
    ASSERT_NE(refreshRecipient, nullptr);
    ASSERT_NE(refreshRecipient->conn_, nullptr);

    // Test with nullptr token
    wptr<IRemoteObject> nullToken;
    refreshRecipient->OnRemoteRefreshed(nullToken);
    // Should return early when token is nullptr, connection should remain valid
    EXPECT_NE(testConnection, nullptr);
}

/**
 * @tc.name: RSConnectionRefreshRecipientTest002_Service
 * @tc.desc: Test RSConnectionRefreshRecipient::OnRemoteRefreshed with valid connection
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RSConnectionRefreshRecipientTest002_Service, TestSize.Level1)
{
    auto testToken = new IRemoteStub<RSIConnectionToken>();
    sptr<RSClientToServiceConnection> testConnection = sptr<RSClientToServiceConnection>::MakeSptr(
        0, renderServiceAgent_, renderProcessManagerAgent_, screenManagerAgent_, testToken->AsObject(),
        renderService_.vsyncManager_->GetVsyncManagerAgent());
    ASSERT_NE(testConnection, nullptr);

    wptr<RSClientToServiceConnection> weakConn = testConnection;
    auto refreshRecipient = new RSClientToServiceConnection::RSConnectionRefreshRecipient(weakConn);
    ASSERT_NE(refreshRecipient, nullptr);
    ASSERT_NE(refreshRecipient->conn_, nullptr);

    // Test with valid token and valid connection - should handle gracefully
    refreshRecipient->OnRemoteRefreshed(testToken->AsObject());
    // Verify weak reference returns valid connection after OnRemoteRefreshed
    EXPECT_NE(refreshRecipient->conn_.promote(), nullptr);
}

/**
 * @tc.name: RSConnectionRefreshRecipientTest003_Service
 * @tc.desc: Test RSConnectionRefreshRecipient::OnRemoteRefreshed with matching token
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RSConnectionRefreshRecipientTest003_Service, TestSize.Level1)
{
    auto testToken = new IRemoteStub<RSIConnectionToken>();
    sptr<RSClientToServiceConnection> testConnection = sptr<RSClientToServiceConnection>::MakeSptr(
        0, renderServiceAgent_, renderProcessManagerAgent_, screenManagerAgent_, testToken->AsObject(),
        renderService_.vsyncManager_->GetVsyncManagerAgent());
    ASSERT_NE(testConnection, nullptr);
    ASSERT_NE(testConnection->renderServiceAgent_, nullptr);
    ASSERT_EQ(testConnection->GetToken(), testToken->AsObject());

    auto refreshRecipient = new RSClientToServiceConnection::RSConnectionRefreshRecipient(testConnection);
    ASSERT_NE(refreshRecipient, nullptr);

    // Test with matching token - should call CleanForRefresh
    refreshRecipient->OnRemoteRefreshed(testToken->AsObject());
    // Verify connection remains valid after OnRemoteRefreshed
    EXPECT_NE(testConnection, nullptr);
    EXPECT_NE(testConnection->renderServiceAgent_, nullptr);
}

/**
 * @tc.name: CleanAllCallsCleanForRefreshTest
 * @tc.desc: Test CleanAll calls CleanForRefresh internally
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, CleanAllCallsCleanForRefreshTest, TestSize.Level1)
{
    auto testToken = new IRemoteStub<RSIConnectionToken>();
    sptr<RSClientToServiceConnection> testConnection = sptr<RSClientToServiceConnection>::MakeSptr(
        0, renderServiceAgent_, renderProcessManagerAgent_, screenManagerAgent_, testToken->AsObject(),
        renderService_.vsyncManager_->GetVsyncManagerAgent());
    ASSERT_NE(testConnection, nullptr);

    // Setup pidToBundleName_
    testConnection->pidToBundleName_[123] = "test.bundle";
    ASSERT_FALSE(testConnection->cleanDone_);

    // Execute CleanAll
    testConnection->CleanAll(false);

    // Verify cleanDone_ is set and pidToBundleName_ is cleared
    EXPECT_TRUE(testConnection->cleanDone_);
    EXPECT_TRUE(testConnection->pidToBundleName_.empty());
}

/**
 * @tc.name: GetRealtimeRefreshRateTest
 * @tc.desc: Test GetRealtimeRefreshRate
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetRealtimeRefreshRateTest, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_REALTIME_REFRESH_RATE);
    ScreenId id = 0;
    MessageParcel reply;
    MessageOption option;

    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint64(id);
    connectionStub_->OnRemoteRequest(code, data2, reply, option);
}

/**
 * @tc.name: SetScreenRefreshRateTest
 * @tc.desc: Test SetScreenRefreshRate
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenRefreshRateTest, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_REFRESH_RATE);
    ScreenId id = 0;
    int32_t sceneId = 0;
    int32_t rate = 0;
    MessageParcel reply;
    MessageOption option;

    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint64(id);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteUint64(id);
    data3.WriteInt32(sceneId);
    res = connectionStub_->OnRemoteRequest(code, data3, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data4;
    data4.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data4.WriteUint64(id);
    data4.WriteInt32(sceneId);
    data4.WriteInt32(rate);
    res = connectionStub_->OnRemoteRequest(code, data4, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: NotifyTouchEvent
 * @tc.desc: Test NotifyTouchEvent
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, NotifyTouchEventTest, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    int32_t touchStatus = 0;
    int32_t touchCnt = 0;

    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::NOTIFY_TOUCH_EVENT);
    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteInt32(touchStatus);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
 
    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteInt32(touchStatus);
    data3.WriteInt32(touchCnt);
    connectionStub_->OnRemoteRequest(code, data3, reply, option);
 
    MessageParcel data4;
    data4.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data4.WriteInt32(touchStatus);
    data4.WriteInt32(touchCnt);
    int sourceType = 2;
    data4.WriteInt32(sourceType);
    connectionStub_->OnRemoteRequest(code, data4, reply, option);
 
    MessageParcel data5;
    data5.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data5.WriteInt32(touchStatus);
    data5.WriteInt32(touchCnt);
    sourceType = -1;
    data5.WriteInt32(sourceType);
    connectionStub_->OnRemoteRequest(code, data5, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: NotifyLightFactorStatus
 * @tc.desc: Test NotifyLightFactorStatus
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, NotifyLightFactorStatusTest, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    int32_t lightFactorStatus = 0;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::NOTIFY_LIGHT_FACTOR_STATUS);
    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteInt32(lightFactorStatus);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: SetShowRefreshRateEnabled
 * @tc.desc: Test SetShowRefreshRateEnabled
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetShowRefreshRateEnabled, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::SET_SHOW_REFRESH_RATE_ENABLED);
    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    bool enabled{false};
    int32_t type{0};

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteBool(enabled);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteBool(enabled);
    data3.WriteInt32(type);
    res = connectionStub_->OnRemoteRequest(code, data3, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

HWTEST_F(RSClientToServiceConnectionStubTest, NotifyHgmConfigEventTest, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_HGMCONFIG_EVENT);
    std::string eventName = "test";
    MessageParcel reply;
    MessageOption option;
    MessageParcel data;
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_NE(res, ERR_INVALID_DATA);

    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteString(eventName);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteString(eventName);
    data3.WriteBool(true);
    res = connectionStub_->OnRemoteRequest(code, data3, reply, option);
    EXPECT_EQ(res, ERR_OK);
    auto orgHgmContext = renderService_.hgmContext_;
    renderService_.hgmContext_ = nullptr;
    MessageParcel data4;
    data4.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data4.WriteString(eventName);
    data4.WriteBool(true);
    res = connectionStub_->OnRemoteRequest(code, data4, reply, option);
    EXPECT_EQ(res, ERR_OK);
    renderService_.hgmContext_ = orgHgmContext;
}

#ifdef TP_FEATURE_ENABLE
/**
 * @tc.name: SetTpFeatureStub001
 * @tc.desc: Test SetTpFeatureStub001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetTpFeatureStub001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    int32_t feature = 1;
    std::string config = "config";
    uint8_t tpFeatureConfigType = 0;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_TP_FEATURE_CONFIG);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
 
    MessageParcel data1;
    data1.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data1.WriteInt32(feature);
    res = connectionStub_->OnRemoteRequest(code, data1, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
 
    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteInt32(feature);
    data2.WriteCString(config.c_str());
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
 
    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteInt32(feature);
    data3.WriteCString(config.c_str());
    data3.WriteUint8(tpFeatureConfigType);
    res = connectionStub_->OnRemoteRequest(code, data3, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}
 
/**
 * @tc.name: SetTpFeatureStub002
 * @tc.desc: Test SetTpFeatureStub002
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetTpFeatureStub002, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_TP_FEATURE_CONFIG);
    int32_t feature = 12;
    std::string unfoldConfig = "0";
    std::string aftConfig = "version:3+main";
    uint8_t defaultTP = static_cast<uint8_t>(TpFeatureConfigType::DEFAULT_TP_FEATURE);
    uint8_t aftTP = static_cast<uint8_t>(TpFeatureConfigType::AFT_TP_FEATURE);
 
    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteInt32(feature);
    data.WriteCString(unfoldConfig.c_str());
    data.WriteUint8(defaultTP);
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_NONE);
 
    MessageParcel data1;
    data1.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data1.WriteInt32(feature);
    data1.WriteCString(aftConfig.c_str());
    data1.WriteUint8(aftTP);
    res = connectionStub_->OnRemoteRequest(code, data1, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}
 
/**
 * @tc.name: SetTpFeatureStub003
 * @tc.desc: Test SetTpFeatureStub003
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetTpFeatureStub003, TestSize.Level2)
{
    TOUCH_SCREEN->InitTouchScreen();
    ASSERT_EQ(true, TOUCH_SCREEN->IsSetFeatureConfigHandleValid());
    ASSERT_EQ(true, TOUCH_SCREEN->IsSetAftConfigHandleValid());
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_TP_FEATURE_CONFIG);
    int32_t feature = 12;
    std::string unfoldConfig = "0";
    std::string foldConfig = "1";
    std::string invalidConfig = "-1"; 
    std::string aftConfig = "version:3+main";
    uint8_t defaultTP = static_cast<uint8_t>(TpFeatureConfigType::DEFAULT_TP_FEATURE);
    uint8_t aftTP = static_cast<uint8_t>(TpFeatureConfigType::AFT_TP_FEATURE);
 
    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteInt32(feature);
    data.WriteCString(unfoldConfig.c_str());
    data.WriteUint8(defaultTP);
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_NONE);
 
    MessageParcel data1;
    data1.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data1.WriteInt32(feature);
    data1.WriteCString(foldConfig.c_str());
    data1.WriteUint8(defaultTP);
    res = connectionStub_->OnRemoteRequest(code, data1, reply, option);
    EXPECT_EQ(res, ERR_NONE);
 
    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteInt32(feature);
    data2.WriteCString(invalidConfig.c_str());
    data2.WriteUint8(defaultTP);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);
    EXPECT_EQ(res, ERR_NONE);
 
    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteInt32(feature);
    data3.WriteCString(aftConfig.c_str());
    data3.WriteUint8(aftTP);
    res = connectionStub_->OnRemoteRequest(code, data3, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}
#endif

/**
 * @tc.name: RegisterSelfDrawingNodeRectChangeCallback001
 * @tc.desc: Test RegisterSelfDrawingNodeRectChangeCallback
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterSelfDrawingNodeRectChangeCallback001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel dataParcel;
    MessageParcel reply;
    MessageOption option;
    uint32_t code =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REGISTER_SELF_DRAWING_NODE_RECT_CHANGE_CALLBACK);
    int32_t lowLimitWidth = 2;
    int32_t lowLimitHeight = 2;
    int32_t highLimitWidth = 2;
    int32_t highLimitHeight = 2;
    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    sptr<RSISelfDrawingNodeRectChangeCallback> callback =
        iface_cast<RSISelfDrawingNodeRectChangeCallback>(remoteObject);
    uint8_t size = 5;
    std::vector<int32_t> pids(size, 1);
    dataParcel.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    dataParcel.WriteUint32(size);
    for (const auto item : pids) {
        dataParcel.WriteInt32(item);
    }
    dataParcel.WriteInt32(lowLimitWidth);
    dataParcel.WriteInt32(lowLimitHeight);
    dataParcel.WriteInt32(highLimitWidth);
    dataParcel.WriteInt32(highLimitHeight);
    dataParcel.WriteRemoteObject(callback->AsObject());
    auto res = connectionStub_->OnRemoteRequest(code, dataParcel, reply, option);
    EXPECT_NE(ERR_NULL_OBJECT, res);
}

/**
 * @tc.name: RegisterSelfDrawingNodeRectChangeCallback002
 * @tc.desc: Test RegisterSelfDrawingNodeRectChangeCallback
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterSelfDrawingNodeRectChangeCallback002, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel dataParcel;
    MessageParcel reply;
    MessageOption option;
    uint32_t code =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REGISTER_SELF_DRAWING_NODE_RECT_CHANGE_CALLBACK);
    uint8_t size = 5;
    dataParcel.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    dataParcel.WriteUint32(size);
    auto res = connectionStub_->OnRemoteRequest(code, dataParcel, reply, option);
    EXPECT_NE(ERR_NULL_OBJECT, res);
}

/**
 * @tc.name: RegisterSelfDrawingNodeRectChangeCallback003
 * @tc.desc: Test RegisterSelfDrawingNodeRectChangeCallback
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterSelfDrawingNodeRectChangeCallback003, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel dataParcel;
    MessageParcel reply;
    MessageOption option;
    uint32_t code =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REGISTER_SELF_DRAWING_NODE_RECT_CHANGE_CALLBACK);
    int32_t lowLimitWidth = 2;
    int32_t lowLimitHeight = 2;
    int32_t highLimitWidth = 2;
    int32_t highLimitHeight = 2;
    uint8_t size = 5;
    std::vector<int32_t> pids(size, 1);
    dataParcel.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    dataParcel.WriteUint32(size);
    for (const auto item : pids) {
        dataParcel.WriteInt32(item);
    }
    dataParcel.WriteInt32(lowLimitWidth);
    dataParcel.WriteInt32(lowLimitHeight);
    dataParcel.WriteInt32(highLimitWidth);
    dataParcel.WriteInt32(highLimitHeight);
    dataParcel.WriteRemoteObject(nullptr);
    auto res = connectionStub_->OnRemoteRequest(code, dataParcel, reply, option);
    EXPECT_EQ(ERR_NULL_OBJECT, res);
}


/**
 * @tc.name: OnRemoteRequest_GetScreenSupportedHdrFormats_Test001
 * @tc.desc: Test GetScreenSupportedHdrFormats without screenId
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_GetScreenSupportedHdrFormats_Test001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto code = RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_HDR_FORMATS;
    auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(code), data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: OnRemoteRequest_GetScreenSupportedHdrFormats_Test002
 * @tc.desc: Test GetScreenSupportedHdrFormats without hasObj flag
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_GetScreenSupportedHdrFormats_Test002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(screenId_);
    auto code = RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_HDR_FORMATS;
    auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(code), data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: OnRemoteRequest_GetScreenSupportedHdrFormats_Test003
 * @tc.desc: Test GetScreenSupportedHdrFormats with hasObj=true but remoteObject is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_GetScreenSupportedHdrFormats_Test003, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(screenId_);
    data.WriteBool(true);
    data.WriteRemoteObject(nullptr);
    auto code = RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_HDR_FORMATS;
    auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(code), data, reply, option);
    EXPECT_EQ(res, ERR_NULL_OBJECT);
}

/**
 * @tc.name: OnRemoteRequest_GetScreenSupportedHdrFormats_Test004
 * @tc.desc: Test GetScreenSupportedHdrFormats with hasObj=false and valid screenId
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_GetScreenSupportedHdrFormats_Test004, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(screenId_);
    data.WriteBool(false);
    auto code = RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_HDR_FORMATS;
    auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(code), data, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: OnRemoteRequest_GetScreenSupportedHdrFormats_Test005
 * @tc.desc: Test GetScreenSupportedHdrFormats with valid callback object
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_GetScreenSupportedHdrFormats_Test005, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(screenId_);
    data.WriteBool(true);
    MockRSScreenSupportedHdrFormatsCallback callback;
    data.WriteRemoteObject(callback.AsObject());
    auto code = RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_HDR_FORMATS;
    auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(code), data, reply, option);
    EXPECT_EQ(res, ERR_NULL_OBJECT);
}

/**
 * @tc.name: OnRemoteRequest_GetScreenSupportedHdrFormats_Test006
 * @tc.desc: Test GetScreenSupportedHdrFormats with invalid screenId
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_GetScreenSupportedHdrFormats_Test006, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    data.WriteBool(false);
    auto code = RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_HDR_FORMATS;
    auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(code), data, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenHDRCapabilityTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_HDR_CAPABILITY);
    data.WriteUint64(0);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, NO_ERROR);
 
    MessageParcel reply1;
    MessageParcel data1;
    data1.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data1.WriteUint64(0);
    reply1.writable_ = false;
    reply1.data_ = nullptr;
    res = connectionStub_->OnRemoteRequest(code, data1, reply1, option);
    ASSERT_EQ(res, ERR_INVALID_REPLY);
 
    MessageParcel data2;
    MessageParcel reply2;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint32(-1);
    res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}
 
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenHDRCapabilityTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_HDR_CAPABILITY);
    data.WriteUint64(~0);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_UNKNOWN_REASON);
}

/**
 * @tc.name: GetScreenSupportedGamutsTest001
 * @tc.desc: Test GetScreenSupportedGamuts with invalid screen id
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenSupportedGamutsTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_GAMUTS);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_UNKNOWN_REASON);
}

/**
 * @tc.name: GetScreenSupportedGamutsTest002
 * @tc.desc: Test GetScreenSupportedGamuts success
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenSupportedGamutsTest002, TestSize.Level1)
{
    auto rsScreen = std::make_shared<RSScreen>(0);
    rsScreen->supportedPhysicalColorGamuts_.push_back(COLOR_GAMUT_SRGB);
    rsScreen->supportedVirtualColorGamuts_.push_back(COLOR_GAMUT_SRGB);
    screenManager_->screens_[0] = rsScreen;
    screenManagerAgent_->screenManager_ = screenManager_;
    static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr())->screenManagerAgent_ = screenManagerAgent_;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_GAMUTS);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: GetScreenGamutMapTest001
 * @tc.desc: Test GetScreenGamutMap with invalid screen id
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenGamutMapTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_GAMUT_MAP);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_UNKNOWN_REASON);
}

/**
 * @tc.name: GetScreenGamutMapTest002
 * @tc.desc: Test GetScreenGamutMap success
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenGamutMapTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_GAMUT_MAP);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto screen = screenManager_->screens_[0];
    ASSERT_EQ(screen != nullptr, true);
    screenManager_->screens_[0]->property_.SetIsVirtual(true);
    data.WriteUint64(screen->Id());
    data.WriteUint64(0);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: GetScreenSupportedColorSpacesTest001
 * @tc.desc: Test GetScreenSupportedColorSpaces with invalid screen id
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenSupportedColorSpacesTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_COLORSPACES);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: GetScreenSupportedColorSpacesTest002
 * @tc.desc: Test GetScreenSupportedColorSpaces success
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenSupportedColorSpacesTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_SUPPORTED_COLORSPACES);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: GetScreenColorSpacesTest001
 * @tc.desc: Test GetScreenColorSpaces with invalid screen id
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenColorSpacesTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_COLORSPACE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: GetScreenColorSpacesTest002
 * @tc.desc: Test GetScreenColorSpaces success
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenColorSpacesTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_COLORSPACE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: SetScreenColorSpacesTest001
 * @tc.desc: Test SetScreenColorSpaces with invalid color
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenColorSpacesTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_COLORSPACE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetScreenColorSpacesTest002
 * @tc.desc: Test SetScreenColorSpaces success
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenColorSpacesTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_COLORSPACE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    data.WriteInt32(static_cast<uint32_t>(GraphicCM_ColorSpaceType::GRAPHIC_CM_COLORSPACE_NONE));
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: SetColorFollowTest001
 * @tc.desc: Test SetColorFollow with invalid screen id
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetColorFollowTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_COLOR_FOLLOW);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_STATE);
}
 
/**

 * @tc.name: SetScreenFrameGravityTest001
 * @tc.desc: Test SetScreenFrameGravity when gravity is invalid
  * @tc.type: FUNC
  * @tc.require:
  */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenFrameGravityTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_FRAME_GRAVITY);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());

    data.WriteUint64(0);
    data.WriteInt32(-1);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetDualScreenStateTest001
 * @tc.desc: Test SetDualScreenState
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetDualScreenStateTest001, TestSize.Level1)
{
    uint32_t interfaceCode = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_DUAL_SCREEN_STATE);
    
    // case 1: only write descriptor
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(interfaceCode), data, reply, option);
        EXPECT_EQ(res, ERR_INVALID_DATA);
    }

    // case 2: only write descriptor and screen id
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data.WriteUint64(hdiOutput_->GetScreenId());
        auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(interfaceCode), data, reply, option);
        EXPECT_EQ(res, ERR_INVALID_DATA);
    }

    // case 3: write invalid dual screen status
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data.WriteUint64(hdiOutput_->GetScreenId());
        data.WriteUint64(static_cast<uint64_t>(DualScreenStatus::DUAL_SCREEN_STATUS_BUTT));
        auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(interfaceCode), data, reply, option);
        EXPECT_EQ(res, ERR_INVALID_DATA);
    }

    // case 4: write valid data, but error occurs in reply
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data.WriteUint64(hdiOutput_->GetScreenId());
        data.WriteUint64(static_cast<uint64_t>(DualScreenStatus::DUAL_SCREEN_ENTER));
        reply.writable_ = false;
        auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(interfaceCode), data, reply, option);
        EXPECT_EQ(res, ERR_INVALID_REPLY);
    }

    // case 5: write valid data
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data.WriteUint64(hdiOutput_->GetScreenId());
        data.WriteUint64(static_cast<uint64_t>(DualScreenStatus::DUAL_SCREEN_ENTER));
        auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(interfaceCode), data, reply, option);
        EXPECT_EQ(res, ERR_OK);
    }

    // case 6: empty screen manager
    {
        ScreenId id = hdiOutput_->GetScreenId();
        sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
        ASSERT_NE(connection, nullptr);
        auto screenManagerAgent = connection->screenManagerAgent_;
        connection->screenManagerAgent_ = nullptr;
        int32_t res = connection->SetDualScreenState(id, DualScreenStatus::DUAL_SCREEN_ENTER);
        connection->screenManagerAgent_ = screenManagerAgent;
        EXPECT_EQ(res, StatusCode::SCREEN_NOT_FOUND);
    }
}
 
/**
 * @tc.name: SetScreenFrameGravityTest002
 * @tc.desc: Test SetScreenFrameGravity when gravity is invalid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenFrameGravityTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_FRAME_GRAVITY);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    data.WriteInt32(static_cast<int32_t>(Gravity::RESIZE_ASPECT_FILL_BOTTOM_RIGHT) + 1);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetScreenFrameGravityTest003
 * @tc.desc: Test SetScreenFrameGravity when gravity is valid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenFrameGravityTest003, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_FRAME_GRAVITY);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    data.WriteInt32(static_cast<int32_t>(Gravity::RESIZE_ASPECT_FILL_BOTTOM_RIGHT));
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_OK);

    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    connection->SetScreenFrameGravity(INVALID_SCREEN_ID, 0);
    connection->screenManagerAgent_ = screenManagerAgent;
}

/**
 * @tc.name: SetSkipColorSpaceConversionTest001
 * @tc.desc: Test SetSkipColorSpaceConversion when reading parcel fails
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetSkipColorSpaceConversionTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SKIP_COLOR_SPACE_CONVERSION);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetSkipColorSpaceConversionTest002
 * @tc.desc: Test SetSkipColorSpaceConversion when reading parcel succeeds
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetSkipColorSpaceConversionTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SKIP_COLOR_SPACE_CONVERSION);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(0);
    data.WriteBool(true);
    int res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_OK);

    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    connection->SetSkipColorSpaceConversion(INVALID_SCREEN_ID, true);
    connection->screenManagerAgent_ = screenManagerAgent;
}

/**
 * @tc.name: RegisterSharedTypefaceTest001
 * @tc.desc: Test RegisterSharedTypeface
 * @tc.type: FUNC
 * @tc.require: issue20726
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterSharedTypefaceTest001, TestSize.Level1)
{
    uint32_t interfaceCode = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REGISTER_SHARED_TYPEFACE);
 
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
 
    Drawing::SharedTypeface sharedTypeface;
    sharedTypeface.fd_ = open("/system/fonts/HarmonyOS_Sans_SC.ttf", O_RDONLY);
    EXPECT_EQ(RSMarshallingHelper::Marshalling(data, sharedTypeface), true);

    auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(interfaceCode), data, reply, option);
    ASSERT_EQ(res, ERR_OK);
}

/**
 * @tc.name: RegisterSharedTypefaceOriginPidTest
 * @tc.desc: A variation typeface may only reference an origin typeface owned by the calling process.
 *           A cross-process originId_ is rejected (needUpdate = -1), while a same-process origin
 *           passes the ownership check and fails later at the cache lookup (needUpdate = 0).
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterSharedTypefaceOriginPidTest, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    pid_t pid = getpid();

    Drawing::SharedTypeface crossPid;
    crossPid.id_ = (static_cast<uint64_t>(pid) << 32) | 0x7FFFFFF1;
    crossPid.originId_ = (static_cast<uint64_t>(pid + 1) << 32) | 2;
    int32_t needUpdate = 0;
    EXPECT_EQ(connectionStub_->RegisterTypeface(crossPid, needUpdate), -1);
    EXPECT_EQ(needUpdate, -1);

    Drawing::SharedTypeface samePid;
    samePid.id_ = (static_cast<uint64_t>(pid) << 32) | 0x7FFFFFF2;
    samePid.originId_ = (static_cast<uint64_t>(pid) << 32) | 0x7FFFFFF3;
    needUpdate = -1;
    // The referenced base is not cached in the test process, so the variation lookup fails; the
    // point of this case is that the ownership check did not reject it (needUpdate stays 0).
    EXPECT_EQ(connectionStub_->RegisterTypeface(samePid, needUpdate), -1);
    EXPECT_EQ(needUpdate, 0);
}

/**
 * @tc.name: RegisterTypefaceTest001
 * @tc.desc: test register typeface and unregister typeface
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterTypefaceTest001, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto tf = Drawing::Typeface::MakeDefault();
    uint64_t uniqueId = 1;
    EXPECT_TRUE(connectionStub_->RegisterTypeface(uniqueId, tf));
    EXPECT_TRUE(connectionStub_->UnRegisterTypeface(uniqueId));
    EXPECT_TRUE(connectionStub_->UnRegisterTypeface(0));
}

/**
 * @tc.name: RegisterTypefaceTest002
 * @tc.desc: test register shared typeface and unregister shared typeface
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterTypefaceTest002, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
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
    EXPECT_NE(connectionStub_->RegisterTypeface(sharedTypeface, needUpdate), -1);
    EXPECT_TRUE(connectionStub_->UnRegisterTypeface(typeface->GetHash()));
    EXPECT_TRUE(connectionStub_->UnRegisterTypeface(sharedTypeface.id_));
    RSTypefaceCache::Instance().RemoveDrawingTypefaceByGlobalUniqueId(typeface->GetHash());
    RSTypefaceCache::Instance().RemoveDrawingTypefaceByGlobalUniqueId(sharedTypeface.id_);
}

/**
 * @tc.name: RegisterTypefaceTest003
 * @tc.desc: test RegisterVariationTypeface via RegisterTypeface(SharedTypeface) with originId_ > 0
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterTypefaceTest003, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    std::vector<char> content;
    LoadBufferFromFile("/system/fonts/Roboto-Regular.ttf", content);
    std::shared_ptr<Drawing::Typeface> baseTypeface =
        Drawing::Typeface::MakeFromAshmem(reinterpret_cast<const uint8_t*>(content.data()), content.size(), 0, "test");
    ASSERT_NE(baseTypeface, nullptr);

    // Cache base typeface first
    pid_t pid = getpid();
    uint64_t baseUniqueId = (static_cast<uint64_t>(pid) << 32) | static_cast<uint64_t>(baseTypeface->GetUniqueID());
    RSTypefaceCache::Instance().CacheDrawingTypeface(baseUniqueId, baseTypeface);

    // Create variation typeface
    Drawing::FontArguments fontArgs;
    std::vector<Drawing::FontArguments::VariationPosition::Coordinate> coords = { { 2003265652, 100.0f } };
    fontArgs.SetVariationDesignPosition({ coords.data(), coords.size() });
    auto variationTypeface = baseTypeface->MakeClone(fontArgs);
    ASSERT_NE(variationTypeface, nullptr);

    uint64_t varUniqueId = (static_cast<uint64_t>(pid) << 32) | static_cast<uint64_t>(variationTypeface->GetUniqueID());
    variationTypeface->SetFd(baseTypeface->GetFd());
    Drawing::SharedTypeface sharedTypeface(varUniqueId, variationTypeface);
    sharedTypeface.originId_ = baseUniqueId;

    int32_t needUpdate = 0;
    int32_t result = connectionStub_->RegisterTypeface(sharedTypeface, needUpdate);
    EXPECT_NE(result, -1);

    RSTypefaceCache::Instance().RemoveDrawingTypefaceByGlobalUniqueId(baseUniqueId);
    RSTypefaceCache::Instance().RemoveDrawingTypefaceByGlobalUniqueId(varUniqueId);
}

/**
 * @tc.name: RegisterTypefaceTest004
 * @tc.desc: test RegisterAshmemTypeface with cached typeface reuse
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterTypefaceTest004, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    std::vector<char> content;
    LoadBufferFromFile("/system/fonts/Roboto-Regular.ttf", content);
    std::shared_ptr<Drawing::Typeface> typeface =
        Drawing::Typeface::MakeFromAshmem(reinterpret_cast<const uint8_t*>(content.data()), content.size(), 0, "test");
    ASSERT_NE(typeface, nullptr);

    pid_t pid = getpid();
    uint64_t uniqueId = (static_cast<uint64_t>(pid) << 32) | static_cast<uint64_t>(typeface->GetHash());

    // First registration to cache it
    int32_t needUpdate = -1;
    Drawing::SharedTypeface sharedTypeface1(uniqueId, typeface);
    EXPECT_NE(connectionStub_->RegisterTypeface(sharedTypeface1, needUpdate), -1);
    EXPECT_EQ(needUpdate, 0);

    // Second registration with same hash - should hit cached typeface path (line 1401)
    Drawing::SharedTypeface sharedTypeface2(uniqueId, typeface);
    needUpdate = 0;
    int32_t result = connectionStub_->RegisterTypeface(sharedTypeface2, needUpdate);
    EXPECT_NE(result, -1);
    // needUpdate should be 1 when reusing cached typeface
    EXPECT_EQ(needUpdate, 1);

    RSTypefaceCache::Instance().RemoveDrawingTypefaceByGlobalUniqueId(uniqueId);
}

/**
 * @tc.name: RegisterTypefaceTest005
 * @tc.desc: test RegisterAshmemTypeface with invalid parameters (fd < 0)
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterTypefaceTest005, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    Drawing::SharedTypeface sharedTypeface;
    sharedTypeface.id_ = 123;
    sharedTypeface.originId_ = 0;
    sharedTypeface.fd_ = -1;
    sharedTypeface.size_ = 0;
    int32_t needUpdate = 0;
    EXPECT_EQ(connectionStub_->RegisterTypeface(sharedTypeface, needUpdate), -1);
}

/**
 * @tc.name: RegisterTypefaceTest005B
 * @tc.desc: A zero-size registration that carries a valid fd must close that fd on the invalid-
 *           parameter path; the fd is owned by render service once the binder has duplicated it.
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterTypefaceTest005B, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    int fd = open("/dev/null", O_RDONLY);
    ASSERT_GE(fd, 0);
    Drawing::SharedTypeface sharedTypeface;
    sharedTypeface.id_ = 123;
    sharedTypeface.originId_ = 0;
    sharedTypeface.fd_ = fd;
    sharedTypeface.size_ = 0;
    int32_t needUpdate = 0;
    EXPECT_EQ(connectionStub_->RegisterTypeface(sharedTypeface, needUpdate), -1);
    EXPECT_EQ(needUpdate, -1);
    // The descriptor must no longer be open in this process.
    EXPECT_EQ(fcntl(fd, F_GETFD), -1);
}

/**
 * @tc.name: RegisterTypefaceTest006
 * @tc.desc: test UnRegisterTypeface with cached typeface covers full path
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterTypefaceTest006, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto typeface = Drawing::Typeface::MakeDefault();
    ASSERT_NE(typeface, nullptr);
    pid_t pid = getpid();
    uint64_t uniqueId = (static_cast<uint64_t>(pid) << 32) | typeface->GetUniqueID();
    RSTypefaceCache::Instance().CacheDrawingTypeface(uniqueId, typeface);

    bool ret = connectionStub_->UnRegisterTypeface(uniqueId);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: RegisterTypefaceTest007
 * @tc.desc: test the IPC receiver cap-rejection branch: once the calling pid reaches its per-pid
 *           base cap, a new ashmem typeface registration is rejected (returns -1, needUpdate = -1).
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterTypefaceTest007, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    // Drive a dedicated pid to its per-pid base cap so the next ashmem registration is rejected.
    constexpr pid_t pid = 555555;
    constexpr uint32_t perPidCap = 1024;
    auto fillBase = [](uint64_t uniqueId, uint32_t baseHash) {
        auto tf = Drawing::Typeface::MakeDefault();
        tf->SetHash(baseHash);
        static const uint32_t typefaceSize = Drawing::Typeface::MakeDefault()->GetSize();
        tf->SetSize(typefaceSize);
        RSTypefaceCache::Instance().CacheDrawingTypeface(uniqueId, tf);
    };
    for (uint32_t i = 1; i <= perPidCap; i++) {
        fillBase((static_cast<uint64_t>(pid) << 32) | i, i + 1000);
    }

    // A brand-new ashmem typeface for the at-cap pid: the receiver must reject it at the cap and
    // surface failure (needUpdate = -1), exercising the cap-rejection branch on the IPC path.
    std::vector<char> content;
    LoadBufferFromFile("/system/fonts/Roboto-Regular.ttf", content);
    ASSERT_FALSE(content.empty());
    Drawing::SharedTypeface sharedTypeface;
    sharedTypeface.id_ = (static_cast<uint64_t>(pid) << 32) | (perPidCap + 1);
    sharedTypeface.hash_ = 7777; // a base the at-cap pid does not hold
    sharedTypeface.size_ = content.size();
    sharedTypeface.fd_ = open("/system/fonts/Roboto-Regular.ttf", O_RDONLY);
    ASSERT_GE(sharedTypeface.fd_, 0);

    int32_t needUpdate = 0;
    EXPECT_EQ(connectionStub_->RegisterTypeface(sharedTypeface, needUpdate), -1);
    EXPECT_EQ(needUpdate, -1);

    RSTypefaceCache::Instance().RemoveDrawingTypefacesByPid(pid);
}

/**
 * @tc.name: SetWatermarkTest003
 * @tc.desc: Test SetWatermark normal case
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetWatermarkTest001, TestSize.Level1)
{
    std::string name = "test_watermark";
    int width = 10;
    int height = 10;
    Media::InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    std::shared_ptr<Media::PixelMap> pixelmap = Media::PixelMap::Create(opts);
    EXPECT_NE(pixelmap, nullptr);
    bool sucess = false;
    auto res = connectionStub_->SetWatermark(name, pixelmap, sucess);
    // Should succeed with valid connectionStub_
    EXPECT_NE(res, ERR_OK);
}

/**
 * @tc.name: DropFrameByPidTest001
 * @tc.desc: Test DropFrameByPid normal case
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, DropFrameByPidTest001, TestSize.Level1)
{
    std::vector<int32_t> pidList = { getpid() };
    auto res = connectionStub_->DropFrameByPid(pidList, 1);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.name: ShowWatermarkTest003
 * @tc.desc: Test ShowWatermark normal case
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ShowWatermarkTest001, TestSize.Level1)
{
    bool isShow = true;
    int width = 10;
    int height = 10;
    Media::InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    std::shared_ptr<Media::PixelMap> pixelmap = Media::PixelMap::Create(opts);
    EXPECT_NE(pixelmap, nullptr);

    // Should succeed with valid connectionStub_ without crash
    connectionStub_->ShowWatermark(pixelmap, isShow);
}

/**
 * @tc.name: GetRefreshInfoTest001
 * @tc.desc: Test GetRefreshInfo with renderServiceAgent_ is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetRefreshInfoTest001, TestSize.Level1)
{
    pid_t pid = 1001;

    auto res = connectionStub_->GetRefreshInfo(pid);
    EXPECT_TRUE(res.empty());
}

/**
 * @tc.name: GetRefreshInfoToSPTest001
 * @tc.desc: Test GetRefreshInfoToSP
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetRefreshInfoToSPTest001, TestSize.Level1)
{
    NodeId id = 1001;

    auto res = connectionStub_->GetRefreshInfoToSP(id);
    EXPECT_TRUE(res.empty());
}

/**
 * @tc.name: GetSurfaceRootNodeIdTest001
 * @tc.desc: Test GetSurfaceRootNodeId with empty serviceToRenderConns
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetSurfaceRootNodeIdTest001, TestSize.Level1)
{
    NodeId windowNodeId = 0;
    connectionStub_->GetSurfaceRootNodeId(windowNodeId);
    // Should return without setting windowNodeId
    EXPECT_EQ(windowNodeId, 0);
}

/**
 * @tc.name: GetConnectionTest
 * @tc.desc: Test GetConnectionTest with param is
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetConnectionTest, TestSize.Level1)
{
    auto connection =
        sptr<RSClientToServiceConnection>::MakeSptr(0, nullptr,
            renderProcessManagerAgent_, nullptr, nullptr,
            renderService_.vsyncManager_->GetVsyncManagerAgent());
    EXPECT_EQ(connection != nullptr, true);
}

/**
 * @tc.name: GetSurfaceRootNodeIdNullAgentTest001
 * @tc.desc: Test GetSurfaceRootNodeId when renderProcessManagerAgent_ is nullptr (early-return branch).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetSurfaceRootNodeIdNullAgentTest001, TestSize.Level1)
{
    // renderProcessManagerAgent_ is nullptr -> GetSurfaceRootNodeId early-returns without crash.
    auto conn = sptr<RSClientToServiceConnection>::MakeSptr(
        0, nullptr, nullptr, nullptr, nullptr, renderService_.vsyncManager_->GetVsyncManagerAgent());
    ASSERT_NE(conn, nullptr);
    NodeId tmp = 1234;
    NodeId windowNodeId = tmp;
    conn->GetSurfaceRootNodeId(windowNodeId);
    EXPECT_EQ(windowNodeId, tmp);
}

/**
 * @tc.name: SetScreenRefreshRateTest001
 * @tc.desc: test SetScreenRefreshRateTest
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenRefreshRateTest001, TestSize.Level1)
{
    auto token1 = sptr<OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>>::MakeSptr();
    ASSERT_NE(token1, nullptr);
    auto connection =
        sptr<RSClientToServiceConnection>::MakeSptr(0, nullptr,
            renderProcessManagerAgent_, nullptr, nullptr,
            renderService_.vsyncManager_->GetVsyncManagerAgent());
    connection->SetScreenRefreshRate(0, 0, 0);
}

/**
 * @tc.name: SetRefreshRateModeTest001
 * @tc.desc: test SetRefreshRateModeTest
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetRefreshRateModeTest001, TestSize.Level1)
{
    auto token1 = sptr<OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>>::MakeSptr();
    ASSERT_NE(token1, nullptr);
    auto connection =
        sptr<RSClientToServiceConnection>::MakeSptr(0, nullptr,
            renderProcessManagerAgent_, nullptr, nullptr,
            renderService_.vsyncManager_->GetVsyncManagerAgent());
    connection->SetRefreshRateMode(0);
}

/**
 * @tc.name: SetHgmExclusiveScreen
 * @tc.desc: Test SetHgmExclusiveScreen
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetHgmExclusiveScreen, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::SET_HGM_EXCLUSIVE_SCREEN);

    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);

    ScreenId screenId = 0;
    MessageParcel data2;
    data2.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data2.WriteUint64(screenId);
    res = connectionStub_->OnRemoteRequest(code, data2, reply, option);

    screenId = INVALID_SCREEN_ID;
    MessageParcel data3;
    data3.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data3.WriteUint64(screenId);
    res = connectionStub_->OnRemoteRequest(code, data3, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}

/**
 * @tc.name: SyncFrameRateRange001
 * @tc.desc: test SyncFrameRateRange
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SyncFrameRateRange001, TestSize.Level1)
{
    auto token1 = sptr<OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>>::MakeSptr();
    ASSERT_NE(token1, nullptr);
    auto connection =
        sptr<RSClientToServiceConnection>::MakeSptr(0, nullptr,
            renderProcessManagerAgent_, nullptr, nullptr,
            renderService_.vsyncManager_->GetVsyncManagerAgent());
    connection->SyncFrameRateRange(0, {}, 0);
}

/**
 * @tc.name: UnregisterFrameRateLinkerTest001
 * @tc.desc: test UnregisterFrameRateLinker
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, UnregisterFrameRateLinkerTest001, TestSize.Level1)
{
    auto token1 = sptr<OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>>::MakeSptr();
    ASSERT_NE(token1, nullptr);
    auto connection =
        sptr<RSClientToServiceConnection>::MakeSptr(0, nullptr,
            renderProcessManagerAgent_, nullptr, nullptr,
            renderService_.vsyncManager_->GetVsyncManagerAgent());
    connection->UnregisterFrameRateLinker(0);
}

/**
 * @tc.name: GetScreenCurrentRefreshRateTest001
 * @tc.desc: test GetScreenCurrentRefreshRate
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenCurrentRefreshRateTest001, TestSize.Level1)
{
    auto token1 = sptr<OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>>::MakeSptr();
    ASSERT_NE(token1, nullptr);
    auto connection =
        sptr<RSClientToServiceConnection>::MakeSptr(0, nullptr,
            renderProcessManagerAgent_, nullptr, nullptr,
            renderService_.vsyncManager_->GetVsyncManagerAgent());
    connection->GetScreenCurrentRefreshRate(0);
}

/**
 * @tc.name: GetScreenSupportedRefreshRatesTest001
 * @tc.desc: test GetScreenSupportedRefreshRates
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenSupportedRefreshRatesTest001, TestSize.Level1)
{
    auto token1 = sptr<OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>>::MakeSptr();
    ASSERT_NE(token1, nullptr);
    auto connection =
        sptr<RSClientToServiceConnection>::MakeSptr(0, nullptr,
            renderProcessManagerAgent_, nullptr, nullptr,
            renderService_.vsyncManager_->GetVsyncManagerAgent());
    connection->GetScreenSupportedRefreshRates(0);
}

/**
 * @tc.name: GetCurrentRefreshRateModeTest001
 * @tc.desc: test GetCurrentRefreshRateMode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetCurrentRefreshRateModeTest001, TestSize.Level1)
{
    auto token1 = sptr<OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>>::MakeSptr();
    ASSERT_NE(token1, nullptr);
    auto connection =
        sptr<RSClientToServiceConnection>::MakeSptr(0, nullptr,
            renderProcessManagerAgent_, nullptr, nullptr,
            renderService_.vsyncManager_->GetVsyncManagerAgent());
    connection->GetCurrentRefreshRateMode();
}

/**
 * @tc.name: RegisterHgmConfigChangeCallbackTest001
 * @tc.desc: test RegisterHgmConfigChangeCallback
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterHgmConfigChangeCallbackTest001, TestSize.Level1)
{
    auto token1 = sptr<OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>>::MakeSptr();
    ASSERT_NE(token1, nullptr);
    auto connection =
        sptr<RSClientToServiceConnection>::MakeSptr(0, nullptr,
            renderProcessManagerAgent_, nullptr, nullptr,
            renderService_.vsyncManager_->GetVsyncManagerAgent());
    connection->RegisterHgmConfigChangeCallback(nullptr);
}

/**
 * @tc.name: NotifyRefreshRateEvent001
 * @tc.desc: Test NotifyRefreshRateEvent001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, NotifyRefreshRateEvent001, TestSize.Level1)
{
    EventInfo eventInfo;
    eventInfo.eventName = "VOTER_SCENE_BLUR";
    connectionStub_->NotifyRefreshRateEvent(eventInfo);
    EXPECT_NE(connectionStub_, nullptr);
    eventInfo.eventName = "VOTER_SCENE_GPU";
    connectionStub_->NotifyRefreshRateEvent(eventInfo);
    EXPECT_NE(connectionStub_, nullptr);
}

/**
 * @tc.name: testnullptrCase001
 * @tc.desc: Test testnullptrCase
 * @tc.type: FUNC
 * @tc.require: issue20726
 */
HWTEST_F(RSClientToServiceConnectionStubTest, testnullptrCase001, TestSize.Level1)
{
    auto connection = sptr<RSClientToServiceConnection>::MakeSptr(0, renderServiceAgent_,
            renderProcessManagerAgent_, screenManagerAgent_, nullptr,
            renderService_.vsyncManager_->GetVsyncManagerAgent());

    ASSERT_NE(connection, nullptr);
    HgmCore::Instance().hgmAbilityEnabled_ = true;
    auto renderProcessManagerAgent = connection->renderProcessManagerAgent_;
    connection->renderProcessManagerAgent_ = nullptr;
    // test GetPixelMapByProcessId
    std::vector<PixelMapInfo> pixelMapInfoVector = {};
    int32_t repCode = 0;
    connection->GetPixelMapByProcessId(pixelMapInfoVector, 0, repCode);
    // test CreatePixelMapFromSurfaceBuffer
    {
        Rect srcRect;
        std::shared_ptr<Media::PixelMap> pixelMap = nullptr;
        EXPECT_EQ(connection->CreatePixelMapFromSurfaceBuffer(nullptr, srcRect,
            GraphicTransformType::GRAPHIC_ROTATE_NONE, false, pixelMap), ERR_INVALID_VALUE);
        // a non-null buffer passes the buffer check and reaches the null renderProcessManagerAgent_
        sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
        ASSERT_NE(buffer, nullptr);
        EXPECT_EQ(connection->CreatePixelMapFromSurfaceBuffer(buffer, srcRect,
            GraphicTransformType::GRAPHIC_ROTATE_NONE, false, pixelMap), ERR_INVALID_VALUE);
    }
    // test SetWatermark
    std::string name("");
    bool success = false;
    connection->SetWatermark(name, nullptr, success);
    auto screenManagerAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    // test GetDefaultScreenId
    uint64_t screenId = 0;
    connection->GetDefaultScreenId(screenId);
    // test GetAllScreenIds
    connection->GetAllScreenIds();
    // test SetVirtualScreenBlackList
    std::vector<NodeId> blackList = {};
    connection->SetVirtualScreenBlackList(INVALID_SCREEN_ID, blackList);
    // test AddVirtualScreenBlackList
    connection->AddVirtualScreenBlackList(INVALID_SCREEN_ID, blackList, repCode);
    // test RemoveVirtualScreenBlackList
    connection->RemoveVirtualScreenBlackList(INVALID_SCREEN_ID, blackList, repCode);
    // test AddVirtualScreenWhiteList
    std::vector<NodeId> whiteList = {};
    connection->AddVirtualScreenWhiteList(INVALID_SCREEN_ID, whiteList, repCode);
    // test RemoveVirtualScreenWhiteList
    connection->RemoveVirtualScreenWhiteList(INVALID_SCREEN_ID, whiteList, repCode);
    // test SetVirtualScreenSecurityExemptionList
    std::vector<NodeId> securityExemptionList = {};
    connection->SetVirtualScreenSecurityExemptionList(INVALID_SCREEN_ID, securityExemptionList);
    // test SetScreenSecurityMask
    connection->SetScreenSecurityMask(INVALID_SCREEN_ID, nullptr);
    // test SetMirrorScreenVisibleRect
    Rect mainScreenRect;
    connection->SetMirrorScreenVisibleRect(INVALID_SCREEN_ID, mainScreenRect, false);
    // test SetCastScreenEnableSkipWindow
    connection->SetCastScreenEnableSkipWindow(INVALID_SCREEN_ID, false);
    // test SetVirtualScreenSurface
    connection->SetVirtualScreenSurface(INVALID_SCREEN_ID, nullptr);
    // test RemoveVirtualScreen
    connection->RemoveVirtualScreen(INVALID_SCREEN_ID);
    // test SetScreenChangeCallback
    connection->SetScreenChangeCallback(nullptr);
    // test SetScreenSwitchingNotifyCallback
    connection->SetScreenSwitchingNotifyCallback(nullptr);
    // test SetBrightnessInfoChangeCallback
    connection->SetBrightnessInfoChangeCallback(nullptr);
    // test SetScreenActiveMode
    connection->SetScreenActiveMode(INVALID_SCREEN_ID, 0);
    // test SetScreenRefreshRate
    auto hgmContext = connection->hgmContext_;
    connection->hgmContext_ = nullptr;
    connection->SetScreenRefreshRate(INVALID_SCREEN_ID, 0, 0);
    // test SetRefreshRateMode
    connection->SetRefreshRateMode(0);
    // test SyncFrameRateRange
    FrameRateLinkerId frameRateLinkerId = 0;
    FrameRateRange range;
    connection->SyncFrameRateRange(frameRateLinkerId, range, 0);
    auto renderServiceAgent = connection->renderServiceAgent_;
    connection->renderServiceAgent_ = nullptr;
    connection->SyncFrameRateRange(frameRateLinkerId, range, 0);
    connection->hgmContext_ = hgmContext;
    connection->SyncFrameRateRange(frameRateLinkerId, range, 0);
    connection->hgmContext_ = nullptr;
    // test UnregisterFrameRateLinker
    connection->UnregisterFrameRateLinker(frameRateLinkerId);
    // test GetScreenCurrentRefreshRate
    connection->GetScreenCurrentRefreshRate(INVALID_SCREEN_ID);
    // test GetScreenSupportedRefreshRates
    connection->GetScreenSupportedRefreshRates(INVALID_SCREEN_ID);
    // test SetShowRefreshRateEnabled
    connection->SetShowRefreshRateEnabled(false, 0);
    // test GetRealtimeRefreshRate
    connection->GetRealtimeRefreshRate(INVALID_SCREEN_ID);
    connection->screenManagerAgent_ = screenManagerAgent;
    connection->GetRealtimeRefreshRate(INVALID_SCREEN_ID);
    connection->renderProcessManagerAgent_ = renderProcessManagerAgent;
    connection->GetRealtimeRefreshRate(INVALID_SCREEN_ID);
    connection->hgmContext_ = hgmContext;
    connection->GetRealtimeRefreshRate(INVALID_SCREEN_ID);
    connection->screenManagerAgent_ = nullptr;
    connection->GetRealtimeRefreshRate(INVALID_SCREEN_ID);
    connection->renderProcessManagerAgent_ = nullptr;
    connection->hgmContext_ = nullptr;
    // test GetRefreshInfo
    connection->GetRefreshInfo(0);
    // test GetRefreshInfoToSP
    connection->GetRefreshInfoToSP(INVALID_SCREEN_ID);
    // test GetRefreshInfoByPidAndUniqueId
    connection->GetRefreshInfoByPidAndUniqueId(0, 0);
    // test GetCurrentRefreshRateMode
    connection->GetCurrentRefreshRateMode();
    // test SetPhysicalScreenResolution
    connection->SetPhysicalScreenResolution(INVALID_SCREEN_ID, 0, 0);
    connection->screenManagerAgent_ = screenManagerAgent;
    connection->SetPhysicalScreenResolution(INVALID_SCREEN_ID, 0, 0);
    connection->screenManagerAgent_ = nullptr;
    // test SetRogScreenResolution
    connection->SetRogScreenResolution(INVALID_SCREEN_ID, 0, 0, ScreenSamplingMode::DEVICE_DSS);
    // test GetRogScreenResolution
    uint32_t width = 0;
    uint32_t height = 0;
    connection->GetRogScreenResolution(INVALID_SCREEN_ID, width, height);
    // test MarkPowerOffNeedProcessOneFrame
    connection->MarkPowerOffNeedProcessOneFrame();
    // test RepaintEverything
    connection->RepaintEverything();
    // test ForceRefreshOneFrameWithNextVSync
    connection->renderProcessManagerAgent_ = renderProcessManagerAgent;
    ASSERT_NE(connection->renderProcessManagerAgent_, nullptr);
    connection->ForceRefreshOneFrameWithNextVSync();
    connection->renderProcessManagerAgent_ = nullptr;
    // test DisablePowerOffRenderControl
    connection->DisablePowerOffRenderControl(INVALID_SCREEN_ID);
    // test SetScreenPowerStatus
    connection->SetScreenPowerStatus(INVALID_SCREEN_ID, ScreenPowerStatus::INVALID_POWER_STATUS);
    connection->screenManagerAgent_ = screenManagerAgent;
    connection->SetScreenPowerStatus(INVALID_SCREEN_ID, ScreenPowerStatus::INVALID_POWER_STATUS);
    connection->screenManagerAgent_ = nullptr;
    connection->renderServiceAgent_ = renderServiceAgent;
    connection->SetScreenPowerStatus(INVALID_SCREEN_ID, ScreenPowerStatus::INVALID_POWER_STATUS);
    connection->renderServiceAgent_ = nullptr;
    // test GetVirtualScreenResolution
    connection->GetVirtualScreenResolution(INVALID_SCREEN_ID);
    connection->screenManagerAgent_ = screenManagerAgent;
    connection->GetVirtualScreenResolution(INVALID_SCREEN_ID);
    connection->screenManagerAgent_ = nullptr;
    // test GetTotalAppMemSize
    float cpuMemSize = 0.0;
    float gpuMemSize = 0.0;
    connection->GetTotalAppMemSize(cpuMemSize, gpuMemSize);
    // test GetMemoryGraphic
    connection->GetMemoryGraphic(0);
    // test GetMemoryGraphics
    connection->GetMemoryGraphics();
    // test GetScreenSupportedModes
    connection->GetScreenSupportedModes(INVALID_SCREEN_ID);
    // test GetScreenCapability
    connection->GetScreenCapability(INVALID_SCREEN_ID);
    // test GetScreenPowerStatus
    uint32_t status = 0;
    connection->GetScreenPowerStatus(INVALID_SCREEN_ID, status);
    // test GetScreenData
    connection->GetScreenData(INVALID_SCREEN_ID);
    // test GetScreenBacklight
    int32_t level = 0;
    connection->GetScreenBacklight(INVALID_SCREEN_ID, level);
    // test SetScreenBacklight
    connection->SetScreenBacklight(RsScreenBrightnessData(INVALID_SCREEN_ID, level));
    // test GetScreenSupportedColorGamuts
    std::vector<ScreenColorGamut> gamutMode = {};
    connection->GetScreenSupportedColorGamuts(INVALID_SCREEN_ID, gamutMode);
    // test GetScreenSupportedMetaDataKeys
    std::vector<ScreenHDRMetadataKey> keys = {};
    connection->GetScreenSupportedMetaDataKeys(INVALID_SCREEN_ID, keys);
    // test GetScreenColorGamut and SetScreenColorGamut
    ScreenColorGamut screenColorGamut;
    connection->SetScreenColorGamut(INVALID_SCREEN_ID, 0);
    connection->GetScreenColorGamut(INVALID_SCREEN_ID, screenColorGamut);
    connection->screenManagerAgent_ = screenManagerAgent;
    connection->SetScreenColorGamut(INVALID_SCREEN_ID, 0);
    connection->GetScreenColorGamut(INVALID_SCREEN_ID, screenColorGamut);
    connection->screenManagerAgent_ = nullptr;
    // test SetScreenGamutMap
    ScreenGamutMap gamutMapMode = ScreenGamutMap::GAMUT_MAP_CONSTANT;
    connection->SetScreenGamutMap(INVALID_SCREEN_ID, gamutMapMode);
    // test SetScreenCorrection
    ScreenRotation screenRotation = ScreenRotation::ROTATION_0;
    connection->SetScreenCorrection(INVALID_SCREEN_ID, screenRotation);
    // test SetVirtualMirrorScreenCanvasRotation and SetVirtualScreenAutoRotation
    connection->SetVirtualMirrorScreenCanvasRotation(INVALID_SCREEN_ID, false);
    connection->SetVirtualScreenAutoRotation(INVALID_SCREEN_ID, false);
    connection->screenManagerAgent_ = screenManagerAgent;
    connection->SetVirtualMirrorScreenCanvasRotation(INVALID_SCREEN_ID, false);
    connection->SetVirtualScreenAutoRotation(INVALID_SCREEN_ID, false);
    connection->screenManagerAgent_ = nullptr;
    // test SetVirtualMirrorScreenScaleMode
    ScreenScaleMode scaleMode = ScreenScaleMode::FILL_MODE;
    connection->SetVirtualMirrorScreenScaleMode(INVALID_SCREEN_ID, scaleMode);
    // test GetScreenGamutMap
    connection->GetScreenGamutMap(INVALID_SCREEN_ID, gamutMapMode);
    // test GetScreenHDRCapability
    RSScreenHDRCapability screenHdrCapability;
    connection->GetScreenHDRCapability(INVALID_SCREEN_ID, screenHdrCapability);
    // test GetPixelFormat and SetPixelFormat
    GraphicPixelFormat pixelFormat = GraphicPixelFormat::GRAPHIC_PIXEL_FMT_CLUT8;
    connection->SetPixelFormat(INVALID_SCREEN_ID, pixelFormat);
    connection->GetPixelFormat(INVALID_SCREEN_ID, pixelFormat);
    // test GetScreenSupportedHDRFormats
    std::vector<ScreenHDRFormat> hdrFormats = {};
    connection->GetScreenSupportedHDRFormats(INVALID_SCREEN_ID, hdrFormats);
    // test GetScreenHDRFormat
    ScreenHDRFormat hdrFormat;
    connection->GetScreenHDRFormat(INVALID_SCREEN_ID, hdrFormat);
    // test GetScreenSupportedColorSpaces
    std::vector<GraphicCM_ColorSpaceType> colorSpaces;
    connection->GetScreenSupportedColorSpaces(INVALID_SCREEN_ID, colorSpaces);
    // test GetScreenColorSpace and SetScreenColorSpace
    GraphicCM_ColorSpaceType colorSpace = GraphicCM_ColorSpaceType::GRAPHIC_CM_COLORSPACE_NONE;
    connection->SetScreenColorSpace(INVALID_SCREEN_ID, colorSpace);
    connection->GetScreenColorSpace(INVALID_SCREEN_ID, colorSpace);
    // test GetScreenType
    RSScreenType screenType;
    connection->GetScreenType(INVALID_SCREEN_ID, screenType);
    // test RegisterTypeface
    std::shared_ptr<Drawing::Typeface> typeface = nullptr;
    connection->RegisterTypeface(0, typeface);
    // test UnRegisterTypeface
    connection->UnRegisterTypeface(0);
    // test GetDisplayIdentificationData
    uint8_t outPort = 0;
    std::vector<uint8_t> edidData = {};
    connection->GetDisplayIdentificationData(INVALID_SCREEN_ID, outPort, edidData);
    // test SetVirtualScreenRefreshRate and SetScreenActiveRect
    int32_t resCode = 0;
    uint32_t actualRefreshRate = 0;
    connection->SetVirtualScreenRefreshRate(0, 0, resCode, actualRefreshRate);
    Rect activeRect;
    uint32_t setScreenActiveRectRepCode = 0;
    connection->SetScreenActiveRect(INVALID_SCREEN_ID, activeRect, setScreenActiveRectRepCode);
    connection->screenManagerAgent_ = screenManagerAgent;
    connection->SetVirtualScreenRefreshRate(0, 0, resCode, actualRefreshRate);
    connection->SetScreenActiveRect(INVALID_SCREEN_ID, activeRect, setScreenActiveRectRepCode);
    connection->screenManagerAgent_ = nullptr;
    // teset SetScreenOffset
    connection->SetScreenOffset(INVALID_SCREEN_ID, 0, 0);
    // test SetScreenFrameGravity
    connection->SetScreenFrameGravity(INVALID_SCREEN_ID, 0);
    // test RegisterHgmConfigChangeCallback
    connection->RegisterHgmConfigChangeCallback(nullptr);
    // test RegisterHgmRefreshRateModeChangeCallback
    connection->RegisterHgmRefreshRateModeChangeCallback(nullptr);
    // test RegisterHgmRefreshRateUpdateCallback
    connection->RegisterHgmRefreshRateUpdateCallback(nullptr);
    // test RegisterFrameRateLinkerExpectedFpsUpdateCallback
    connection->RegisterFrameRateLinkerExpectedFpsUpdateCallback(0, nullptr);
    // test ShowWatermark
    std::shared_ptr<Media::PixelMap> watermarkImg = nullptr;
    connection->ShowWatermark(watermarkImg, false);
    connection->renderProcessManagerAgent_ = renderProcessManagerAgent;
    connection->ShowWatermark(watermarkImg, false);
    connection->renderProcessManagerAgent_ = nullptr;
    // test ResizeVirtualScreen
    connection->ResizeVirtualScreen(INVALID_SCREEN_ID, 0, 0);
    // test ReportJankStats
    connection->ReportJankStats();
    // test NotifyLightFactorStatus
    connection->NotifyLightFactorStatus(0);
    // test NotifyAppStrategyConfigChangeEvent
    const std::string pkgName = "";
    const std::vector<std::pair<std::string, std::string>> newConfig = {};
    connection->NotifyAppStrategyConfigChangeEvent(pkgName, 0, newConfig);
    // test NotifyRefreshRateEvent
    EventInfo eventInfo;
    connection->NotifyRefreshRateEvent(eventInfo);
    // tese SetWindowExpectedRefreshRate
    const std::unordered_map<uint64_t, EventInfo> eventInfos = {};
    connection->SetWindowExpectedRefreshRate(eventInfos);
    // test SetWindowExpectedRefreshRate
    std::unordered_map<std::string, EventInfo> refreshRateEventInfos = {};
    connection->SetWindowExpectedRefreshRate(refreshRateEventInfos);
    // test NotifySoftVsyncRateDiscountEvent
    connection->NotifySoftVsyncRateDiscountEvent(0, pkgName, 0);
    // test NotifyTouchEvent
    auto vsyncManagerAgent = connection->vsyncManagerAgent_;
    connection->vsyncManagerAgent_ = nullptr;
    connection->NotifyTouchEvent(0, 0, 0);
    connection->vsyncManagerAgent_ = vsyncManagerAgent;
    // test NotifyDynamicModeEvent
    connection->NotifyDynamicModeEvent(false);
    // test NotifyHgmConfigEvent
    connection->NotifyHgmConfigEvent(pkgName, false);
    // test NotifyXComponentExpectedFrameRate
    connection->NotifyXComponentExpectedFrameRate(pkgName, 0);
    // test ReportEventResponse and ReportEventComplete and ReportEventJankFrame
    DataBaseRs responseInfo;
    connection->ReportEventResponse(responseInfo);
    connection->ReportEventComplete(responseInfo);
    connection->ReportEventJankFrame(responseInfo);
    connection->renderProcessManagerAgent_ = renderProcessManagerAgent;
    connection->ReportEventResponse(responseInfo);
    connection->ReportEventComplete(responseInfo);
    connection->ReportEventJankFrame(responseInfo);
    connection->renderProcessManagerAgent_ = nullptr;
    // test ReportRsSceneJankStart and ReportRsSceneJankEnd
    AppInfo jankInfo;
    connection->ReportRsSceneJankStart(jankInfo);
    connection->ReportRsSceneJankEnd(jankInfo);
    connection->renderProcessManagerAgent_ = renderProcessManagerAgent;
    connection->ReportRsSceneJankStart(jankInfo);
    connection->ReportRsSceneJankEnd(jankInfo);
    connection->renderProcessManagerAgent_ = nullptr;
    // test ReportGameStateData
    GameStateData reportGameStateData;
    connection->ReportGameStateData(reportGameStateData);
    connection->renderProcessManagerAgent_ = renderProcessManagerAgent;
    connection->ReportGameStateData(reportGameStateData);
    connection->renderProcessManagerAgent_ = nullptr;
    // test SetCacheEnabledForRotation
    connection->SetCacheEnabledForRotation(false);
    // test func of infoCollection when renderProcessManagerAgent_ is nullptr
    connection->GetActiveDirtyRegionInfo();
    connection->GetGlobalDirtyRegionInfo();
 	connection->GetLayerComposeInfo();
 	connection->GetHwcDisabledReasonInfo();
 	int64_t hdrOnDuration = 0;
 	connection->GetHdrOnDuration(hdrOnDuration);
    // test GetHdrOnDuration and SetVmaCacheStatus and SetCurtainScreenUsingStatus
    connection->renderProcessManagerAgent_ = renderProcessManagerAgent;
    ASSERT_NE(connection->renderProcessManagerAgent_, nullptr);
    // test func of infoCollection when renderProcessManagerAgent_ is not nullptr
 	connection->GetActiveDirtyRegionInfo();
 	connection->GetGlobalDirtyRegionInfo();
 	connection->GetLayerComposeInfo();
 	connection->GetHwcDisabledReasonInfo();
    connection->GetHdrOnDuration(hdrOnDuration);
    connection->SetVmaCacheStatus(false);
    connection->SetCurtainScreenUsingStatus(false);
    connection->renderProcessManagerAgent_ = nullptr;
    // test RegisterUIExtensionCallback
    connection->RegisterUIExtensionCallback(0, nullptr);
    connection->renderProcessManagerAgent_ = renderProcessManagerAgent;
    ASSERT_NE(connection->renderProcessManagerAgent_, nullptr);
    connection->RegisterUIExtensionCallback(0, nullptr);
    connection->renderProcessManagerAgent_ = nullptr;
    // test SetVirtualScreenStatus
    bool setVirtualScreenStatusRet = false;
    connection->SetVirtualScreenStatus(
        INVALID_SCREEN_ID, VirtualScreenStatus::VIRTUAL_SCREEN_INVALID_STATUS, setVirtualScreenStatusRet);
    // test SetLayerTop and SetForceRefresh
    connection->SetLayerTop(pkgName, false);
    connection->renderProcessManagerAgent_ = renderProcessManagerAgent;
    ASSERT_NE(connection->renderProcessManagerAgent_, nullptr);
    connection->SetLayerTop(pkgName, false);
    connection->SetHdrForceHwcEnabled(pkgName, false);
    connection->SetForceRefresh(pkgName, false);
    connection->renderProcessManagerAgent_ = nullptr;
    // test SetColorFollow
    connection->SetColorFollow(pkgName, false);
    connection->renderProcessManagerAgent_ = renderProcessManagerAgent;
    ASSERT_NE(connection->renderProcessManagerAgent_, nullptr);
    connection->SetColorFollow(pkgName, false);
    connection->renderProcessManagerAgent_ = nullptr;
    // test NotifyScreenSwitched
    connection->NotifyScreenSwitched();
    connection->screenManagerAgent_ = screenManagerAgent;
    ASSERT_NE(connection->screenManagerAgent_, nullptr);
    connection->NotifyScreenSwitched();
    connection->screenManagerAgent_ = nullptr;
    // test RegisterSelfDrawingNodeRectChangeCallback and UnRegisterSelfDrawingNodeRectChangeCallback
    RectConstraint constraint;
    connection->RegisterSelfDrawingNodeRectChangeCallback(constraint, nullptr);
    connection->UnRegisterSelfDrawingNodeRectChangeCallback();
    // test NotifyPageName
    connection->NotifyPageName(pkgName, pkgName, false);
    connection->hgmContext_ = hgmContext;
    ASSERT_NE(connection->hgmContext_, nullptr);
    connection->NotifyPageName(pkgName, pkgName, false);
    connection->hgmContext_ = nullptr;
    // test AvcodecVideoStart and AvcodecVideoStop and AvcodecVideoGet and AvcodecVideoGetRecent
    std::vector<uint64_t> uniqueIdList = {};
    std::vector<std::string> surfaceNameList = {};
    connection->AvcodecVideoStart(uniqueIdList, surfaceNameList, 0, 0);
    connection->AvcodecVideoStop(uniqueIdList, surfaceNameList, 0);
    connection->AvcodecVideoGet(0);
    connection->AvcodecVideoGetRecent();
    // test SetBehindWindowFilterEnabled and GetBehindWindowFilterEnabled
    connection->SetBehindWindowFilterEnabled(false);
    bool getBehindWindowFilterEnabledRet = false;
    connection->GetBehindWindowFilterEnabled(getBehindWindowFilterEnabledRet);
    connection->renderProcessManagerAgent_ = renderProcessManagerAgent;
    ASSERT_NE(connection->renderProcessManagerAgent_, nullptr);
    connection->SetBehindWindowFilterEnabled(false);
    connection->GetBehindWindowFilterEnabled(getBehindWindowFilterEnabledRet);
    connection->renderProcessManagerAgent_ = nullptr;
    // test GetPidGpuMemoryInMB
    float gpuMemInMB = 0.0;
    connection->GetPidGpuMemoryInMB(0, gpuMemInMB);

    // restore
    connection->renderProcessManagerAgent_ = renderProcessManagerAgent;
    connection->hgmContext_ = hgmContext;
    connection->screenManagerAgent_ = screenManagerAgent;
    connection->vsyncManagerAgent_ = vsyncManagerAgent;
    connection->renderServiceAgent_ = renderServiceAgent;
}

/**
 * @tc.name: testnullptrCase009
 * @tc.desc: Test testnullptrCase
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, testnullptrCase009, TestSize.Level1)
{
    auto connection = sptr<RSClientToServiceConnection>::MakeSptr(0, renderServiceAgent_,
        renderProcessManagerAgent_, screenManagerAgent_, nullptr,
        renderService_.vsyncManager_->GetVsyncManagerAgent());
    ASSERT_NE(connection, nullptr);

    auto renderProcessManagerAgent = connection->renderProcessManagerAgent_;
    auto vsyncManagerAgent = connection->vsyncManagerAgent_;

    connection->renderProcessManagerAgent_ = nullptr;
    // test NotifyLightFactorStatus
    connection->NotifyLightFactorStatus(0);
    // test NotifyAppStrategyConfigChangeEvent
    const std::string pkgName = "";
    const std::vector<std::pair<std::string, std::string>> newConfig = {};
    connection->NotifyAppStrategyConfigChangeEvent(pkgName, 0, newConfig);
    // test NotifyRefreshRateEvent
    EventInfo eventInfo;
    connection->NotifyRefreshRateEvent(eventInfo);
    // tese SetWindowExpectedRefreshRate
    const std::unordered_map<uint64_t, EventInfo> eventInfos = {};
    connection->SetWindowExpectedRefreshRate(eventInfos);
    // test SetWindowExpectedRefreshRate
    std::unordered_map<std::string, EventInfo> refreshRateEventInfos = {};
    connection->SetWindowExpectedRefreshRate(refreshRateEventInfos);
    // test NotifySoftVsyncRateDiscountEvent
    connection->NotifySoftVsyncRateDiscountEvent(0, pkgName, 0);
    // test NotifyTouchEvent
    connection->vsyncManagerAgent_ = nullptr;
    connection->NotifyTouchEvent(0, 0, 0);
    connection->vsyncManagerAgent_ = vsyncManagerAgent;
    // test NotifyDynamicModeEvent
    connection->NotifyDynamicModeEvent(false);
    // test NotifyHgmConfigEvent
    connection->NotifyHgmConfigEvent(pkgName, false);
    // test NotifyXComponentExpectedFrameRate
    connection->NotifyXComponentExpectedFrameRate(pkgName, 0);
    // test SetHgmExclusiveScreen
    connection->SetHgmExclusiveScreen(std::nullopt);
    connection->SetHgmExclusiveScreen(static_cast<ScreenId>(0));
    auto hgmContext = connection->hgmContext_;
    connection->hgmContext_ = nullptr;
    EXPECT_FALSE(connection->SetHgmExclusiveScreen(std::nullopt));
    connection->hgmContext_ = hgmContext;
}

/**
 * @tc.name: CreateVSyncConnectionTest
 * @tc.desc: Test CreateVSyncConnection
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, CreateVSyncConnectionTest, TestSize.Level1)
{
    uint32_t interfaceCode = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::CREATE_VSYNC_CONNECTION);
 
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint64_t id = 1;
    NodeId windowNodeID = 10;
    bool fromXcomponent = false;
    sptr<VSyncIConnectionToken> vsyncIConnectionToken = new IRemoteStub<VSyncIConnectionToken>();
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("testConn");
    data.WriteRemoteObject(vsyncIConnectionToken->AsObject());
    data.WriteUint64(id);
    data.WriteUint64(windowNodeID);
    data.WriteBool(fromXcomponent);

    auto res = connectionStub_->OnRemoteRequest(static_cast<uint32_t>(interfaceCode), data, reply, option);
    ASSERT_NE(res, ERR_OK);
}

/**
 * @tc.name: SetRogScreenResolutionTest000
 * @tc.desc: Test SetRogScreenResolution with null screenManagerAgent_
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetRogScreenResolutionTest000, TestSize.Level1)
{
    auto connection = sptr<RSClientToServiceConnection>::MakeSptr(0, nullptr,
        renderProcessManagerAgent_, nullptr, nullptr,
        renderService_.vsyncManager_->GetVsyncManagerAgent());
    ASSERT_NE(connection, nullptr);

    ScreenId screenId = 0;
    uint32_t width = 1920;
    uint32_t height = 1080;
    int32_t ret = connection->SetRogScreenResolution(screenId, width, height, ScreenSamplingMode::DEVICE_DSS);
    EXPECT_EQ(ret, StatusCode::RS_CONNECTION_ERROR);
}

/**
 * @tc.name: SetRogScreenResolutionTest002
 * @tc.desc: Test SetRogScreenResolution with null renderProcessManagerAgent_
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetRogScreenResolutionTest002, TestSize.Level1)
{
    auto connection = sptr<RSClientToServiceConnection>::MakeSptr(0, renderServiceAgent_,
        nullptr, screenManagerAgent_, nullptr,
        renderService_.vsyncManager_->GetVsyncManagerAgent());
    ASSERT_NE(connection, nullptr);

    ScreenId screenId = 0;
    uint32_t width = 1920;
    uint32_t height = 1080;
    int32_t ret = connection->SetRogScreenResolution(screenId, width, height, ScreenSamplingMode::DEVICE_DSS);
    // Should return RS_CONNECTION_ERROR when renderProcessManagerAgent_ is null
    EXPECT_EQ(ret, RS_CONNECTION_ERROR);
}

/**
 * @tc.name: SetRogScreenResolutionTest003
 * @tc.desc: Test SetRogScreenResolution width=0, height=0
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetRogScreenResolutionTest003, TestSize.Level1)
{
    auto connection = sptr<RSClientToServiceConnection>::MakeSptr(0, nullptr,
        renderProcessManagerAgent_, nullptr, nullptr,
        renderService_.vsyncManager_->GetVsyncManagerAgent());
    ASSERT_NE(connection, nullptr);

    ScreenId screenId = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    int32_t ret = connection->SetRogScreenResolution(screenId, width, height, ScreenSamplingMode::DEVICE_DSS);
    EXPECT_EQ(ret, StatusCode::RS_CONNECTION_ERROR);
}

/**
 * @tc.name: ATC_NotifyRefreshRateEvent
 * @tc.desc: Test ATC_NotifyRefreshRateEvent
 * @tc.type: FUNC
 * @tc.require: issue20726
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ATC_NotifyRefreshRateEvent, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    EventInfo eventInfo;
    eventInfo.eventName = "GPU_FREQ_PREF";
    connectionStub_->NotifyRefreshRateEvent(eventInfo);
    ASSERT_EQ(eventInfo.eventName, "GPU_FREQ_PREF");
}

/**
 * @tc.name: RegisterExposedEventCallbackDirectTest001
 * @tc.desc: Test RegisterExposedEventCallback directly with nullptr screenManagerAgent
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterExposedEventCallbackDirectTest001, TestSize.Level1)
{
    auto connection = sptr<RSClientToServiceConnection>::MakeSptr(0, renderServiceAgent_,
        renderProcessManagerAgent_, screenManagerAgent_, nullptr,
        renderService_.vsyncManager_->GetVsyncManagerAgent());
    ASSERT_NE(connection, nullptr);

    auto screenManagerAgent = connection->screenManagerAgent_;
    ASSERT_NE(screenManagerAgent, nullptr);

    connection->screenManagerAgent_ = nullptr;
    sptr<RSIExposedEventCallback> callback = new RSExposedEventCallbackStubMock();
    RSExposedEventType type = RSExposedEventType::EXT_SCREEN_UNSUPPORT;
    int32_t result = connection->RegisterExposedEventCallback(type, callback);
    EXPECT_EQ(result, StatusCode::SCREEN_NOT_FOUND);

    connection->screenManagerAgent_ = screenManagerAgent;
}

/**
 * @tc.name: RegisterExposedEventCallbackDirectTest002
 * @tc.desc: Test RegisterExposedEventCallback directly with valid callback
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterExposedEventCallbackDirectTest002, TestSize.Level1)
{
    auto connection = sptr<RSClientToServiceConnection>::MakeSptr(0, renderServiceAgent_,
        renderProcessManagerAgent_, screenManagerAgent_, nullptr,
        renderService_.vsyncManager_->GetVsyncManagerAgent());
    ASSERT_NE(connection, nullptr);

    ASSERT_NE(connection->screenManagerAgent_, nullptr);

    sptr<RSIExposedEventCallback> callback = new RSExposedEventCallbackStubMock();
    RSExposedEventType type = RSExposedEventType::EXT_SCREEN_UNSUPPORT;
    int32_t result = connection->RegisterExposedEventCallback(type, callback);
    EXPECT_EQ(result, StatusCode::SUCCESS);
}

/**
 * @tc.name: RegisterExposedEventCallbackDirectTest003
 * @tc.desc: Test RegisterExposedEventCallback directly with nullptr callback
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, RegisterExposedEventCallbackDirectTest003, TestSize.Level1)
{
    auto connection = sptr<RSClientToServiceConnection>::MakeSptr(0, renderServiceAgent_,
        renderProcessManagerAgent_, screenManagerAgent_, nullptr,
        renderService_.vsyncManager_->GetVsyncManagerAgent());
    ASSERT_NE(connection, nullptr);

    ASSERT_NE(connection->screenManagerAgent_, nullptr);

    sptr<RSIExposedEventCallback> callback = nullptr;
    RSExposedEventType type = RSExposedEventType::EXT_SCREEN_UNSUPPORT;
    int32_t result = connection->RegisterExposedEventCallback(type, callback);
    EXPECT_EQ(result, StatusCode::SUCCESS);
}

/**
 * @tc.name: ReportGameStateTest001
 * @tc.desc: Test ReportGameStateData
 * @tc.type: FUNC
 * @tc.require: issue21752
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ReportGameStateTest001, TestSize.Level1)
{
    EXPECT_NE(connectionStub_, nullptr);
    EXPECT_NE(connectionStub_->renderServiceAgent_, nullptr);
    sptr<RSClientToServiceConnection> clientToServiceConnection =
        iface_cast<RSClientToServiceConnection>(connectionStub_);
    EXPECT_NE(clientToServiceConnection, nullptr);
    EXPECT_NE(clientToServiceConnection->renderServiceAgent_, nullptr);
    clientToServiceConnection->renderServiceAgent_->renderService_.InitGameFrameHandler();
    auto& handler = clientToServiceConnection->renderServiceAgent_->renderService_.GetGameFrameHandler();
    EXPECT_NE(handler, nullptr);
    GameStateData data = { 0, 0, 0, 0, "bundleName" };
    clientToServiceConnection->ReportGameStateData(data);
}

/**
 * @tc.name: ReportGameStateTest002
 * @tc.desc: Test ReportGameStateData with null RSRenderServiceAgent pointer.
 * @tc.type: FUNC
 * @tc.require: issue21752
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ReportGameStateTest002, TestSize.Level1)
{
    EXPECT_NE(connectionStub_, nullptr);
    EXPECT_NE(connectionStub_->renderServiceAgent_, nullptr);
    auto renderServiceAgent = connectionStub_->renderServiceAgent_;
    connectionStub_->renderServiceAgent_ = nullptr;
    sptr<RSClientToServiceConnection> clientToServiceConnection =
        iface_cast<RSClientToServiceConnection>(connectionStub_);
    EXPECT_NE(clientToServiceConnection, nullptr);
    EXPECT_EQ(clientToServiceConnection->renderServiceAgent_, nullptr);
    GameStateData data = { 0, 0, 0, 0, "bundleName" };
    clientToServiceConnection->ReportGameStateData(data);
    connectionStub_->renderServiceAgent_ = renderServiceAgent;
}

/**
 * @tc.name: ReportGameStateTest003
 * @tc.desc: Test ReportGameStateData with null RsGameFrameHandler pointer.
 * @tc.type: FUNC
 * @tc.require: issue21752
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ReportGameStateTest003, TestSize.Level1)
{
    EXPECT_NE(connectionStub_, nullptr);
    EXPECT_NE(connectionStub_->renderServiceAgent_, nullptr);
    sptr<RSClientToServiceConnection> clientToServiceConnection =
        iface_cast<RSClientToServiceConnection>(connectionStub_);
    EXPECT_NE(clientToServiceConnection, nullptr);
    EXPECT_NE(clientToServiceConnection->renderServiceAgent_, nullptr);
    auto& temp = clientToServiceConnection->renderServiceAgent_->renderService_.rsGameFrameHandler_;
    clientToServiceConnection->renderServiceAgent_->renderService_.rsGameFrameHandler_ = nullptr;
    auto& handler = clientToServiceConnection->renderServiceAgent_->renderService_.GetGameFrameHandler();
    EXPECT_EQ(handler, nullptr);
    GameStateData data = { 0, 0, 0, 0, "bundleName" };
    clientToServiceConnection->ReportGameStateData(data);
    clientToServiceConnection->renderServiceAgent_->renderService_.rsGameFrameHandler_ = temp;
}

/**
 * @tc.name: SetHdrForceHwcEnabledStubTest001
 * @tc.desc: Test SetHdrForceHwcEnabled stub with enabled = true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetHdrForceHwcEnabledStubTest001, TestSize.Level1)
{
    MockAccessTokenKit::MockAccessTokenKitRet(0);
    MockAccessTokenKit::MockTokenType(true);
    MockAccessTokenKit::MockProcessName("stylus_service");
    setuid(7555);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("nodeIdStr");
    data.WriteBool(true);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_HDR_FORCE_HWC_ENABLED);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_NONE);
    setuid(0);
}

/**
 * @tc.name: SetHdrForceHwcEnabledStubTest002
 * @tc.desc: Test SetHdrForceHwcEnabled stub with ReadString fails
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetHdrForceHwcEnabledStubTest002, TestSize.Level1)
{
    MockAccessTokenKit::MockAccessTokenKitRet(0);
    MockAccessTokenKit::MockTokenType(true);
    MockAccessTokenKit::MockProcessName("stylus_service");
    setuid(7555);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_HDR_FORCE_HWC_ENABLED);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
    setuid(0);
}

/**
 * @tc.name: SetHdrForceHwcEnabledStubTest003
 * @tc.desc: Test SetHdrForceHwcEnabled stub when ReadBool fails
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetHdrForceHwcEnabledStubTest003, TestSize.Level1)
{
    MockAccessTokenKit::MockAccessTokenKitRet(0);
    MockAccessTokenKit::MockTokenType(true);
    MockAccessTokenKit::MockProcessName("stylus_service");
    setuid(7555);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteString("nodeIdStr");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_HDR_FORCE_HWC_ENABLED);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
    setuid(0);
}

/**
 * @tc.name: SendVideoRateInfo_ReadMapFiled
 * @tc.desc: Test SendVideoRateInfo stub when read map size failed.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SendVideoRateInfo_ReadMapFiled, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIDEO_RATE_INFO);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: SendVideoRateInfo_ReadMapSize0
 * @tc.desc: Test SendVideoRateInfo stub when map size is 0.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SendVideoRateInfo_ReadMapSize0, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(0);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIDEO_RATE_INFO);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: SendVideoRateInfo_ReadMapSizeExceedMax
 * @tc.desc: Test SendVideoRateInfo stub when map size > maxVideoInfoSize(32).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SendVideoRateInfo_ReadMapSizeExceedMax, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    const uint32_t maxVideoInfoSize = 32; // video rate info max map size is 32
    data.WriteUint32(maxVideoInfoSize + 1); // +1表示大于maxVideoInfoSize(32)
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIDEO_RATE_INFO);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: SendVideoRateInfo_ReadKeyFailed
 * @tc.desc: Test SendVideoRateInfo stub when read key failed.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SendVideoRateInfo_ReadKeyFailed, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(1);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIDEO_RATE_INFO);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: SendVideoRateInfo_ReadValueFailed
 * @tc.desc: Test SendVideoRateInfo stub when read value failed.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SendVideoRateInfo_ReadValueFailed, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(1);
    data.WriteString("key");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIDEO_RATE_INFO);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: SendVideoRateInfo_Success
 * @tc.desc: Test SendVideoRateInfo stub when success.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SendVideoRateInfo_Success, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(1);
    data.WriteString("key");
    data.WriteString("value");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_VIDEO_RATE_INFO);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_NONE);
}

/**
 * @tc.name: OnRemoteRequest_AddVirtualScreenSurface_Test001
 * @tc.desc: Test ADD_VIRTUAL_SCREEN_SURFACE read id failed
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_AddVirtualScreenSurface_Test001, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::ADD_VIRTUAL_SCREEN_SURFACE);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}
 
/**
 * @tc.name: OnRemoteRequest_AddVirtualScreenSurface_Test002
 * @tc.desc: Test ADD_VIRTUAL_SCREEN_SURFACE read configCount failed
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_AddVirtualScreenSurface_Test002, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::ADD_VIRTUAL_SCREEN_SURFACE);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}
 
/**
 * @tc.name: OnRemoteRequest_AddVirtualScreenSurface_Test003
 * @tc.desc: Test ADD_VIRTUAL_SCREEN_SURFACE configCount exceeds limit
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_AddVirtualScreenSurface_Test003, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::ADD_VIRTUAL_SCREEN_SURFACE);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    data.WriteUint32(17);
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}
 
/**
 * @tc.name: OnRemoteRequest_AddVirtualScreenSurface_Test004
 * @tc.desc: Test ADD_VIRTUAL_SCREEN_SURFACE read region failed
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_AddVirtualScreenSurface_Test004, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::ADD_VIRTUAL_SCREEN_SURFACE);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    data.WriteUint32(1);
    data.WriteRemoteObject(nullptr);
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}
 
/**
 * @tc.name: OnRemoteRequest_AddVirtualScreenSurface_Test005
 * @tc.desc: Test ADD_VIRTUAL_SCREEN_SURFACE success with null surface
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_AddVirtualScreenSurface_Test005, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::ADD_VIRTUAL_SCREEN_SURFACE);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    data.WriteUint32(1);
    data.WriteRemoteObject(nullptr);
    data.WriteInt32(0);
    data.WriteInt32(0);
    data.WriteInt32(100);
    data.WriteInt32(100);
    ASSERT_EQ(ERR_NONE, connectionStub_->OnRemoteRequest(code, data, reply, option));
}
 
/**
 * @tc.name: OnRemoteRequest_AddVirtualScreenSurface_Test006
 * @tc.desc: Test ADD_VIRTUAL_SCREEN_SURFACE success with empty configs
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_AddVirtualScreenSurface_Test006, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::ADD_VIRTUAL_SCREEN_SURFACE);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    data.WriteUint32(0);
    ASSERT_EQ(ERR_NONE, connectionStub_->OnRemoteRequest(code, data, reply, option));
}
 
/**
 * @tc.name: OnRemoteRequest_RemoveVirtualScreenSurface_Test001
 * @tc.desc: Test REMOVE_VIRTUAL_SCREEN_SURFACE read id failed
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_RemoveVirtualScreenSurface_Test001, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::REMOVE_VIRTUAL_SCREEN_SURFACE);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}
 
/**
 * @tc.name: OnRemoteRequest_RemoveVirtualScreenSurface_Test002
 * @tc.desc: Test REMOVE_VIRTUAL_SCREEN_SURFACE read surfaceCount failed
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_RemoveVirtualScreenSurface_Test002, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::REMOVE_VIRTUAL_SCREEN_SURFACE);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}
 
/**
 * @tc.name: OnRemoteRequest_RemoveVirtualScreenSurface_Test003
 * @tc.desc: Test REMOVE_VIRTUAL_SCREEN_SURFACE surfaceCount exceeds limit
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_RemoveVirtualScreenSurface_Test003, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::REMOVE_VIRTUAL_SCREEN_SURFACE);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    data.WriteUint32(17);
    ASSERT_EQ(ERR_INVALID_DATA, connectionStub_->OnRemoteRequest(code, data, reply, option));
}
 
/**
 * @tc.name: OnRemoteRequest_RemoveVirtualScreenSurface_Test004
 * @tc.desc: Test REMOVE_VIRTUAL_SCREEN_SURFACE read surface failed (null remoteObject)
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_RemoveVirtualScreenSurface_Test004, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::REMOVE_VIRTUAL_SCREEN_SURFACE);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    data.WriteUint32(1);
    data.WriteRemoteObject(nullptr);
    ASSERT_EQ(ERR_NULL_OBJECT, connectionStub_->OnRemoteRequest(code, data, reply, option));
}
 
/**
 * @tc.name: OnRemoteRequest_RemoveVirtualScreenSurface_Test005
 * @tc.desc: Test REMOVE_VIRTUAL_SCREEN_SURFACE success with empty surfaces
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, OnRemoteRequest_RemoveVirtualScreenSurface_Test005, TestSize.Level1)
{
    MockNativeToken mockToken("foundation");
    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::REMOVE_VIRTUAL_SCREEN_SURFACE);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    data.WriteUint32(0);
    ASSERT_EQ(ERR_NONE, connectionStub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: ProfilerServiceBranchCoverageTest001
 * @tc.desc: Test the if branch that checks for profiler codes when access is not granted
 * @tc.type: FUNC
 * @tc.require:
 */
#ifdef RS_PROFILER_ENABLED
HWTEST_F(RSClientToServiceConnectionStubTest, ProfilerServiceBranchCoverageTest001, TestSize.Level1)
{
    RSProfiler::SetHrpServiceEnabled(false);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(static_cast<uint32_t>(HrpServiceDir::HRP_SERVICE_DIR_RS));
    data.WriteString("test_subdir");
    data.WriteString("test_subdir2");
    data.WriteString("test_file.txt");
    data.WriteInt32(0);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::PROFILER_SERVICE_OPEN_FILE);
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_TRUE(res == ERR_INVALID_STATE || res == ERR_NONE);
}
#endif

/**
 * @tc.name: ProfilerIsSecureScreenTest002
 * @tc.desc: Test ProfilerIsSecureScreen stub with profiler disabled
 * @tc.type: FUNC
 * @tc.require:
 */
#ifdef RS_PROFILER_ENABLED
HWTEST_F(RSClientToServiceConnectionStubTest, ProfilerIsSecureScreenTest002, TestSize.Level1)
{
    RSProfiler::SetHrpServiceEnabled(false);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::PROFILER_IS_SECURE_SCREEN);
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    if (res == ERR_NONE) {
        bool retValue = reply.ReadBool();
        ASSERT_EQ(retValue, false);
    } else {
        ASSERT_EQ(res, ERR_INVALID_STATE);
    }
}
#endif

/**
 * @tc.name: ProfilerServiceOpenFileTest004
 * @tc.desc: Test ProfilerServiceOpenFile stub with profiler disabled to cover else branch
 * @tc.type: FUNC
 * @tc.require:
 */
#ifdef RS_PROFILER_ENABLED
HWTEST_F(RSClientToServiceConnectionStubTest, ProfilerServiceOpenFileTest004, TestSize.Level1)
{
    RSProfiler::SetHrpServiceEnabled(false);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(static_cast<uint32_t>(HrpServiceDir::HRP_SERVICE_DIR_COMMON));
    data.WriteString("test_subdir");
    data.WriteString("test_subdir2");
    data.WriteString("test_file.txt");
    data.WriteInt32(0);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::PROFILER_SERVICE_OPEN_FILE);
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_TRUE(res == ERR_INVALID_STATE || res == ERR_NONE);
}
#endif

/**
 * @tc.name: ProfilerServicePopulateFilesTest004
 * @tc.desc: Test ProfilerServicePopulateFiles stub with profiler disabled
 * @tc.type: FUNC
 * @tc.require:
 */
#ifdef RS_PROFILER_ENABLED
HWTEST_F(RSClientToServiceConnectionStubTest, ProfilerServicePopulateFilesTest004, TestSize.Level1)
{
    RSProfiler::SetHrpServiceEnabled(false);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(static_cast<uint32_t>(HrpServiceDir::HRP_SERVICE_DIR_COMMON));
    data.WriteString("test_subdir");
    data.WriteString("test_subdir2");
    data.WriteUint32(0);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::PROFILER_SERVICE_POPULATE_FILES);
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_TRUE(res == ERR_INVALID_STATE || res == ERR_NONE);
}
#endif

/**
 * @tc.name: TriggerImmediateCleanupStubTest
 * @tc.desc: Test TRIGGER_IMMEDIATE_CLEANUP stub handling
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, TriggerImmediateCleanupStubTest, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteInt32(0);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::TRIGGER_IMMEDIATE_CLEANUP);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetDelayedCleanupEnabledStubTest
 * @tc.desc: Test SET_DELAYED_CLEANUP_ENABLED stub handling
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetDelayedCleanupEnabledStubTest, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteBool(true);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_DELAYED_CLEANUP_ENABLED);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetDelayedCleanupEnabledStubReadBoolFailTest
 * @tc.desc: Test SET_DELAYED_CLEANUP_ENABLED stub when ReadBool fails
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetDelayedCleanupEnabledStubReadBoolFailTest, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    // Do not write bool, so ReadBool will fail
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_DELAYED_CLEANUP_ENABLED);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
* @tc.name: NotifyWindowModeTypeEventTest001
 * @tc.desc: Test NotifyWindowModeTypeEvent
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, NotifyWindowModeTypeEventTest001, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_WINDOW_MODE_TYPE_EVENT);
    MessageParcel reply;
    MessageOption option;
    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_DATA);
}
 
/**
 * @tc.name: NotifyWindowModeTypeEventTest002
 * @tc.desc: Test NotifyWindowModeTypeEvent with valid data
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, NotifyWindowModeTypeEventTest002, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::NOTIFY_WINDOW_MODE_TYPE_EVENT);
    MessageParcel reply;
    MessageOption option;
 
    // Test with valid data
    MessageParcel data;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint8(1);
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_NONE);
}
 
/**
 * @tc.name: NotifyWindowModeTypeEventTest003
 * @tc.desc: Test NotifyWindowModeTypeEvent with renderProcessManagerAgent_ = nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, NotifyWindowModeTypeEventTest003, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto backupAgent = connectionStub_->renderProcessManagerAgent_;
    connectionStub_->renderProcessManagerAgent_ = nullptr;
 
    uint8_t windowModeType = 1;
    auto res = connectionStub_->NotifyWindowModeTypeEvent(windowModeType);
    EXPECT_EQ(res, ERR_INVALID_VALUE);
 
    connectionStub_->renderProcessManagerAgent_ = backupAgent;
}

/**
 * @tc.name: SetApsConfigParams_RPEvent_NullAgent
 * @tc.desc: Test SetApsConfigParams renderProcessManagerAgent_ == nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetApsConfigParams_RPEvent_NullAgent, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto backupAgent = connectionStub_->renderProcessManagerAgent_;
    connectionStub_->renderProcessManagerAgent_ = nullptr;

    std::unordered_map<std::string, std::string> params = {{"key1", "value1"}};
    auto ret = connectionStub_->SetApsConfigParams(ApsEventType::SPLIT_LAYER, params);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);

    connectionStub_->renderProcessManagerAgent_ = backupAgent;
}

/**
 * @tc.name: SetApsConfigParams_RPEvent_NullConn
 * @tc.desc: Test SetApsConfigParams serviceToRenderConn == nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetApsConfigParams_RPEvent_NullConn, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    ASSERT_NE(connectionStub_->renderProcessManagerAgent_, nullptr);

    auto activeScreenId = HgmCore::Instance().GetActiveScreenId();
    auto backupConn = connectionStub_->renderProcessManagerAgent_->GetServiceToRenderConn(activeScreenId);

    std::unordered_map<std::string, std::string> params = {{"key1", "value1"}};
    auto ret = connectionStub_->SetApsConfigParams(ApsEventType::SPLIT_LAYER, params);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetApsConfigParams_RPEvent_Success
 * @tc.desc: Test SetApsConfigParams normal forwarding
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetApsConfigParams_RPEvent_Success, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    ASSERT_NE(connectionStub_->renderProcessManagerAgent_, nullptr);

    auto activeScreenId = HgmCore::Instance().GetActiveScreenId();
    auto serviceToRenderConn = connectionStub_->renderProcessManagerAgent_->GetServiceToRenderConn(activeScreenId);
    ASSERT_NE(serviceToRenderConn, nullptr);

    std::unordered_map<std::string, std::string> params = {{"key1", "value1"}};
    auto ret = connectionStub_->SetApsConfigParams(ApsEventType::SPLIT_LAYER, params);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetApsConfigParams_RSEvent
 * @tc.desc: Test SetApsConfigParams RS event returns OK directly
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetApsConfigParams_RSEvent, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto backupAgent = connectionStub_->renderProcessManagerAgent_;
    connectionStub_->renderProcessManagerAgent_ = nullptr;

    std::unordered_map<std::string, std::string> params = {{"key1", "value1"}};
    auto ret = connectionStub_->SetApsConfigParams(ApsEventType::SPLIT_LAYER, params);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);

    connectionStub_->renderProcessManagerAgent_ = backupAgent;
}
/**
 * @tc.name: SetApsConfigParamsStub_ReadEventFailed
 * @tc.desc: Test SetApsConfigParams when Read event fails (data parcel lacks event field)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetApsConfigParamsStub_ReadEventFailed, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_APS_CONFIG_PARAMS);

    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetApsConfigParamsStub_ReadParamsSizeFailed
 * @tc.desc: Test SetApsConfigParams when ReadParamsSize fails (data parcel lacks paramsSize field)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetApsConfigParamsStub_ReadParamsSizeFailed, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(static_cast<uint32_t>(ApsEventType::SPLIT_LAYER));
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_APS_CONFIG_PARAMS);

    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetApsConfigParamsStub_ParamsSizeExceed
 * @tc.desc: Test SetApsConfigParams when paramsSize exceeds MAX_APS_PARAMS_SIZE (129 > 128)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetApsConfigParamsStub_ParamsSizeExceed, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(static_cast<uint32_t>(ApsEventType::SPLIT_LAYER));
    data.WriteUint32(129);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_APS_CONFIG_PARAMS);

    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetApsConfigParamsStub_ReadStringKeyFailedValueOk
 * @tc.desc: Test SetApsConfigParams when ReadString(key) fails and ReadString(value) succeeds
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetApsConfigParamsStub_ReadStringKeyFailedValueOk, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(static_cast<uint32_t>(ApsEventType::SPLIT_LAYER));
    data.WriteUint32(1);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_APS_CONFIG_PARAMS);

    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetApsConfigParamsStub_ReadStringKeyOkValueFailed
 * @tc.desc: Test SetApsConfigParams when ReadString(key) succeeds and ReadString(value) fails
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetApsConfigParamsStub_ReadStringKeyOkValueFailed, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(static_cast<uint32_t>(ApsEventType::SPLIT_LAYER));
    data.WriteUint32(1);
    data.WriteString("key1");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_APS_CONFIG_PARAMS);

    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetApsConfigParamsStub_ReadStringBothFailed
 * @tc.desc: Test SetApsConfigParams when both ReadString(key) and ReadString(value) fail
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetApsConfigParamsStub_ReadStringBothFailed, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(static_cast<uint32_t>(ApsEventType::SPLIT_LAYER));
    data.WriteUint32(1);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_APS_CONFIG_PARAMS);

    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetApsConfigParamsStub_SuccessEmptyParams
 * @tc.desc: Test SetApsConfigParams with paramsSize=0 (empty map)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetApsConfigParamsStub_SuccessEmptyParams, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(static_cast<uint32_t>(ApsEventType::SPLIT_LAYER));
    data.WriteUint32(0);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_APS_CONFIG_PARAMS);

    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_NONE);
}

/**
 * @tc.name: SetApsConfigParamsStub_SuccessOneParam
 * @tc.desc: Test SetApsConfigParams with paramsSize=1 (single element)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetApsConfigParamsStub_SuccessOneParam, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(static_cast<uint32_t>(ApsEventType::SPLIT_LAYER));
    data.WriteUint32(1);
    data.WriteString("key1");
    data.WriteString("value1");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_APS_CONFIG_PARAMS);

    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_NONE);
}

/**
 * @tc.name: SetApsConfigParamsStub_SuccessMultipleParams
 * @tc.desc: Test SetApsConfigParams with paramsSize=2 (multiple elements)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetApsConfigParamsStub_SuccessMultipleParams, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(static_cast<uint32_t>(ApsEventType::SPLIT_LAYER));
    data.WriteUint32(2);
    data.WriteString("key1");
    data.WriteString("value1");
    data.WriteString("key2");
    data.WriteString("value2");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_APS_CONFIG_PARAMS);

    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_NONE);
}

/**
 * @tc.name: GetScreenVCPFeatureTest001
 * @tc.desc: Test GetScreenVCPFeature stub with no data (ReadUint64 fails)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenVCPFeatureTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_VCP_FEATURE);
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}
 
/**
 * @tc.name: GetScreenVCPFeatureTest002
 * @tc.desc: Test GetScreenVCPFeature stub with ReadUint8 fails (only id written)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenVCPFeatureTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(screenId_);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_VCP_FEATURE);
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}
 
/**
 * @tc.name: GetScreenVCPFeatureTest003
 * @tc.desc: Test GetScreenVCPFeature stub with invalid screen id (function returns not ERR_OK)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenVCPFeatureTest003, TestSize.Level1)
{
    constexpr ScreenId INVALID_TEST_SCREEN_ID = 9999;
    constexpr uint8_t vcpCode = 0x10;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_TEST_SCREEN_ID);
    data.WriteUint8(vcpCode);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_VCP_FEATURE);
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_REPLY);
}
 
/**
 * @tc.name: GetScreenVCPFeatureTest004
 * @tc.desc: Test GetScreenVCPFeature stub success
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenVCPFeatureTest004, TestSize.Level1)
{
    constexpr uint8_t vcpCode = 0x10;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(screenId_);
    data.WriteUint8(vcpCode);
    reply.writable_ = false;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_SCREEN_VCP_FEATURE);
    ASSERT_NE(connectionStub_, nullptr);
    connectionStub_->OnRemoteRequest(code, data, reply, option);
}
 
/**
 * @tc.name: GetScreenVCPFeatureTest005
 * @tc.desc: Test inner API GetScreenVCPFeature
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetScreenVCPFeatureTest005, TestSize.Level1)
{
    constexpr uint8_t vcpCode = 0;
    uint16_t currentValue = 0;
    uint16_t maximumValue = 0;
    int32_t errorCode = 0;
    sptr<RSClientToServiceConnection> connection =
        iface_cast<RSClientToServiceConnection>(connectionStub_);
    auto screenManagerAgent = connection->screenManagerAgent_;
    ASSERT_NE(screenManagerAgent, nullptr);
    connection->screenManagerAgent_ = nullptr;
    auto ret = connection->GetScreenVCPFeature(
        INVALID_SCREEN_ID, vcpCode, currentValue, maximumValue, errorCode);
    ASSERT_NE(ret, 0);
    connection->screenManagerAgent_ = screenManagerAgent;
    connection->GetScreenVCPFeature(
        INVALID_SCREEN_ID, vcpCode, currentValue, maximumValue, errorCode);
}
 
/**
 * @tc.name: SetScreenVCPFeatureTest001
 * @tc.desc: Test SetScreenVCPFeature stub with no data (ReadUint64 fails)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenVCPFeatureTest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_VCP_FEATURE);
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}
 
/**
 * @tc.name: SetScreenVCPFeatureTest002
 * @tc.desc: Test SetScreenVCPFeature stub with ReadUint8 fails (only id written)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenVCPFeatureTest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(screenId_);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_VCP_FEATURE);
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}
 
/**
 * @tc.name: SetScreenVCPFeatureTest003
 * @tc.desc: Test SetScreenVCPFeature stub with ReadUint16 fails (id and vcpCode written)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenVCPFeatureTest003, TestSize.Level1)
{
    constexpr uint8_t vcpCode = 0x10;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(screenId_);
    data.WriteUint8(vcpCode);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_VCP_FEATURE);
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_DATA);
}
 
/**
 * @tc.name: SetScreenVCPFeatureTest004
 * @tc.desc: Test SetScreenVCPFeature stub with invalid screen id (function returns not ERR_OK)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenVCPFeatureTest004, TestSize.Level1)
{
    constexpr ScreenId INVALID_TEST_SCREEN_ID = 9999;
    constexpr uint8_t vcpCode = 0x10;
    constexpr uint16_t currentValue = 100;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_TEST_SCREEN_ID);
    data.WriteUint8(vcpCode);
    data.WriteUint16(currentValue);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_VCP_FEATURE);
    auto res = connectionStub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_NE(res, 0);
}
 
/**
 * @tc.name: SetScreenVCPFeatureTest005
 * @tc.desc: Test SetScreenVCPFeature stub success path
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenVCPFeatureTest005, TestSize.Level1)
{
    constexpr uint8_t vcpCode = 0;
    constexpr uint16_t currentValue = 100;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(screenId_);
    data.WriteUint8(vcpCode);
    data.WriteUint16(currentValue);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_VCP_FEATURE);
    ASSERT_NE(connectionStub_, nullptr);
    connectionStub_->OnRemoteRequest(code, data, reply, option);
}
 
/**
 * @tc.name: SetScreenVCPFeatureTest006
 * @tc.desc: Test inner API SetScreenVCPFeature
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenVCPFeatureTest006, TestSize.Level1)
{
    constexpr uint8_t vcpCode = 0;
    constexpr uint16_t currentValue = 100;
    sptr<RSClientToServiceConnection> connection =
        iface_cast<RSClientToServiceConnection>(connectionStub_);
    auto screenManagerAgent = connection->screenManagerAgent_;
    ASSERT_NE(screenManagerAgent, nullptr);
    connection->screenManagerAgent_ = nullptr;
    auto ret = connection->SetScreenVCPFeature(INVALID_SCREEN_ID, vcpCode, currentValue);
    ASSERT_NE(ret, 0);
    connection->screenManagerAgent_ = screenManagerAgent;
    connection->SetScreenVCPFeature(INVALID_SCREEN_ID, vcpCode, currentValue);
    ASSERT_NE(ret, 0);
}
 
/**
 * @tc.name: SetUifirstScaleStubValidScaleFactorTest
 * @tc.desc: Test SET_UIFIRST_SCALE stub with valid scaleFactor in (0, 1]
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetUifirstScaleStubValidScaleFactorTest, TestSize.Level1)
{
    MockAccessTokenKit::MockAccessTokenKitRet(0);
    MockAccessTokenKit::MockTokenType(true);
    MockAccessTokenKit::MockProcessName("resource_schedule_service");
    setuid(1096);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    float scaleFactor = 0.5f;
    data.WriteFloat(scaleFactor);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_UIFIRST_SCALE);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_OK);
    setuid(0);
}
 
/**
 * @tc.name: SetUifirstScaleStubReadFloatFailTest
 * @tc.desc: Test SET_UIFIRST_SCALE stub when ReadFloat fails
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetUifirstScaleStubReadFloatFailTest, TestSize.Level1)
{
    MockAccessTokenKit::MockAccessTokenKitRet(0);
    MockAccessTokenKit::MockTokenType(true);
    MockAccessTokenKit::MockProcessName("resource_schedule_service");
    setuid(1096);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    // Do not write float, so ReadFloat will fail
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_UIFIRST_SCALE);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
    setuid(0);
}
 
/**
 * @tc.name: SetUifirstScaleStubInvalidScaleFactorTest
 * @tc.desc: Test SET_UIFIRST_SCALE stub with invalid scaleFactor (out of (0, 1] range)
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetUifirstScaleStubInvalidScaleFactorTest, TestSize.Level1)
{
    MockAccessTokenKit::MockAccessTokenKitRet(0);
    MockAccessTokenKit::MockTokenType(true);
    MockAccessTokenKit::MockProcessName("resource_schedule_service");
    setuid(1096);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    float scaleFactor = 1.5f;  // > 1.0, invalid
    data.WriteFloat(scaleFactor);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_UIFIRST_SCALE);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
    setuid(0);
}
 
/**
 * @tc.name: SetUifirstScaleStubZeroScaleFactorTest
 * @tc.desc: Test SET_UIFIRST_SCALE stub with zero scaleFactor (not in (0, 1] range)
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetUifirstScaleStubZeroScaleFactorTest, TestSize.Level1)
{
    MockAccessTokenKit::MockAccessTokenKitRet(0);
    MockAccessTokenKit::MockTokenType(true);
    MockAccessTokenKit::MockProcessName("resource_schedule_service");
    setuid(1096);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    float scaleFactor = 0.0f;  // <= 0, invalid
    data.WriteFloat(scaleFactor);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_UIFIRST_SCALE);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
    setuid(0);
}
 
/**
 * @tc.name: SetUifirstScaleStubMaxValidScaleFactorTest
 * @tc.desc: Test SET_UIFIRST_SCALE stub with scaleFactor = 1.0f (max valid value)
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetUifirstScaleStubMaxValidScaleFactorTest, TestSize.Level1)
{
    MockAccessTokenKit::MockAccessTokenKitRet(0);
    MockAccessTokenKit::MockTokenType(true);
    MockAccessTokenKit::MockProcessName("resource_schedule_service");
    setuid(1096);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    float scaleFactor = 1.0f;  // max valid value
    data.WriteFloat(scaleFactor);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_UIFIRST_SCALE);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_OK);
    setuid(0);
}
 
/**
 * @tc.name: SetUifirstScaleStubNotRssCallingTest
 * @tc.desc: Test SET_UIFIRST_SCALE stub with normal scaleFactor without special uid
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetUifirstScaleStubNotRssCallingTest, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    float scaleFactor = 0.8f;
    data.WriteFloat(scaleFactor);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_UIFIRST_SCALE);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.name: ReportEventResponse_PidValidation
 * @tc.desc: Test ReportEventResponse with valid pid (callingPid == getpid())
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ReportEventResponse_PidValidation, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteInt32(getpid());
    data.WriteInt32(0);
    data.WriteInt32(0);
    data.WriteInt64(0);
    data.WriteInt64(0);
    data.WriteInt64(0);
    data.WriteInt64(0);
    data.WriteBool(false);
    data.WriteString("sceneId");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REPORT_EVENT_RESPONSE);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_NONE);
}

/**
 * @tc.name: ReportEventComplete_PidValidation
 * @tc.desc: Test ReportEventComplete with valid pid (callingPid == getpid())
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ReportEventComplete_PidValidation, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteInt32(getpid());
    data.WriteInt32(0);
    data.WriteInt32(0);
    data.WriteInt64(0);
    data.WriteInt64(0);
    data.WriteInt64(0);
    data.WriteInt64(0);
    data.WriteBool(false);
    data.WriteString("sceneId");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REPORT_EVENT_COMPLETE);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_NONE);
}

/**
 * @tc.name: ReportEventJankFrame_PidValidation
 * @tc.desc: Test ReportEventJankFrame with valid pid (callingPid == getpid())
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ReportEventJankFrame_PidValidation, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteInt32(getpid());
    data.WriteInt32(0);
    data.WriteInt32(0);
    data.WriteInt64(0);
    data.WriteInt64(0);
    data.WriteInt64(0);
    data.WriteInt64(0);
    data.WriteBool(false);
    data.WriteString("sceneId");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    data.WriteString("");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REPORT_EVENT_JANK_FRAME);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_NONE);
}

/**
 * @tc.name: ReportRsSceneJankStart_PidValidation
 * @tc.desc: Test ReportRsSceneJankStart with valid pid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ReportRsSceneJankStart_PidValidation, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteInt64(0);
    data.WriteInt64(0);
    data.WriteInt32(getpid());
    data.WriteString("");
    data.WriteInt32(0);
    data.WriteString("");
    data.WriteString("");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REPORT_RS_SCENE_JANK_START);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_NONE);
}

/**
 * @tc.name: ReportRsSceneJankStart_InvalidData
 * @tc.desc: Test ReportRsSceneJankStart with invalid data
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ReportRsSceneJankStart_InvalidData, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REPORT_RS_SCENE_JANK_START);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: ReportRsSceneJankEnd_InvalidData
 * @tc.desc: Test ReportRsSceneJankEnd with invalid data
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ReportRsSceneJankEnd_InvalidData, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REPORT_RS_SCENE_JANK_END);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: ReportRsSceneJankEnd_PidValidation
 * @tc.desc: Test ReportRsSceneJankEnd with valid pid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ReportRsSceneJankEnd_PidValidation, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteInt64(0);
    data.WriteInt64(0);
    data.WriteInt32(getpid());
    data.WriteString("");
    data.WriteInt32(0);
    data.WriteString("");
    data.WriteString("");
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::REPORT_RS_SCENE_JANK_END);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_NONE);
}
/**
 * @tc.name: SetUIMode3D_EmptyData
 * @tc.desc: Test SetUIMode3D stub when data is empty.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetUIMode3D_EmptyData, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_UI_MODE_3D);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetUIMode3D_Mode2D
 * @tc.desc: Test SetUIMode3D stub with MODE_2D.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetUIMode3D_Mode2D, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(static_cast<uint32_t>(UIMode3D::MODE_2D));
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_UI_MODE_3D);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_NONE);
}

/**
 * @tc.name: SetUIMode3D_ModeShutter3D
 * @tc.desc: Test SetUIMode3D stub with MODE_SHUTTER_3D.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetUIMode3D_ModeShutter3D, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(static_cast<uint32_t>(UIMode3D::MODE_SHUTTER_3D));
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_UI_MODE_3D);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_NONE);
}

/**
 * @tc.name: SetUIMode3D_ModeGlassesFree3D
 * @tc.desc: Test SetUIMode3D stub with MODE_GLASSESFREE_3D.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetUIMode3D_ModeGlassesFree3D, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(static_cast<uint32_t>(UIMode3D::MODE_GLASSESFREE_3D));
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_UI_MODE_3D);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_NONE);
}

/**
 * @tc.name: SetUIMode3D_InvalidMode
 * @tc.desc: Test SetUIMode3D stub with invalid mode value.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetUIMode3D_InvalidMode, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint32(999);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_UI_MODE_3D);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: GetDisplayEngineControlStubTest
 * @tc.desc: Test GET_DISPLAY_ENGINE_CONTROL stub
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetDisplayEngineControlStubTest, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_DISPLAY_ENGINE_CONTROL);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_NONE);
}

/**
* @tc.name: SetScreenSecurityMask001
* @tc.desc: Test SET_SCREEN_SECURITY_MASK with nullptr and normal size securityMask
* @tc.type: FUNC
* @tc.require: issue#25929
*/
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenSecurityMask001, TestSize.Level1)
{
    constexpr uint32_t FOUNDATION_UID = 5523;
    BinderInvoker *invoker = new BinderInvoker();
    invoker->status_ = IRemoteInvoker::ACTIVE_INVOKER;
    invoker->callerUid_ = FOUNDATION_UID;
    IPCThreadSkeleton *current = IPCThreadSkeleton::GetCurrent();
    current->invokers_[IRemoteObject::IF_PROT_DEFAULT] = invoker;

    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_SECURITY_MASK);

    constexpr ScreenId screenId = 1;
    constexpr bool enable = true;

    // case 1: nullptr securityMask
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data.WriteUint64(screenId);
        data.WriteBool(enable);
        auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
        EXPECT_EQ(ret, ERR_NONE);
    }

    // case 2: normal size PixelMap
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data.WriteUint64(screenId);
        data.WriteBool(enable);
        Media::InitializationOptions opts;
        opts.size.width = 100;
        opts.size.height = 100;
        opts.pixelFormat = Media::PixelFormat::RGBA_8888;
        opts.alphaType = Media::AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
        std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
        if (pixelMap) {
            data.WriteParcelable(pixelMap.get());
            auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
            EXPECT_EQ(ret, ERR_NONE);
        }
    }
}

/**
* @tc.name: SetScreenSecurityMask002
* @tc.desc: Test SET_SCREEN_SECURITY_MASK with oversized securityMask
* @tc.type: FUNC
* @tc.require: issue#25929
*/
HWTEST_F(RSClientToServiceConnectionStubTest, SetScreenSecurityMask002, TestSize.Level1)
{
    constexpr uint32_t FOUNDATION_UID = 5523;
    BinderInvoker *invoker = new BinderInvoker();
    invoker->status_ = IRemoteInvoker::ACTIVE_INVOKER;
    invoker->callerUid_ = FOUNDATION_UID;
    IPCThreadSkeleton *current = IPCThreadSkeleton::GetCurrent();
    current->invokers_[IRemoteObject::IF_PROT_DEFAULT] = invoker;

    uint32_t code = static_cast<uint32_t>(
        RSIClientToServiceConnectionInterfaceCode::SET_SCREEN_SECURITY_MASK);

    constexpr ScreenId screenId = 1;
    constexpr bool enable = true;

    // case 3: width over limit
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data.WriteUint64(screenId);
        data.WriteBool(enable);
        Media::InitializationOptions opts;
        opts.size.width = SECURITYMASK_IMAGE_SIZE_LIMIT + 1;
        opts.size.height = 1;
        opts.pixelFormat = Media::PixelFormat::RGBA_8888;
        opts.alphaType = Media::AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
        std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
        if (pixelMap) {
            data.WriteParcelable(pixelMap.get());
            auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
            EXPECT_EQ(ret, ERR_INVALID_DATA);
        }
    }

    // case 4: height over limit
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        data.WriteUint64(screenId);
        data.WriteBool(enable);
        Media::InitializationOptions opts;
        opts.size.width = 1;
        opts.size.height = SECURITYMASK_IMAGE_SIZE_LIMIT + 1;
        opts.pixelFormat = Media::PixelFormat::RGBA_8888;
        opts.alphaType = Media::AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
        std::shared_ptr<Media::PixelMap> pixelMap = Media::PixelMap::Create(opts);
        if (pixelMap) {
            data.WriteParcelable(pixelMap.get());
            auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
            EXPECT_EQ(ret, ERR_INVALID_DATA);
        }
    }
}

/*
 * @tc.name: GetMemoryGraphicsByRenderPid001
 * @tc.desc: Test GetMemoryGraphicsByRenderPid IPC handler with valid renderPid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetMemoryGraphicsByRenderPid001, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel dataParcel;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_MEMORY_GRAPHICS_BY_RENDER_PID);
    dataParcel.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    dataParcel.WriteInt32(getpid());
    int32_t ret = connectionStub_->OnRemoteRequest(code, dataParcel, reply, option);
    EXPECT_EQ(ret, ERR_NONE);
}

/**
 * @tc.name: GetMemoryGraphicsByRenderPid002
 * @tc.desc: Test GetMemoryGraphicsByRenderPid IPC handler withot interface token
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetMemoryGraphicsByRenderPid002, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel dataParcel;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_MEMORY_GRAPHICS_BY_RENDER_PID);
    int32_t ret = connectionStub_->OnRemoteRequest(code, dataParcel, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_STATE);
}

/*
 * @tc.name: GetMemoryGraphicsByRenderPid003
 * @tc.desc: Test GetMemoryGraphicsByRenderPid IPC handler fails reading renderPid when parcel is empty after token
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetMemoryGraphicsByRenderPid003, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel dataParcel;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_MEMORY_GRAPHICS_BY_RENDER_PID);
    dataParcel.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    // No renderPid written -> ReadInt32 fails
    int32_t ret = connectionStub_->OnRemoteRequest(code, dataParcel, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/*
 * @tc.name: GetMemoryGraphicsByRenderPid004
 * @tc.desc: Test GetMemoryGraphicsByRenderPid IPC handler returns success and writes count for unmatched pid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetMemoryGraphicsByRenderPid004, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel dataParcel;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::GET_MEMORY_GRAPHICS_BY_RENDER_PID);
    dataParcel.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    constexpr int32_t unmatchedPid = -5;
    dataParcel.WriteInt32(unmatchedPid);
    int32_t ret = connectionStub_->OnRemoteRequest(code, dataParcel, reply, option);
    EXPECT_EQ(ret, ERR_NONE);
}

/**
 * @tc.name: GetMemoryGraphicsByRenderPidNullAgentTest
 * @tc.desc: Test GetMemoryGraphicsByRenderPid returns empty when renderProcessManagerAgent_ is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetMemoryGraphicsByRenderPidNullAgentTest, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto backupAgent = connectionStub_->renderProcessManagerAgent_;
    connectionStub_->renderProcessManagerAgent_ = nullptr;
    constexpr int32_t renderPid = 1;
    auto memoryGraphics = connectionStub_->GetMemoryGraphicsByRenderPid(renderPid);
    EXPECT_TRUE(memoryGraphics.empty());
    connectionStub_->renderProcessManagerAgent_ = backupAgent;
}

/**
 * @tc.name: GetMemoryGraphicsByRenderPidSetsRenderPidTest
 * @tc.desc: Test GetMemoryGraphicsByRenderPid sets renderPid on every returned MemoryGraphic
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, GetMemoryGraphicsByRenderPidSetsRenderPidTest, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    ASSERT_NE(connectionStub_->renderProcessManagerAgent_, nullptr);
    constexpr int32_t renderPid = 7;
    auto memoryGraphics = connectionStub_->GetMemoryGraphicsByRenderPid(renderPid);
    for (const auto& mem : memoryGraphics) {
        EXPECT_EQ(mem.GetRenderPid(), renderPid);
    }
}

/**
 * @tc.name: CreateVirtualScreen_NullAgent
 * @tc.desc: Test CreateVirtualScreen returns INVALID_SCREEN_ID with SCREEN_NOT_FOUND when
 *           screenManagerAgent_ is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, CreateVirtualScreen_NullAgent, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->screenManagerAgent_, nullptr);

    auto originalAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;

    RSVirtualScreenOption option;
    option.name = "nullAgent";
    option.width = 100;
    option.height = 100;
    int32_t errorCode = StatusCode::SUCCESS;
    auto res = connection->CreateVirtualScreen(option, errorCode);
    EXPECT_EQ(res, INVALID_SCREEN_ID);
    EXPECT_EQ(errorCode, StatusCode::SCREEN_NOT_FOUND);

    connection->screenManagerAgent_ = originalAgent;
}

/**
 * @tc.name: CreateVirtualScreen_WithSurfaceSuccess
 * @tc.desc: Test CreateVirtualScreen with a valid surface succeeds and errorCode is SUCCESS,
 *           covering the NotifyRefreshRateEvent path
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, CreateVirtualScreen_WithSurfaceSuccess, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    sptr<RSClientToServiceConnection> connection = iface_cast<RSClientToServiceConnection>(connectionStub_);
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->screenManagerAgent_, nullptr);

    auto csurface = Surface::CreateSurfaceAsConsumer("StubSurfaceSuccess");
    ASSERT_NE(csurface, nullptr);
    auto producer = csurface->GetProducer();
    auto psurface = Surface::CreateSurfaceAsProducer(producer);
    ASSERT_NE(psurface, nullptr);

    RSVirtualScreenOption option;
    option.name = "virtualWithSurface";
    option.width = 320;
    option.height = 180;
    option.surface = psurface;
    option.associatedScreenId = INVALID_SCREEN_ID;
    option.flags = 0;
    option.hdrMode = HDRMode::HDR_DYNAMIC;
    int32_t errorCode = StatusCode::SCREEN_NOT_FOUND;
    auto res = connection->CreateVirtualScreen(option, errorCode);
    EXPECT_NE(res, INVALID_SCREEN_ID);
    EXPECT_EQ(errorCode, StatusCode::SUCCESS);

    connection->RemoveVirtualScreen(res);
}

/**
 * @tc.name: SetApsConfigParams_SwiperBoostOff
 * @tc.desc: Test SetApsConfigParams with event == ApsEventType::SWIPER_BOOST_OFF
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetApsConfigParams_SwiperBoostOff, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    std::unordered_map<std::string, std::string> params = { { "SWIPER_BOOST_OFF", "TRUE" } };
    auto ret = connectionStub_->SetApsConfigParams(ApsEventType::SWIPER_BOOST_OFF, params);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetApsConfigParams_SwiperBoostOffEmptyParams
 * @tc.desc: Test SetApsConfigParams SWIPER_BOOST_OFF with empty params
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetApsConfigParams_SwiperBoostOffEmptyParams, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    std::unordered_map<std::string, std::string> params;
    auto ret = connectionStub_->SetApsConfigParams(ApsEventType::SWIPER_BOOST_OFF, params);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: EnterLiveDirectModeReadParcelFail
 * @tc.desc: ENTER_LIVE_DIRECT_MODE handler returns ERR_INVALID_DATA when parcel has no params after token.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, EnterLiveDirectModeReadParcelFail, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ENTER_LIVE_DIRECT_MODE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    // No params written -> ReadUint64/ReadUint32 fail at first read
    int32_t ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: EnterLiveDirectModeInvalidPixelFormat
 * @tc.desc: ENTER_LIVE_DIRECT_MODE handler returns ERR_INVALID_DATA when pixelFormat >= GRAPHIC_PIXEL_FMT_BUTT.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, EnterLiveDirectModeInvalidPixelFormat, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ENTER_LIVE_DIRECT_MODE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    constexpr uint32_t validColorSpace = static_cast<uint32_t>(GRAPHIC_COLOR_GAMUT_SRGB);
    constexpr uint32_t validRotation = 0;
    constexpr uint32_t validQueueSize = 4;
    constexpr uint64_t validUsage = 0;
    constexpr uint32_t validFrameRate = 60;
    data.WriteUint64(INVALID_SCREEN_ID); // id
    data.WriteUint32(480); // width
    data.WriteUint32(320); // height
    data.WriteUint32(static_cast<uint32_t>(GRAPHIC_PIXEL_FMT_BUTT)); // pixelFormat out of range
    data.WriteUint32(validColorSpace);
    data.WriteUint32(validRotation);
    data.WriteUint32(validQueueSize);
    data.WriteUint64(validUsage);
    data.WriteUint32(validFrameRate);
    int32_t ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: EnterLiveDirectModeInvalidRotation
 * @tc.desc: ENTER_LIVE_DIRECT_MODE handler returns ERR_INVALID_DATA when rotation >= INVALID_SCREEN_ROTATION.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, EnterLiveDirectModeInvalidRotation, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ENTER_LIVE_DIRECT_MODE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    constexpr uint32_t validPixelFormat = 0;
    constexpr uint32_t validColorSpace = static_cast<uint32_t>(GRAPHIC_COLOR_GAMUT_SRGB);
    constexpr uint32_t validQueueSize = 4;
    constexpr uint64_t validUsage = 0;
    constexpr uint32_t validFrameRate = 60;
    data.WriteUint64(INVALID_SCREEN_ID); // id
    data.WriteUint32(480); // width
    data.WriteUint32(320); // height
    data.WriteUint32(validPixelFormat);
    data.WriteUint32(validColorSpace);
    data.WriteUint32(static_cast<uint32_t>(ScreenRotation::INVALID_SCREEN_ROTATION)); // rotation invalid
    data.WriteUint32(validQueueSize);
    data.WriteUint64(validUsage);
    data.WriteUint32(validFrameRate);
    int32_t ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: EnterLiveDirectModeInvalidColorSpace
 * @tc.desc: ENTER_LIVE_DIRECT_MODE handler returns ERR_INVALID_DATA when colorSpace is not a valid
 *           GraphicColorGamut enum value.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, EnterLiveDirectModeInvalidColorSpace, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ENTER_LIVE_DIRECT_MODE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    constexpr uint32_t validPixelFormat = 0;
    constexpr uint32_t invalidColorSpace = 0x7FFFFFFFU;
    constexpr uint32_t validRotation = 0;
    constexpr uint32_t validQueueSize = 4;
    constexpr uint64_t validUsage = 0;
    constexpr uint32_t validFrameRate = 60;
    data.WriteUint64(INVALID_SCREEN_ID); // id
    data.WriteUint32(480); // width
    data.WriteUint32(320); // height
    data.WriteUint32(validPixelFormat);
    data.WriteUint32(invalidColorSpace); // not a GraphicColorGamut enum value
    data.WriteUint32(validRotation);
    data.WriteUint32(validQueueSize);
    data.WriteUint64(validUsage);
    data.WriteUint32(validFrameRate);
    int32_t ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: EnterLiveDirectModeZeroColorSpace
 * @tc.desc: ENTER_LIVE_DIRECT_MODE handler with colorSpace == 0 (GRAPHIC_COLOR_GAMUT_NATIVE) is a valid enum value,
 *           so it passes the enum check; stub returns NO_ERROR and the service writes a non-OK status into the reply
 *           parcel because the screen does not exist.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, EnterLiveDirectModeZeroColorSpace, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ENTER_LIVE_DIRECT_MODE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    constexpr uint32_t validPixelFormat = 0;
    constexpr uint32_t validRotation = 0;
    constexpr uint32_t validQueueSize = 4;
    constexpr uint64_t validUsage = 0;
    constexpr uint32_t validFrameRate = 60;
    constexpr uint32_t zeroColorSpace = 0;
    data.WriteUint64(INVALID_SCREEN_ID); // id
    data.WriteUint32(480); // width
    data.WriteUint32(320); // height
    data.WriteUint32(validPixelFormat);
    data.WriteUint32(zeroColorSpace); // GRAPHIC_COLOR_GAMUT_NATIVE is a valid enum value
    data.WriteUint32(validRotation);
    data.WriteUint32(validQueueSize);
    data.WriteUint64(validUsage);
    data.WriteUint32(validFrameRate);
    int32_t ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, NO_ERROR);
    int32_t status = 0;
    ASSERT_TRUE(reply.ReadInt32(status));
    EXPECT_NE(status, LIVE_DIRECT_ERR_OK);
}

/**
 * @tc.name: EnterLiveDirectModeScreenNotFound
 * @tc.desc: ENTER_LIVE_DIRECT_MODE handler with valid params but a non-existent screen returns NO_ERROR and writes
 *           a non-zero status into the reply parcel.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, EnterLiveDirectModeScreenNotFound, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ENTER_LIVE_DIRECT_MODE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    constexpr uint32_t validPixelFormat = 0;
    constexpr uint32_t validColorSpace = static_cast<uint32_t>(GRAPHIC_COLOR_GAMUT_SRGB);
    constexpr uint32_t validRotation = 0;
    constexpr uint32_t validQueueSize = 4;
    constexpr uint64_t validUsage = 0;
    constexpr uint32_t validFrameRate = 60;
    data.WriteUint64(INVALID_SCREEN_ID); // id guaranteed not registered as a live-direct screen
    data.WriteUint32(480); // width
    data.WriteUint32(320); // height
    data.WriteUint32(validPixelFormat);
    data.WriteUint32(validColorSpace);
    data.WriteUint32(validRotation);
    data.WriteUint32(validQueueSize);
    data.WriteUint64(validUsage);
    data.WriteUint32(validFrameRate);
    int32_t ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, NO_ERROR);
    int32_t status = 0;
    ASSERT_TRUE(reply.ReadInt32(status));
    EXPECT_NE(status, LIVE_DIRECT_ERR_OK);
}

/**
 * @tc.name: ExitLiveDirectModeReadParcelFail
 * @tc.desc: EXIT_LIVE_DIRECT_MODE handler returns ERR_INVALID_DATA when parcel has no id after token.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ExitLiveDirectModeReadParcelFail, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::EXIT_LIVE_DIRECT_MODE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    // No id written -> ReadUint64 fails
    int32_t ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: ExitLiveDirectModeScreenNotFound
 * @tc.desc: EXIT_LIVE_DIRECT_MODE handler with a non-existent screen returns NO_ERROR and writes a non-OK status
 *           into the reply parcel.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ExitLiveDirectModeScreenNotFound, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::EXIT_LIVE_DIRECT_MODE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID); // id guaranteed not in live-direct mode
    int32_t ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, NO_ERROR);
    int32_t status = 0;
    ASSERT_TRUE(reply.ReadInt32(status));
    EXPECT_NE(status, LIVE_DIRECT_ERR_OK);
}

/**
 * @tc.name: SetLiveDirectRotationReadParcelFail
 * @tc.desc: SET_LIVE_DIRECT_ROTATION handler returns ERR_INVALID_DATA when parcel params are truncated.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetLiveDirectRotationReadParcelFail, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_LIVE_DIRECT_ROTATION);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID); // rotation missing
    int32_t ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetLiveDirectRotationInvalidRotation
 * @tc.desc: SET_LIVE_DIRECT_ROTATION handler returns ERR_INVALID_DATA when rotation >= INVALID_SCREEN_ROTATION.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetLiveDirectRotationInvalidRotation, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_LIVE_DIRECT_ROTATION);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    data.WriteUint32(static_cast<uint32_t>(ScreenRotation::INVALID_SCREEN_ROTATION));
    int32_t ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: SetLiveDirectRotationScreenNotFound
 * @tc.desc: SET_LIVE_DIRECT_ROTATION handler with a non-existent screen returns NO_ERROR and a non-OK status.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetLiveDirectRotationScreenNotFound, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_LIVE_DIRECT_ROTATION);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    data.WriteUint32(static_cast<uint32_t>(ScreenRotation::ROTATION_90));
    int32_t ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, NO_ERROR);
    int32_t status = 0;
    ASSERT_TRUE(reply.ReadInt32(status));
    EXPECT_NE(status, LIVE_DIRECT_ERR_OK);
}

/**
 * @tc.name: SetLiveDirectRotationReplyWriteFail
 * @tc.desc: SET_LIVE_DIRECT_ROTATION handler returns ERR_INVALID_REPLY when the reply parcel is not writable.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetLiveDirectRotationReplyWriteFail, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::SET_LIVE_DIRECT_ROTATION);
    MessageParcel data;
    MessageParcel replyWriteFail;
    replyWriteFail.writable_ = false;
    replyWriteFail.data_ = nullptr;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID);
    data.WriteUint32(static_cast<uint32_t>(ScreenRotation::ROTATION_90));
    int32_t ret = connectionStub_->OnRemoteRequest(code, data, replyWriteFail, option);
    EXPECT_EQ(ret, ERR_INVALID_REPLY);
}

/**
 * @tc.name: SetLiveDirectRotationNullScreenManagerAgent
 * @tc.desc: RSClientToServiceConnection::SetLiveDirectRotation returns RENDER_SERVICE_NULL when its agent is null.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetLiveDirectRotationNullScreenManagerAgent, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto screenManagerAgent = connectionStub_->screenManagerAgent_;
    connectionStub_->screenManagerAgent_ = nullptr;
    auto ret = connectionStub_->SetLiveDirectRotation(1, ScreenRotation::ROTATION_90);
    EXPECT_EQ(ret, static_cast<int32_t>(RENDER_SERVICE_NULL));
    connectionStub_->screenManagerAgent_ = screenManagerAgent;
}

/**
 * @tc.name: SetApsConfigParams_FilterCacheFrameForward
 * @tc.desc: Test SetApsConfigParams with event == ApsEventType::FILTER_CACHE_FRAME forwards to render conn
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SetApsConfigParams_FilterCacheFrameForward, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    ASSERT_NE(connectionStub_->renderProcessManagerAgent_, nullptr);
 
    auto activeScreenId = HgmCore::Instance().GetActiveScreenId();
    auto serviceToRenderConn = connectionStub_->renderProcessManagerAgent_->GetServiceToRenderConn(activeScreenId);
    ASSERT_NE(serviceToRenderConn, nullptr);
 
    std::unordered_map<std::string, std::string> params = { { "BUNDLE_NAME", "com.test.demo" },
        { "FRAME_RATE", "30" } };
    auto ret = connectionStub_->SetApsConfigParams(ApsEventType::FILTER_CACHE_FRAME, params);
    EXPECT_EQ(ret, ERR_OK);
}

namespace {
void WriteEnterLiveDirectModeParcel(MessageParcel& data, ScreenId id, uint32_t pixelFormat,
    uint32_t colorSpace, uint32_t rotation, uint32_t queueSize, uint32_t refreshRate)
{
    constexpr uint32_t defaultWidth = 480;
    constexpr uint32_t defaultHeight = 320;
    data.WriteUint64(id);
    data.WriteUint32(defaultWidth);
    data.WriteUint32(defaultHeight);
    data.WriteUint32(pixelFormat);
    data.WriteUint32(colorSpace);
    data.WriteUint32(rotation);
    data.WriteUint32(queueSize);
    data.WriteUint64(0);
    data.WriteUint32(refreshRate);
}
} // namespace

/**
 * @tc.name: EnterLiveDirectModeTruncatedParcel
 * @tc.desc: ENTER_LIVE_DIRECT_MODE handler returns ERR_INVALID_DATA for every truncated field position.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, EnterLiveDirectModeTruncatedParcel, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ENTER_LIVE_DIRECT_MODE);
    constexpr uint32_t fieldCount = 9;
    for (uint32_t writtenFields = 0; writtenFields < fieldCount; ++writtenFields) {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        constexpr uint32_t validPixelFormat = 0;
        constexpr uint32_t validColorSpace = static_cast<uint32_t>(GRAPHIC_COLOR_GAMUT_SRGB);
        constexpr uint32_t validRotation = 0;
        constexpr uint32_t validQueueSize = 4;
        if (writtenFields >= 1) {
            data.WriteUint64(INVALID_SCREEN_ID);
        }
        if (writtenFields >= 2) {
            data.WriteUint32(480);
        }
        if (writtenFields >= 3) {
            data.WriteUint32(320);
        }
        if (writtenFields >= 4) {
            data.WriteUint32(validPixelFormat);
        }
        if (writtenFields >= 5) {
            data.WriteUint32(validColorSpace);
        }
        if (writtenFields >= 6) {
            data.WriteUint32(validRotation);
        }
        if (writtenFields >= 7) {
            data.WriteUint32(validQueueSize);
        }
        if (writtenFields >= 8) {
            data.WriteUint64(0);
        }
        int32_t ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
        EXPECT_EQ(ret, ERR_INVALID_DATA);
    }
}

/**
 * @tc.name: EnterLiveDirectModeInvalidQueueSizeZero
 * @tc.desc: ENTER_LIVE_DIRECT_MODE handler returns ERR_INVALID_DATA when queueSize == 0.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, EnterLiveDirectModeInvalidQueueSizeZero, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ENTER_LIVE_DIRECT_MODE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    constexpr uint32_t validPixelFormat = 0;
    constexpr uint32_t validColorSpace = static_cast<uint32_t>(GRAPHIC_COLOR_GAMUT_SRGB);
    constexpr uint32_t validRotation = 0;
    constexpr uint32_t zeroQueueSize = 0;
    constexpr uint32_t validFrameRate = 60;
    WriteEnterLiveDirectModeParcel(
        data, INVALID_SCREEN_ID, validPixelFormat, validColorSpace, validRotation, zeroQueueSize, validFrameRate);
    int32_t ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: EnterLiveDirectModeInvalidQueueSizeTooLarge
 * @tc.desc: ENTER_LIVE_DIRECT_MODE handler returns ERR_INVALID_DATA when queueSize exceeds the upper bound.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, EnterLiveDirectModeInvalidQueueSizeTooLarge, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ENTER_LIVE_DIRECT_MODE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    constexpr uint32_t validPixelFormat = 0;
    constexpr uint32_t validColorSpace = static_cast<uint32_t>(GRAPHIC_COLOR_GAMUT_SRGB);
    constexpr uint32_t validRotation = 0;
    constexpr uint32_t oversizedQueueSize = 0xFFFFFFFFU;
    constexpr uint32_t validFrameRate = 60;
    WriteEnterLiveDirectModeParcel(
        data, INVALID_SCREEN_ID, validPixelFormat, validColorSpace, validRotation, oversizedQueueSize, validFrameRate);
    int32_t ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: EnterLiveDirectModeNegativePixelFormat
 * @tc.desc: ENTER_LIVE_DIRECT_MODE handler returns ERR_INVALID_DATA when pixelFormat casts to a negative value.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, EnterLiveDirectModeNegativePixelFormat, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ENTER_LIVE_DIRECT_MODE);
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    constexpr uint32_t negativePixelFormat = 0x80000000U;
    constexpr uint32_t validColorSpace = static_cast<uint32_t>(GRAPHIC_COLOR_GAMUT_SRGB);
    constexpr uint32_t validRotation = 0;
    constexpr uint32_t validQueueSize = 4;
    constexpr uint32_t validFrameRate = 60;
    WriteEnterLiveDirectModeParcel(
        data, INVALID_SCREEN_ID, negativePixelFormat, validColorSpace, validRotation, validQueueSize, validFrameRate);
    int32_t ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: EnterLiveDirectModeNullScreenManagerAgent
 * @tc.desc: RSClientToServiceConnection::EnterLiveDirectMode returns RENDER_SERVICE_NULL when its agent is null.
 * @tc.type: FUNC
 * @tc.require:
 */
/**
 * @tc.name: EnterLiveDirectModeReplyWriteFail
 * @tc.desc: ENTER_LIVE_DIRECT_MODE handler returns ERR_INVALID_REPLY when the reply parcel is not writable.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, EnterLiveDirectModeReplyWriteFail, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::ENTER_LIVE_DIRECT_MODE);
    MessageParcel data;
    MessageParcel replyWriteFail;
    replyWriteFail.writable_ = false;
    replyWriteFail.data_ = nullptr;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID); // id: service rejects, status write still fails on bad reply
    data.WriteUint32(480); // width
    data.WriteUint32(320); // height
    data.WriteUint32(0); // pixelFormat
    data.WriteUint32(static_cast<uint32_t>(GRAPHIC_COLOR_GAMUT_SRGB)); // colorSpace
    data.WriteUint32(0); // rotation
    data.WriteUint32(4); // queueSize
    data.WriteUint64(0); // usage
    data.WriteUint32(60); // refreshRate
    int32_t ret = connectionStub_->OnRemoteRequest(code, data, replyWriteFail, option);
    EXPECT_EQ(ret, ERR_INVALID_REPLY);
}

/**
 * @tc.name: ExitLiveDirectModeReplyWriteFail
 * @tc.desc: EXIT_LIVE_DIRECT_MODE handler returns ERR_INVALID_REPLY when the reply parcel is not writable.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ExitLiveDirectModeReplyWriteFail, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::EXIT_LIVE_DIRECT_MODE);
    MessageParcel data;
    MessageParcel replyWriteFail;
    replyWriteFail.writable_ = false;
    replyWriteFail.data_ = nullptr;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(INVALID_SCREEN_ID); // id: service rejects, status write fails on bad reply
    int32_t ret = connectionStub_->OnRemoteRequest(code, data, replyWriteFail, option);
    EXPECT_EQ(ret, ERR_INVALID_REPLY);
}

/**
 * @tc.name: EnterLiveDirectModeNullScreenManagerAgent
 * @tc.desc: RSClientToServiceConnection::EnterLiveDirectMode returns RENDER_SERVICE_NULL when its agent is null.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, EnterLiveDirectModeNullScreenManagerAgent, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto screenManagerAgent = connectionStub_->screenManagerAgent_;
    connectionStub_->screenManagerAgent_ = nullptr;
    RSLiveDirectConfig config;
    config.width = 480;
    config.height = 320;
    sptr<Surface> producerSurface;
    auto ret = connectionStub_->EnterLiveDirectMode(1, config, producerSurface);
    EXPECT_EQ(ret, static_cast<int32_t>(RENDER_SERVICE_NULL));
    connectionStub_->screenManagerAgent_ = screenManagerAgent;
}

/**
 * @tc.name: ExitLiveDirectModeNullScreenManagerAgent
 * @tc.desc: RSClientToServiceConnection::ExitLiveDirectMode returns RENDER_SERVICE_NULL when its agent is null.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ExitLiveDirectModeNullScreenManagerAgent, TestSize.Level1)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto screenManagerAgent = connectionStub_->screenManagerAgent_;
    connectionStub_->screenManagerAgent_ = nullptr;
    auto ret = connectionStub_->ExitLiveDirectMode(1);
    EXPECT_EQ(ret, static_cast<int32_t>(RENDER_SERVICE_NULL));
    connectionStub_->screenManagerAgent_ = screenManagerAgent;
}

/**
 * @tc.name: ReleaseGpuMemoryStubTest
 * @tc.desc: Test RELEASE_GPU_MEMORY stub handling
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ReleaseGpuMemoryStubTest, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(2001);
    data.WriteUint8(static_cast<uint8_t>(GpuMemoryType::MIPMAP_AND_IMAGE_GPU));
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::RELEASE_GPU_MEMORY);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: ReleaseGpuMemoryStubReadSurfaceNodeIdFailTest
 * @tc.desc: Test RELEASE_GPU_MEMORY stub when ReadUint64(surfaceNodeId) fails
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ReleaseGpuMemoryStubReadSurfaceNodeIdFailTest, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::RELEASE_GPU_MEMORY);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: ReleaseGpuMemoryStubReadGpuMemoryTypeFailTest
 * @tc.desc: Test RELEASE_GPU_MEMORY stub when ReadUint8(type) fails
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ReleaseGpuMemoryStubReadGpuMemoryTypeFailTest, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(2002);
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::RELEASE_GPU_MEMORY);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: ReleaseGpuMemoryStubInvalidGpuMemoryTypeTest
 * @tc.desc: Test RELEASE_GPU_MEMORY stub when type >= GpuMemoryType::MAX
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ReleaseGpuMemoryStubInvalidGpuMemoryTypeTest, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    data.WriteUint64(2003);
    data.WriteUint8(static_cast<uint8_t>(GpuMemoryType::MAX));
    uint32_t code = static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::RELEASE_GPU_MEMORY);
    auto ret = connectionStub_->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

/**
 * @tc.name: SyncFrameRateRangeNullAgentTest001
 * @tc.desc: SyncFrameRateRange early-returns with a null agent; UnregisterFrameRateLinker
 *           early-returns with a null hgm context
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSClientToServiceConnectionStubTest, SyncFrameRateRangeNullAgentTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    ASSERT_NE(connection, nullptr);
    auto origAgent = connection->renderServiceAgent_;
    auto origContext = connection->hgmContext_;
    // null agent: SyncFrameRateRange logs and returns without scheduling anything
    connection->renderServiceAgent_ = nullptr;
    connection->hgmContext_ = nullptr;
    FrameRateRange range;
    EXPECT_NO_FATAL_FAILURE(connection->SyncFrameRateRange(0, range, 0));
    // null hgm context: UnregisterFrameRateLinker returns without touching the main thread
    connection->renderServiceAgent_ = origAgent;
    EXPECT_NO_FATAL_FAILURE(connection->UnregisterFrameRateLinker(0));
    connection->hgmContext_ = origContext;
}

/**
 * @tc.name: CleanAllIdempotentTest001
 * @tc.desc: CleanAll early-returns when already cleaned and when the service agent is null
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSClientToServiceConnectionStubTest, CleanAllIdempotentTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    ASSERT_NE(connection, nullptr);
    {
        std::lock_guard<std::mutex> lock(connection->mutex_);
        connection->cleanDone_ = false;
    }
    // first call performs the cleanup
    connection->CleanAll(true);
    {
        std::lock_guard<std::mutex> lock(connection->mutex_);
        EXPECT_TRUE(connection->cleanDone_);
    }
    // second call hits the idempotent early-return
    EXPECT_NO_FATAL_FAILURE(connection->CleanAll(true));
    // null service agent: returns after the persistence-clear step, no crash
    auto origAgent = connection->renderServiceAgent_;
    {
        std::lock_guard<std::mutex> lock(connection->mutex_);
        connection->cleanDone_ = false;
    }
    connection->renderServiceAgent_ = nullptr;
    EXPECT_NO_FATAL_FAILURE(connection->CleanAll(true));
    connection->renderServiceAgent_ = origAgent;
}

/**
 * @tc.name: DeathRecipientTokenMismatchTest001
 * @tc.desc: OnRemoteDied with a mismatched token is ignored, a matching token triggers the clean
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSClientToServiceConnectionStubTest, DeathRecipientTokenMismatchTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    ASSERT_NE(connection, nullptr);
    ASSERT_NE(connection->connDeathRecipient_, nullptr);
    {
        std::lock_guard<std::mutex> lock(connection->mutex_);
        connection->cleanDone_ = false;
    }
    // a different token object must not trigger the cleanup
    sptr<RSIConnectionToken> otherToken = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    connection->connDeathRecipient_->OnRemoteDied(otherToken->AsObject());
    {
        std::lock_guard<std::mutex> lock(connection->mutex_);
        EXPECT_FALSE(connection->cleanDone_);
    }
    // the matching token triggers the full clean path
    connection->connDeathRecipient_->OnRemoteDied(connection->GetToken());
    {
        std::lock_guard<std::mutex> lock(connection->mutex_);
        EXPECT_TRUE(connection->cleanDone_);
        // reset so TearDownTestCase performs its own cleanup path (idempotent-safe)
        connection->cleanDone_ = false;
    }
}

/**
 * @tc.name: DeathRecipientPromoteFailTest001
 * @tc.desc: OnRemoteDied is a no-op when the connection weak reference cannot be promoted
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSClientToServiceConnectionStubTest, DeathRecipientPromoteFailTest001, TestSize.Level2)
{
    ASSERT_NE(renderServiceAgent_, nullptr);
    ASSERT_NE(screenManagerAgent_, nullptr);
    ASSERT_NE(renderService_.vsyncManager_, nullptr);
    // build a short-lived connection with its own token, then destroy it
    sptr<RSIConnectionToken> localToken = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    sptr<RSClientToServiceConnection> localConn =
        sptr<RSClientToServiceConnection>::MakeSptr(0, renderServiceAgent_,
            renderProcessManagerAgent_, screenManagerAgent_, localToken->AsObject(),
            renderService_.vsyncManager_->GetVsyncManagerAgent(), false);
    ASSERT_NE(localConn, nullptr);
    sptr<RSClientToServiceConnection::RSConnectionDeathRecipient> recipient = localConn->connDeathRecipient_;
    ASSERT_NE(recipient, nullptr);
    localConn = nullptr;
    // the weak reference is dangling now: promote fails and the death event is a no-op
    sptr<RSIConnectionToken> anyToken = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    EXPECT_NO_FATAL_FAILURE(recipient->OnRemoteDied(anyToken->AsObject()));
}

/**
 * @tc.name: CleanForRefreshNullAgentTest001
 * @tc.desc: CleanForRefresh is a silent no-op when the render service agent is null
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSClientToServiceConnectionStubTest, CleanForRefreshNullAgentTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    ASSERT_NE(connection, nullptr);
    auto origAgent = connection->renderServiceAgent_;
    connection->renderServiceAgent_ = nullptr;
    // early return before any cleanup step: no crash, nothing scheduled to the main thread
    EXPECT_NO_FATAL_FAILURE(connection->CleanForRefresh());
    connection->renderServiceAgent_ = origAgent;
}

/**
 * @tc.name: CleanVirtualScreensNullAgentTest001
 * @tc.desc: CleanVirtualScreens is a no-op when the screen manager agent is null
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSClientToServiceConnectionStubTest, CleanVirtualScreensNullAgentTest001, TestSize.Level2)
{
    ASSERT_NE(connectionStub_, nullptr);
    auto* connection = static_cast<RSClientToServiceConnection*>(connectionStub_.GetRefPtr());
    ASSERT_NE(connection, nullptr);
    auto origScreenAgent = connection->screenManagerAgent_;
    connection->screenManagerAgent_ = nullptr;
    // null screen manager agent: the cleanup is skipped with a warning log
    EXPECT_NO_FATAL_FAILURE(connection->CleanVirtualScreens());
    connection->screenManagerAgent_ = origScreenAgent;
}

/**
 * @tc.name: ScheduleUniRenderThreadTaskNull001
 * @tc.desc: ScheduleUniRenderThreadTask with a null thread returns an immediately-ready future
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ScheduleUniRenderThreadTaskNull001, TestSize.Level2)
{
    // a pipeline without a uni render thread yields a satisfied future (old no-op semantics);
    // the task itself is NOT executed - the promise is satisfied without calling the lambda
    auto pipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(pipeline, nullptr);
    std::atomic<bool> executed = false;
    auto future = pipeline->ScheduleUniRenderThreadTask([&executed]() { executed.store(true); });
    auto status = future.wait_for(std::chrono::milliseconds(100));
    EXPECT_EQ(status, std::future_status::ready);
    EXPECT_FALSE(executed.load()); // null path satisfies the promise, never runs the task
}

/**
 * @tc.name: ScheduleUniRenderThreadTaskLive001
 * @tc.desc: ScheduleUniRenderThreadTask posts to the live render thread and the task executes
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSClientToServiceConnectionStubTest, ScheduleUniRenderThreadTaskLive001, TestSize.Level2)
{
    auto pipeline = std::make_shared<RSRenderPipeline>();
    ASSERT_NE(pipeline, nullptr);
    pipeline->uniRenderThread_ = &(RSUniRenderThread::Instance());
    std::atomic<bool> executed = false;
    auto future = pipeline->ScheduleUniRenderThreadTask([&executed]() { executed.store(true); });
    // the fixture's render runner is live (RSSingleRenderProcessManagerMock started it)
    ASSERT_EQ(future.wait_for(std::chrono::seconds(1)), std::future_status::ready);
    EXPECT_TRUE(executed.load());
}

/**
 * @tc.name: CreatePixelMapFromSurfaceBufferStubTest001
 * @tc.desc: Test CREATE_PIXEL_MAP_FROM_SURFACE_BUFFER when the parcel carries no buffer
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, CreatePixelMapFromSurfaceBufferStubTest001, TestSize.Level1)
{
    uint32_t code =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::CREATE_PIXEL_MAP_FROM_SURFACE_BUFFER);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
    ASSERT_EQ(WriteSurfaceBufferImpl(data, 0, nullptr), GSERROR_OK);
    data.WriteInt32(0);
    data.WriteInt32(0);
    data.WriteInt32(1);
    data.WriteInt32(1);
    data.WriteInt32(static_cast<int32_t>(GraphicTransformType::GRAPHIC_ROTATE_NONE));
    data.WriteBool(false);
    EXPECT_EQ(connectionStub_->OnRemoteRequest(code, data, reply, option), ERR_INVALID_DATA);
}

/**
 * @tc.name: CreatePixelMapFromSurfaceBufferStubTest002
 * @tc.desc: Test CREATE_PIXEL_MAP_FROM_SURFACE_BUFFER with an out of range transform and with a valid one
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionStubTest, CreatePixelMapFromSurfaceBufferStubTest002, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    BufferRequestConfig config = {
        .width = 100,
        .height = 100,
        .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_MEM_DMA,
    };
    ASSERT_EQ(buffer->Alloc(config), GSERROR_OK);
    uint32_t code =
        static_cast<uint32_t>(RSIClientToServiceConnectionInterfaceCode::CREATE_PIXEL_MAP_FROM_SURFACE_BUFFER);
    auto request = [&buffer, code](int32_t transform) {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(RSIClientToServiceConnection::GetDescriptor());
        WriteSurfaceBufferImpl(data, buffer->GetSeqNum(), buffer);
        data.WriteInt32(0);
        data.WriteInt32(0);
        data.WriteInt32(buffer->GetWidth());
        data.WriteInt32(buffer->GetHeight());
        data.WriteInt32(transform);
        data.WriteBool(true);
        return connectionStub_->OnRemoteRequest(code, data, reply, option);
    };
    EXPECT_EQ(request(static_cast<int32_t>(GraphicTransformType::GRAPHIC_ROTATE_BUTT)), ERR_INVALID_DATA);
    EXPECT_EQ(request(-1), ERR_INVALID_DATA);
    EXPECT_EQ(request(static_cast<int32_t>(GraphicTransformType::GRAPHIC_ROTATE_90)), ERR_NONE);
}
} // namespace OHOS::Rosen
