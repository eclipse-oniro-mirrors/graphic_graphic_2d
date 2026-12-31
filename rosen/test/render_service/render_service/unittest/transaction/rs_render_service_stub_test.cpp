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

#include <if_system_ability_manager.h>
#include <iremote_proxy.h>
#include <iremote_stub.h>
#include <iservice_registry.h>
#include <message_option.h>
#include <message_parcel.h>
#include <parameters.h>
#include <system_ability_definition.h>

#include "gtest/gtest.h"
#include "hgm_core.h"
#include "limit_number.h"
#include "mock_hdi_device.h"
#include "platform/ohos/transaction/zidl/rs_irender_service.h"
#include "render_server/rs_render_service.h"
#include "render_server/transaction/zidl/rs_render_service_stub.h"
#include "render_server/transaction/rs_client_to_service_connection.h"
#include "vsync/vsync_manager.h"
#include "vsync/vsync_manager_agent.h"
#include "screen_manager/rs_screen_manager.h"
#include "screen_manager/rs_screen.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "platform/ohos/rs_render_service_proxy.h"
#include "rs_render_composer_manager.h"
#include "feature/hyper_graphic_manager/hgm_context.h"
#include "hgm_core.h"
#include "vsync_distributor.h"
#include "ipc_callbacks/rs_transaction_data_callback_stub.h"
#include "ipc_skeleton.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
constexpr int32_t WAIT_TIME_MS = 100;

class MockRenderProcessManager : public RSRenderProcessManager {
public:
    explicit MockRenderProcessManager(RSRenderService& renderService) : RSRenderProcessManager(renderService) {}
    ~MockRenderProcessManager() noexcept override = default;

    sptr<RSIServiceToRenderConnection> GetServiceToRenderConn(ScreenId) const override { return nullptr; }
    std::vector<sptr<RSIServiceToRenderConnection>> GetServiceToRenderConns() const override { return {}; }
    sptr<RSIConnectToRenderProcess> GetConnectToRenderConnection(ScreenId) const override { return nullptr; }
    int32_t SendTransfer(const std::shared_ptr<RSIpcTransferBase>&) override { return 0; }
    sptr<RSIServiceToRenderConnection> GetServiceToRenderConnByPid(pid_t pid) const override { return nullptr; }
    sptr<IRemoteObject> CreateRenderToServiceConnection(pid_t) override { return nullptr; }

    sptr<IRemoteObject> OnScreenConnected(ScreenId, const std::shared_ptr<HdiOutput>&,
        const sptr<RSScreenProperty>&) override { return nullptr; }
    void OnScreenDisconnected(ScreenId) override {}
    void OnScreenPropertyChanged(ScreenId, ScreenPropertyType, const sptr<ScreenPropertyBase>&) override {}
    void OnScreenRefresh(ScreenId) override {}
    void OnVirtualScreenConnected(ScreenId, ScreenId, const sptr<RSScreenProperty>&) override {}
    void OnVirtualScreenDisconnected(ScreenId) override {}
};
}

class RSConnectionTokenProxy : public IRemoteProxy<RSIConnectionToken> {
public:
    explicit RSConnectionTokenProxy(const sptr<IRemoteObject>& impl)
        : IRemoteProxy<RSIConnectionToken>(impl) {}
    virtual ~RSConnectionTokenProxy() noexcept = default;

private:
    static inline BrokerDelegator<RSConnectionTokenProxy> delegator_;
};

class RSRenderServiceStubTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    int OnRemoteRequestTest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option);
    
    static inline sptr<RSIConnectionToken> token_ = nullptr;
    static inline sptr<RSIConnectionToken> tokenProxy_ = nullptr;
    static inline sptr<RSIConnectionToken> tokenStub_ = nullptr;
    static inline sptr<RSRenderServiceStub> stub_ = nullptr;
    static inline sptr<RSRenderService> renderService_ = nullptr;
    static inline sptr<RSScreenManager> screenManager_ = nullptr;
    static inline sptr<RSIRenderService> renderServiceProxy_ = nullptr;
    static inline Mock::HdiDeviceMock* hdiDeviceMock_ = nullptr;
    static inline std::shared_ptr<HdiOutput> hdiOutput_ = nullptr;
    static inline uint32_t screenId_ = 0;
};

void RSRenderServiceStubTest::SetUpTestCase()
{
    OHOS::system::SetParameter("bootevent.samgr.ready", "false");
    
    screenManager_ = sptr<RSScreenManager>::MakeSptr();
    hdiOutput_ = HdiOutput::CreateHdiOutput(screenId_);
    auto rsScreen = std::make_shared<RSScreen>(screenId_);
    screenManager_->MockHdiScreenConnected(rsScreen);
    
    hdiDeviceMock_ = Mock::HdiDeviceMock::GetInstance();
    EXPECT_CALL(*hdiDeviceMock_, RegHotPlugCallback(_, _)).WillRepeatedly(testing::Return(0));
    EXPECT_CALL(*hdiDeviceMock_, RegHwcDeadCallback(_, _)).WillRepeatedly(testing::Return(false));
    EXPECT_CALL(*hdiDeviceMock_, RegRefreshCallback(_, _)).WillRepeatedly(testing::Return(0));
    
    renderService_ = sptr<RSRenderService>::MakeSptr();
    
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    renderService_->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    
    if (auto mgr = HgmCore::Instance().GetFrameRateMgr()) {
        auto func = [](bool forceUpdate, ScreenId activeScreenId) {};
        auto rsDistributor = sptr<VSyncDistributor>::MakeSptr(nullptr, "rs");
        auto appDistributor = sptr<VSyncDistributor>::MakeSptr(nullptr, "app");
        auto runner2 = OHOS::AppExecFwk::EventRunner::Create(true);
        auto handler = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner2);
        renderService_->hgmContext_ = std::make_shared<HgmContext>(handler, mgr, func, appDistributor, rsDistributor);
    }
    
    renderService_->vsyncManager_ = sptr<RSVsyncManager>::MakeSptr();
    renderService_->vsyncManager_->init(screenManager_);
    
    renderService_->rsRenderComposerManager_ = std::make_shared<RSRenderComposerManager>(renderService_->handler_);
    
    renderService_->renderPipeline_ = std::make_shared<RSRenderPipeline>();
    auto mainThread = RSMainThread::Instance();
    renderService_->renderPipeline_->mainThread_ = mainThread;
    renderService_->renderPipeline_->mainThread_->handler_ = renderService_->handler_;

    renderService_->renderProcessManager_ = sptr<MockRenderProcessManager>::MakeSptr(*renderService_);

    runner->Run();
    
    stub_ = renderService_;
    tokenStub_ = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    
    sptr<IRemoteObject> stubObj = tokenStub_->AsObject();
    tokenProxy_ = sptr<RSConnectionTokenProxy>::MakeSptr(stubObj);
    
    token_ = tokenStub_;

    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    auto remoteObject = samgr->GetSystemAbility(RENDER_SERVICE);
    renderServiceProxy_ = iface_cast<RSRenderServiceProxy>(remoteObject);
}

void RSRenderServiceStubTest::TearDownTestCase()
{
    std::this_thread::sleep_for(std::chrono::milliseconds(WAIT_TIME_MS));
    
    if (renderService_ && renderService_->handler_) {
        renderService_->handler_->eventRunner_->Stop();
    }
    
    token_ = nullptr;
    tokenProxy_ = nullptr;
    tokenStub_ = nullptr;
    stub_ = nullptr;
    renderService_ = nullptr;
    screenManager_ = nullptr;
    hdiOutput_ = nullptr;
    hdiDeviceMock_ = nullptr;
}

void RSRenderServiceStubTest::SetUp() {}
void RSRenderServiceStubTest::TearDown() {}

int RSRenderServiceStubTest::OnRemoteRequestTest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option)
{
    return stub_->OnRemoteRequest(code, data, reply, option);
}

/**
 * @tc.name: TestRSRenderServiceStub001
 * @tc.desc: Test OnRemoteRequest without interface token
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    uint32_t code = static_cast<uint32_t>(RSIRenderServiceInterfaceCode::CREATE_CONNECTION);
    int res = stub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSRenderServiceStub002
 * @tc.desc: Test CREATE_CONNECTION without remoteObject
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    data.WriteInterfaceToken(RSIRenderService::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIRenderServiceInterfaceCode::CREATE_CONNECTION);
    int res = stub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NULL_OBJECT);
}

/**
 * @tc.name: TestRSRenderServiceStub003
 * @tc.desc: Test CREATE_CONNECTION with stub object (not proxy)
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub003, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    data.WriteInterfaceToken(RSIRenderService::GetDescriptor());
    sptr<IRemoteObject> stubObj = tokenStub_->AsObject();
    data.WriteRemoteObject(stubObj);
    
    uint32_t code = static_cast<uint32_t>(RSIRenderServiceInterfaceCode::CREATE_CONNECTION);
    int res = stub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_UNKNOWN_OBJECT);
}

/**
 * @tc.name: TestRSRenderServiceStub004
 * @tc.desc: Test CREATE_CONNECTION with proxy object but no needRefresh
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub004, TestSize.Level1)
{
    auto token = new IRemoteStub<RSIConnectionToken>();
    auto [conn, renderConn] = renderServiceProxy_->CreateConnection(token);
 
    ASSERT_NE(conn, nullptr);
    ASSERT_NE(renderConn, nullptr);
}
 
/**
 * @tc.name: TestRSRenderServiceStub005
 * @tc.desc: Test CREATE_CONNECTION with proxy object and needRefresh=true
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub005, TestSize.Level1)
{
    auto token = new IRemoteStub<RSIConnectionToken>();
    auto [conn, renderConn] = renderServiceProxy_->CreateConnection(token, true);
 
    ASSERT_NE(conn, nullptr);
    ASSERT_NE(renderConn, nullptr);
}
 
/**
 * @tc.name: TestRSRenderServiceStub006
 * @tc.desc: Test CREATE_CONNECTION with proxy object and needRefresh=false
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub006, TestSize.Level1)
{
    auto token = new IRemoteStub<RSIConnectionToken>();
    auto [conn, renderConn] = renderServiceProxy_->CreateConnection(token, false);
 
    ASSERT_NE(conn, nullptr);
    ASSERT_NE(renderConn, nullptr);
}

/**
 * @tc.name: TestRSRenderServiceStub007
 * @tc.desc: Test invalid interface code (default case)
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub007, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    int res = stub_->OnRemoteRequest(-1, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSRenderServiceStub008
 * @tc.desc: Test REMOVE_CONNECTION without interface token
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub008, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    uint32_t code = static_cast<uint32_t>(RSIRenderServiceInterfaceCode::REMOVE_CONNECTION);
    int res = stub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSRenderServiceStub009
 * @tc.desc: Test REMOVE_CONNECTION without remoteObject
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub009, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    data.WriteInterfaceToken(RSIRenderService::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(RSIRenderServiceInterfaceCode::REMOVE_CONNECTION);
    int res = stub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_NULL_OBJECT);
}

/**
 * @tc.name: TestRSRenderServiceStub010
 * @tc.desc: Test REMOVE_CONNECTION with stub object (not proxy)
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub010, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    data.WriteInterfaceToken(RSIRenderService::GetDescriptor());
    sptr<IRemoteObject> stubObj = tokenStub_->AsObject();
    data.WriteRemoteObject(stubObj);
    
    uint32_t code = static_cast<uint32_t>(RSIRenderServiceInterfaceCode::REMOVE_CONNECTION);
    int res = stub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_UNKNOWN_OBJECT);
}

/**
 * @tc.name: TestRSRenderServiceStub011
 * @tc.desc: Test REMOVE_CONNECTION with proxy object but no connection exists
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub011, TestSize.Level1)
{
    auto token = new IRemoteStub<RSIConnectionToken>();
    ASSERT_FALSE(renderServiceProxy_->RemoveConnection(token));
}

/**
 * @tc.name: TestRSRenderServiceStub012
 * @tc.desc: Test REMOVE_CONNECTION with proxy object and connection exists
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub012, TestSize.Level1)
{
    auto token = new IRemoteStub<RSIConnectionToken>();
    auto [conn, renderConn] = renderServiceProxy_->CreateConnection(token, false);
 
    ASSERT_NE(conn, nullptr);
    ASSERT_NE(renderConn, nullptr);

    ASSERT_TRUE(renderServiceProxy_->RemoveConnection(token));
}

/**
 * @tc.name: TestRSRenderServiceStub013
 * @tc.desc: Test REGISTER_RENDER_PROCESS_CONNECTION without interface token
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub013, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    uint32_t code = static_cast<uint32_t>(RSIRenderServiceInterfaceCode::REGISTER_RENDER_PROCESS_CONNECTION);
    int res = stub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSRenderServiceStub014
 * @tc.desc: Test REGISTER_RENDER_PROCESS_CONNECTION returns ERR_INVALID_STATE in single-process mode
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub014, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    data.WriteInterfaceToken(RSIRenderService::GetDescriptor());
    
    uint32_t code = static_cast<uint32_t>(RSIRenderServiceInterfaceCode::REGISTER_RENDER_PROCESS_CONNECTION);
    int res = stub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_STATE);

    auto renderToServiceConn = reply.ReadRemoteObject();
    ASSERT_EQ(renderToServiceConn, nullptr);
}

/**
 * @tc.name: TestRSRenderServiceStub015
 * @tc.desc: Test REGISTER_RENDER_PROCESS_CONNECTION with reply write failure
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub015, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    data.WriteInterfaceToken(RSIRenderService::GetDescriptor());
    reply.writable_ = false;
    
    uint32_t code = static_cast<uint32_t>(RSIRenderServiceInterfaceCode::REGISTER_RENDER_PROCESS_CONNECTION);
    int res = stub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSRenderServiceStub016
 * @tc.desc: Test GetConnection with nullptr token
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub016, TestSize.Level1)
{
    auto [rsConn, renderConn] = renderService_->GetConnection(token_);
    ASSERT_EQ(rsConn, nullptr);
    ASSERT_EQ(renderConn, nullptr);
}

/**
 * @tc.name: TestRSRenderServiceStub017
 * @tc.desc: Test GetConnection with valid token after CreateConnection
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub017, TestSize.Level1)
{
    sptr<IRemoteStub<RSIConnectionToken>> localStub = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    
    auto [createRsConn, createRenderConn] = renderService_->CreateConnection(localStub, false);
    ASSERT_NE(createRsConn, nullptr);
    ASSERT_NE(createRenderConn, nullptr);
    
    auto [getRsConn, getRenderConn] = renderService_->GetConnection(localStub);
    ASSERT_NE(getRsConn, nullptr);
    ASSERT_NE(getRenderConn, nullptr);
}

/**
 * @tc.name: TestRSRenderServiceStub018
 * @tc.desc: Test GetConnection with token not in connections map
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub018, TestSize.Level1)
{
    sptr<IRemoteStub<RSIConnectionToken>> newStub = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    
    auto [rsConn, renderConn] = renderService_->GetConnection(newStub);
    ASSERT_EQ(rsConn, nullptr);
    ASSERT_EQ(renderConn, nullptr);
}

/**
 * @tc.name: TestRSRenderServiceStub019
 * @tc.desc: Test CreateConnection with nullptr token
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub019, TestSize.Level1)
{
    auto [rsConn, renderConn] = renderService_->CreateConnection(nullptr, false);
    ASSERT_EQ(rsConn, nullptr);
    ASSERT_EQ(renderConn, nullptr);
}

/**
 * @tc.name: TestRSRenderServiceStub020
 * @tc.desc: Test CreateConnection with needRefresh=true
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub020, TestSize.Level1)
{
    sptr<IRemoteStub<RSIConnectionToken>> localStub = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    
    auto [rsConn, renderConn] = renderService_->CreateConnection(localStub, true);
    ASSERT_NE(rsConn, nullptr);
    ASSERT_NE(renderConn, nullptr);
}

/**
 * @tc.name: TestRSRenderServiceStub021
 * @tc.desc: Test CreateConnection replaces existing connection
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub021, TestSize.Level1)
{
    sptr<IRemoteStub<RSIConnectionToken>> localStub = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    
    auto [firstRsConn, firstRenderConn] = renderService_->CreateConnection(localStub, false);
    ASSERT_NE(firstRsConn, nullptr);
    
    auto [secondRsConn, secondRenderConn] = renderService_->CreateConnection(localStub, true);
    ASSERT_NE(secondRsConn, nullptr);
    
    auto [getRsConn, getRenderConn] = renderService_->GetConnection(localStub);
    ASSERT_EQ(getRsConn, secondRsConn);
}

/**
 * @tc.name: TestRSRenderServiceStub022
 * @tc.desc: Test RemoveConnection with nullptr token
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub022, TestSize.Level1)
{
    bool result = renderService_->RemoveConnection(nullptr);
    ASSERT_EQ(result, false);
}

/**
 * @tc.name: TestRSRenderServiceStub023
 * @tc.desc: Test RemoveConnection with valid token
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub023, TestSize.Level1)
{
    sptr<IRemoteStub<RSIConnectionToken>> localStub = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    
    auto [rsConn, renderConn] = renderService_->CreateConnection(localStub, false);
    ASSERT_NE(rsConn, nullptr);
    
    bool removeResult = renderService_->RemoveConnection(localStub);
    ASSERT_EQ(removeResult, true);
    
    auto [getRsConn, getRenderConn] = renderService_->GetConnection(localStub);
    ASSERT_EQ(getRsConn, nullptr);
}

/**
 * @tc.name: TestRSRenderServiceStub024
 * @tc.desc: Test RemoveConnection with token not in connections map
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub024, TestSize.Level1)
{
    sptr<IRemoteStub<RSIConnectionToken>> newStub = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    
    bool result = renderService_->RemoveConnection(newStub);
    ASSERT_EQ(result, false);
}

/**
 * @tc.name: TestRSRenderServiceStub025
 * @tc.desc: Test OnRemoteRequest with unknown code (not in switch)
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub025, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    data.WriteInterfaceToken(RSIRenderService::GetDescriptor());
    
    uint32_t unknownCode = static_cast<uint32_t>(RSIRenderServiceInterfaceCode::REGISTER_RENDER_PROCESS_CONNECTION) + 100;
    int res = stub_->OnRemoteRequest(unknownCode, data, reply, option);
    ASSERT_NE(res, ERR_NONE);
}

/**
 * @tc.name: TestRSRenderServiceStub026
 * @tc.desc: Test RSConnectionTokenProxy constructor
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub026, TestSize.Level1)
{
    sptr<IRemoteStub<RSIConnectionToken>> localStub = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    sptr<RSConnectionTokenProxy> proxy = sptr<RSConnectionTokenProxy>::MakeSptr(localStub->AsObject());
    ASSERT_NE(proxy, nullptr);
}

/**
 * @tc.name: TestRSRenderServiceStub027
 * @tc.desc: Test interface token with wrong descriptor
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub027, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    data.WriteInterfaceToken(u"WrongDescriptor");
    
    uint32_t code = static_cast<uint32_t>(RSIRenderServiceInterfaceCode::CREATE_CONNECTION);
    int res = stub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSRenderServiceStub028
 * @tc.desc: Test multiple CreateConnection calls with different tokens
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub028, TestSize.Level1)
{
    sptr<IRemoteStub<RSIConnectionToken>> stub1 = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    sptr<IRemoteStub<RSIConnectionToken>> stub2 = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    
    auto [rsConn1, renderConn1] = renderService_->CreateConnection(stub1, false);
    auto [rsConn2, renderConn2] = renderService_->CreateConnection(stub2, false);
    
    ASSERT_NE(rsConn1, nullptr);
    ASSERT_NE(rsConn2, nullptr);
    ASSERT_NE(rsConn1, rsConn2);
    
    auto [get1, getRender1] = renderService_->GetConnection(stub1);
    auto [get2, getRender2] = renderService_->GetConnection(stub2);
    
    ASSERT_EQ(get1, rsConn1);
    ASSERT_EQ(get2, rsConn2);
}

/**
 * @tc.name: TestRSRenderServiceStub029
 * @tc.desc: Test RegisterRenderProcessConnection returns nullptr in single-process mode
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub029, TestSize.Level1)
{
    sptr<IRemoteObject> result = renderService_->RegisterRenderProcessConnection();
    ASSERT_EQ(result, nullptr);
}

/**
 * @tc.name: TestRSRenderServiceStub030
 * @tc.desc: Test CreateConnection with same token twice (replacement)
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub030, TestSize.Level1)
{
    sptr<IRemoteStub<RSIConnectionToken>> localStub = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    
    auto [first, firstRender] = renderService_->CreateConnection(localStub, false);
    ASSERT_NE(first, nullptr);
    
    auto [second, secondRender] = renderService_->CreateConnection(localStub, false);
    ASSERT_NE(second, nullptr);
    
    auto [retrieved, retrievedRender] = renderService_->GetConnection(localStub);
    ASSERT_EQ(retrieved, second);
}

/**
 * @tc.name: TestRSRenderServiceStub031
 * @tc.desc: Test if the code is denied by the interface code access gate.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStub031, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    data.WriteInterfaceToken(RSIRenderService::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(0xFFFF);
    int res = stub_->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(res, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSRenderServiceSecurityUtils001
 * @tc.desc: Test GetCodeAccessCounter for non-existent code
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceSecurityUtils001, TestSize.Level1)
{
    RSRenderServiceSecurityUtils securityUtils;
    uint32_t code = 100;
    uint32_t count = securityUtils.GetCodeAccessCounter(code);
    ASSERT_EQ(count, 0);
}

/**
 * @tc.name: TestRSRenderServiceSecurityUtils002
 * @tc.desc: Test IncreaseAccessCounter
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceSecurityUtils002, TestSize.Level1)
{
    RSRenderServiceSecurityUtils securityUtils;
    uint32_t code = static_cast<uint32_t>(RSIRenderServiceInterfaceCode::CREATE_CONNECTION);
    
    securityUtils.IncreaseAccessCounter(code);
    uint32_t count1 = securityUtils.GetCodeAccessCounter(code);
    ASSERT_EQ(count1, 1);
    
    securityUtils.IncreaseAccessCounter(code);
    uint32_t count2 = securityUtils.GetCodeAccessCounter(code);
    ASSERT_EQ(count2, 2);
}

/**
 * @tc.name: TestRSRenderServiceSecurityUtils003
 * @tc.desc: Test GetCodeAccessCounter after multiple increases
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceSecurityUtils003, TestSize.Level1)
{
    RSRenderServiceSecurityUtils securityUtils;
    uint32_t code1 = static_cast<uint32_t>(RSIRenderServiceInterfaceCode::CREATE_CONNECTION);
    uint32_t code2 = static_cast<uint32_t>(RSIRenderServiceInterfaceCode::REMOVE_CONNECTION);
    
    securityUtils.IncreaseAccessCounter(code1);
    securityUtils.IncreaseAccessCounter(code1);
    securityUtils.IncreaseAccessCounter(code2);
    
    ASSERT_EQ(securityUtils.GetCodeAccessCounter(code1), 2);
    ASSERT_EQ(securityUtils.GetCodeAccessCounter(code2), 1);
    ASSERT_EQ(securityUtils.GetCodeAccessCounter(100), 0);
}

 /**
* @tc.name: GetHgmContextTest001
* @tc.desc: Test GetHgmContext when hgmPolicyEnabled is true
* @tc.type: FUNC
* @tc.require:
*/
HWTEST_F(RSRenderServiceStubTest, GetHgmContextTest001, TestSize.Level1)
{
    auto renderService = static_cast<RSRenderService*>(stub_.GetRefPtr());
    ASSERT_NE(renderService, nullptr);

    auto orgHgmPolicyEnabled = HgmCore::Instance().hgmAbilityEnabled_;
    HgmCore::Instance().hgmAbilityEnabled_ = true;

    auto hgmContext = renderService->GetHgmContext();
    // When hgmPolicyEnabled is true, GetHgmContext returns hgmContext_ (may be nullptr if not initialized)
    EXPECT_EQ(hgmContext, renderService->hgmContext_);
    // When hgmPolicyEnabled is false, GetHgmContext returns nullptr
    HgmCore::Instance().hgmAbilityEnabled_ = false;
    EXPECT_EQ(renderService->GetHgmContext(), nullptr);
    HgmCore::Instance().hgmAbilityEnabled_ = orgHgmPolicyEnabled;
}

#ifdef ENABLE_IPC_SECURITY_ACCESS_COUNTER
/**
 * @tc.name: TestRSRenderServiceStubSecurity001
 * @tc.desc: Test IPC security access counter integration
 * @tc.type: FUNC
 * @tc.require: issueI60KUK
 */
HWTEST_F(RSRenderServiceStubTest, TestRSRenderServiceStubSecurity001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    data.WriteInterfaceToken(RSIRenderService::GetDescriptor());
    
    sptr<IRemoteStub<RSIConnectionToken>> localStub = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    sptr<RSConnectionTokenProxy> proxy = sptr<RSConnectionTokenProxy>::MakeSptr(localStub->AsObject());
    data.WriteRemoteObject(proxy->AsObject());
    
    uint32_t code = static_cast<uint32_t>(RSIRenderServiceInterfaceCode::CREATE_CONNECTION);
    
    stub_->OnRemoteRequest(code, data, reply, option);
    stub_->OnRemoteRequest(code, data, reply, option);
}
#endif

} // namespace OHOS::Rosen