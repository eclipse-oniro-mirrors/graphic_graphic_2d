/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "parameters.h"
#include "pipeline/render_thread/rs_uni_render_thread.h"
#include "rs_render_process_manager_agent.h"
#include "rs_render_service_agent.h"
#include "screen_manager/public/rs_screen_manager_agent.h"
#include "transaction/zidl/rs_irender_to_service_connection_ipc_interface_code.h"
#include "transaction/zidl/rs_render_to_service_connection_stub.h"
#include "transaction/rs_render_to_service_connection.h"
#include "render_server/transaction/rs_render_connect_parcel_info.h"
#include "iremote_stub.h"

using namespace testing;
using namespace testing::ext;


namespace OHOS::Rosen {
namespace {
RSRenderService renderService;
sptr<RSRenderToServiceConnectionStub> g_connectionStub = nullptr;
constexpr ScreenId TEST_SCREEN_ID = 1;
constexpr ScreenId TEST_SCREEN_ID_2 = 100;
constexpr uint64_t TEST_TIMESTAMP = 1000;
constexpr uint64_t TEST_VSYNC_ID = 100;
}

class RSRenderToServiceConnectionStubTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSRenderToServiceConnectionStubTest::SetUpTestCase()
{
    OHOS::system::SetParameter("bootevent.samgr.ready", "false");
    sptr<RSRenderServiceAgent> rsRenderServiceAgent = sptr<RSRenderServiceAgent>::MakeSptr(renderService);
    sptr<RSRenderProcessManagerAgent> renderProcessManagerAgent =
        sptr<RSRenderProcessManagerAgent>::MakeSptr(renderService.renderProcessManager_);
    auto rsScreenManager = sptr<RSScreenManager>::MakeSptr();
    sptr<RSScreenManagerAgent> screenManagerAgent = sptr<RSScreenManagerAgent>::MakeSptr(rsScreenManager);
    g_connectionStub = sptr<RSRenderToServiceConnection>::MakeSptr(rsRenderServiceAgent,
        renderProcessManagerAgent, screenManagerAgent);
}
void RSRenderToServiceConnectionStubTest::TearDownTestCase() {}
void RSRenderToServiceConnectionStubTest::SetUp() {}
void RSRenderToServiceConnectionStubTest::TearDown() {}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub001
 * @tc.desc: Test NOTIFY_PROCESS_FRAME_RATE returns ERR_INVALID_STATE
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    option.SetFlags(MessageOption::TF_ASYNC);
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_PROCESS_FRAME_RATE);
    int32_t sizes = 0;
    uint64_t timestamp = 1;
    uint64_t vsyncId = 1;
    data.WriteInt32(sizes);
    data.WriteUint64(timestamp);
    data.WriteUint64(vsyncId);
    for (uint64_t i = 0; i < sizes; ++i) {
        data.WriteUint64(i);
    }
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_INVALID_STATE);
    ASSERT_TRUE(g_connectionStub);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub002
 * @tc.desc: Test OnRemoteRequest without interface token
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_RENDER_PROCESS_READY);
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub003
 * @tc.desc: Test OnRemoteRequest with wrong interface token
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub003, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(u"WrongDescriptor");
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_RENDER_PROCESS_READY);
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub004
 * @tc.desc: Test NOTIFY_RENDER_PROCESS_READY without serviceToRenderConnection
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub004, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_RENDER_PROCESS_READY);
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub005
 * @tc.desc: Test NOTIFY_RENDER_PROCESS_READY without connectToRenderConnection
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub005, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_RENDER_PROCESS_READY);
    
    sptr<IRemoteStub<RSIConnectionToken>> stub = new IRemoteStub<RSIConnectionToken>();
    data.WriteRemoteObject(stub->AsObject());
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub006
 * @tc.desc: Test NOTIFY_RENDER_PROCESS_READY success
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub006, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_RENDER_PROCESS_READY);
    
    sptr<IRemoteStub<RSIConnectionToken>> stub1 = new IRemoteStub<RSIConnectionToken>();
    sptr<IRemoteStub<RSIConnectionToken>> stub2 = new IRemoteStub<RSIConnectionToken>();
    data.WriteRemoteObject(stub1->AsObject());
    data.WriteRemoteObject(stub2->AsObject());
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_NONE);
    
    bool replyResult = reply.ReadBool();
    ASSERT_FALSE(replyResult);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub007
 * @tc.desc: Test NOTIFY_RENDER_PROCESS_READY with WriteBool failure
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub007, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_RENDER_PROCESS_READY);
    
    sptr<IRemoteStub<RSIConnectionToken>> stub1 = new IRemoteStub<RSIConnectionToken>();
    sptr<IRemoteStub<RSIConnectionToken>> stub2 = new IRemoteStub<RSIConnectionToken>();
    data.WriteRemoteObject(stub1->AsObject());
    data.WriteRemoteObject(stub2->AsObject());
    
    reply.writable_ = false;
    reply.data_ = nullptr;
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub008
 * @tc.desc: Test SEND_PROCESS_INFO without connectToServiceInfo
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub008, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::SEND_PROCESS_INFO);
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub009
 * @tc.desc: Test SEND_PROCESS_INFO success
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub009, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::SEND_PROCESS_INFO);
    
    sptr<IRemoteObject> composerObj = new IRemoteStub<RSIConnectionToken>();
    sptr<IRemoteObject> vsyncObj = new IRemoteStub<RSIConnectionToken>();
    sptr<ConnectToServiceInfo> connectToServiceInfo = 
        sptr<ConnectToServiceInfo>::MakeSptr(composerObj, vsyncObj);
    data.WriteParcelable(connectToServiceInfo.GetRefPtr());
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_NONE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub010
 * @tc.desc: Test SEND_PROCESS_INFO with WriteParcelable failure
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub010, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::SEND_PROCESS_INFO);
    
    sptr<ConnectToServiceInfo> connectToServiceInfo = sptr<ConnectToServiceInfo>::MakeSptr();
    data.WriteParcelable(connectToServiceInfo.GetRefPtr());
    
    reply.writable_ = false;
    reply.data_ = nullptr;
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub011
 * @tc.desc: Test NOTIFY_SCREEN_SWITCH_FINISHED without screenId
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub011, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_SCREEN_SWITCH_FINISHED);
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub012
 * @tc.desc: Test NOTIFY_SCREEN_SWITCH_FINISHED success
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub012, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_SCREEN_SWITCH_FINISHED);
    data.WriteUint64(TEST_SCREEN_ID);
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_NONE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub013
 * @tc.desc: Test NOTIFY_SCREEN_SWITCH_FINISHED with different screenId
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub013, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_SCREEN_SWITCH_FINISHED);
    data.WriteUint64(TEST_SCREEN_ID_2);
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_NONE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub014
 * @tc.desc: Test default case with unknown code
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub014, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_SCREEN_SWITCH_FINISHED) + 100;
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_NE(result, ERR_NONE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub015
 * @tc.desc: Test default case with invalid code
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub015, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = -1;
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_NE(result, ERR_NONE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub016
 * @tc.desc: Test multiple calls to NOTIFY_RENDER_PROCESS_READY
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub016, TestSize.Level1)
{
    for (int i = 0; i < 3; ++i) {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        
        data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
        uint32_t code = static_cast<uint32_t>(
            RSIRenderToServiceConnectionInterfaceCode::NOTIFY_RENDER_PROCESS_READY);
        
        sptr<IRemoteStub<RSIConnectionToken>> stub1 = new IRemoteStub<RSIConnectionToken>();
        sptr<IRemoteStub<RSIConnectionToken>> stub2 = new IRemoteStub<RSIConnectionToken>();
        data.WriteRemoteObject(stub1->AsObject());
        data.WriteRemoteObject(stub2->AsObject());
        
        int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
        ASSERT_EQ(result, ERR_NONE);
    }
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub017
 * @tc.desc: Test multiple calls to SEND_PROCESS_INFO
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub017, TestSize.Level1)
{
    for (int i = 0; i < 3; ++i) {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        
        data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
        uint32_t code = static_cast<uint32_t>(
            RSIRenderToServiceConnectionInterfaceCode::SEND_PROCESS_INFO);
        
        sptr<ConnectToServiceInfo> connectToServiceInfo = sptr<ConnectToServiceInfo>::MakeSptr();
        data.WriteParcelable(connectToServiceInfo.GetRefPtr());
        
        int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
        ASSERT_EQ(result, ERR_INVALID_STATE);
    }
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub018
 * @tc.desc: Test multiple calls to NOTIFY_SCREEN_SWITCH_FINISHED
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub018, TestSize.Level1)
{
    for (int i = 0; i < 3; ++i) {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        
        data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
        uint32_t code = static_cast<uint32_t>(
            RSIRenderToServiceConnectionInterfaceCode::NOTIFY_SCREEN_SWITCH_FINISHED);
        data.WriteUint64(TEST_SCREEN_ID);
        
        int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
        ASSERT_EQ(result, ERR_NONE);
    }
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub019
 * @tc.desc: Test NOTIFY_SCREEN_SWITCH_FINISHED with zero screenId
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub019, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_SCREEN_SWITCH_FINISHED);
    data.WriteUint64(0);
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_NONE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub020
 * @tc.desc: Test NOTIFY_SCREEN_SWITCH_FINISHED with INVALID_SCREEN_ID
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub020, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_SCREEN_SWITCH_FINISHED);
    data.WriteUint64(INVALID_SCREEN_ID);
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_NONE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub021
 * @tc.desc: Test SEND_PROCESS_INFO with ConnectToServiceInfo having nullptr fields
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub021, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::SEND_PROCESS_INFO);
    
    sptr<IRemoteObject> composerObj = new IRemoteStub<RSIConnectionToken>();
    sptr<IRemoteObject> vsyncObj = new IRemoteStub<RSIConnectionToken>();
    sptr<ConnectToServiceInfo> connectToServiceInfo = sptr<ConnectToServiceInfo>::MakeSptr(composerObj, vsyncObj);
    data.WriteParcelable(connectToServiceInfo.GetRefPtr());
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_NONE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub022
 * @tc.desc: Test all interface codes in sequence
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub022, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_RENDER_PROCESS_READY);
    
    sptr<IRemoteStub<RSIConnectionToken>> stub1 = new IRemoteStub<RSIConnectionToken>();
    sptr<IRemoteStub<RSIConnectionToken>> stub2 = new IRemoteStub<RSIConnectionToken>();
    data.WriteRemoteObject(stub1->AsObject());
    data.WriteRemoteObject(stub2->AsObject());
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_NONE);
    
    MessageParcel data2;
    MessageParcel reply2;
    data2.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code2 = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::SEND_PROCESS_INFO);
    sptr<IRemoteObject> composerObj2 = new IRemoteStub<RSIConnectionToken>();
    sptr<IRemoteObject> vsyncObj2 = new IRemoteStub<RSIConnectionToken>();
    sptr<ConnectToServiceInfo> info = sptr<ConnectToServiceInfo>::MakeSptr(composerObj2, vsyncObj2);
    data2.WriteParcelable(info.GetRefPtr());
    int result2 = g_connectionStub->OnRemoteRequest(code2, data2, reply2, option);
    ASSERT_EQ(result2, ERR_NONE);
    
    MessageParcel data3;
    MessageParcel reply3;
    data3.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code3 = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_SCREEN_SWITCH_FINISHED);
    data3.WriteUint64(TEST_SCREEN_ID);
    int result3 = g_connectionStub->OnRemoteRequest(code3, data3, reply3, option);
    ASSERT_EQ(result3, ERR_NONE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub023
 * @tc.desc: Test NOTIFY_RENDER_PROCESS_READY with nullptr remote objects
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub023, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_RENDER_PROCESS_READY);
    
    data.WriteRemoteObject(nullptr);
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestRSRenderToServiceConnectionStub024
 * @tc.desc: Test NOTIFY_RENDER_PROCESS_READY second remote object nullptr
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestRSRenderToServiceConnectionStub024, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_RENDER_PROCESS_READY);
    
    sptr<IRemoteStub<RSIConnectionToken>> stub = new IRemoteStub<RSIConnectionToken>();
    data.WriteRemoteObject(stub->AsObject());
    data.WriteRemoteObject(nullptr);
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_INVALID_STATE);
}

/**
 * @tc.name: TestNotifyRenderProcessInitFinished001
 * @tc.desc: Test NotifyRenderProcessInitFinished directly with nullptr
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestNotifyRenderProcessInitFinished001, TestSize.Level1)
{
    auto conn = static_cast<RSRenderToServiceConnection*>(g_connectionStub.GetRefPtr());
    ASSERT_NE(conn, nullptr);
    
    bool result = conn->NotifyRenderProcessInitFinished(nullptr, nullptr);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: TestNotifyRenderProcessInitFinished002
 * @tc.desc: Test NotifyRenderProcessInitFinished directly with valid objects
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestNotifyRenderProcessInitFinished002, TestSize.Level1)
{
    auto conn = static_cast<RSRenderToServiceConnection*>(g_connectionStub.GetRefPtr());
    ASSERT_NE(conn, nullptr);
    
    sptr<IRemoteStub<RSIConnectionToken>> stub1 = new IRemoteStub<RSIConnectionToken>();
    sptr<IRemoteStub<RSIConnectionToken>> stub2 = new IRemoteStub<RSIConnectionToken>();
    bool result = conn->NotifyRenderProcessInitFinished(stub1->AsObject(), stub2->AsObject());
    ASSERT_FALSE(result);
}

/**
 * @tc.name: TestSendProcessInfo001
 * @tc.desc: Test SendProcessInfo directly with nullptr
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestSendProcessInfo001, TestSize.Level1)
{
    auto conn = static_cast<RSRenderToServiceConnection*>(g_connectionStub.GetRefPtr());
    ASSERT_NE(conn, nullptr);
    
    auto result = conn->SendProcessInfo(nullptr);
    ASSERT_EQ(result, nullptr);
}

/**
 * @tc.name: TestSendProcessInfo002
 * @tc.desc: Test SendProcessInfo directly with valid info
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestSendProcessInfo002, TestSize.Level1)
{
    auto conn = static_cast<RSRenderToServiceConnection*>(g_connectionStub.GetRefPtr());
    ASSERT_NE(conn, nullptr);
    
    sptr<ConnectToServiceInfo> info = sptr<ConnectToServiceInfo>::MakeSptr();
    auto result = conn->SendProcessInfo(info);
    ASSERT_EQ(result, nullptr);
}

/**
 * @tc.name: TestNotifyRpHgmFrameRate001
 * @tc.desc: Test NotifyRpHgmFrameRate directly
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestNotifyRpHgmFrameRate001, TestSize.Level1)
{
    auto conn = static_cast<RSRenderToServiceConnection*>(g_connectionStub.GetRefPtr());
    ASSERT_NE(conn, nullptr);
    
    uint64_t timestamp = TEST_TIMESTAMP;
    uint64_t vsyncId = TEST_VSYNC_ID;
    sptr<HgmProcessToServiceInfo> info = sptr<HgmProcessToServiceInfo>::MakeSptr();
    auto result = conn->NotifyRpHgmFrameRate(timestamp, vsyncId, info);
    ASSERT_NE(result, nullptr);
}

/**
 * @tc.name: TestNotifyScreenSwitchFinished001
 * @tc.desc: Test NotifyScreenSwitchFinished directly
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestNotifyScreenSwitchFinished001, TestSize.Level1)
{
    auto conn = static_cast<RSRenderToServiceConnection*>(g_connectionStub.GetRefPtr());
    ASSERT_NE(conn, nullptr);
    
    conn->NotifyScreenSwitchFinished(TEST_SCREEN_ID);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: TestNotifyScreenSwitchFinished002
 * @tc.desc: Test NotifyScreenSwitchFinished directly with different screenId
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestNotifyScreenSwitchFinished002, TestSize.Level1)
{
    auto conn = static_cast<RSRenderToServiceConnection*>(g_connectionStub.GetRefPtr());
    ASSERT_NE(conn, nullptr);
    
    conn->NotifyScreenSwitchFinished(0);
    conn->NotifyScreenSwitchFinished(INVALID_SCREEN_ID);
    conn->NotifyScreenSwitchFinished(TEST_SCREEN_ID_2);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: TestStubConstructor001
 * @tc.desc: Test stub constructor
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestStubConstructor001, TestSize.Level1)
{
    sptr<RSRenderServiceAgent> rsRenderServiceAgent = sptr<RSRenderServiceAgent>::MakeSptr(renderService);
    sptr<RSRenderProcessManagerAgent> renderProcessManagerAgent =
        sptr<RSRenderProcessManagerAgent>::MakeSptr(renderService.renderProcessManager_);
    auto rsScreenManager = sptr<RSScreenManager>::MakeSptr();
    sptr<RSScreenManagerAgent> screenManagerAgent = sptr<RSScreenManagerAgent>::MakeSptr(rsScreenManager);
    
    sptr<RSRenderToServiceConnectionStub> stub = sptr<RSRenderToServiceConnection>::MakeSptr(
        rsRenderServiceAgent, renderProcessManagerAgent, screenManagerAgent);
    ASSERT_NE(stub, nullptr);
}

/**
 * @tc.name: TestOnRemoteRequestAsyncFlag001
 * @tc.desc: Test OnRemoteRequest with TF_ASYNC flag
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestOnRemoteRequestAsyncFlag001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    option.SetFlags(MessageOption::TF_ASYNC);
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_SCREEN_SWITCH_FINISHED);
    data.WriteUint64(TEST_SCREEN_ID);
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_NONE);
}

/**
 * @tc.name: TestOnRemoteRequestSyncFlag001
 * @tc.desc: Test OnRemoteRequest with TF_SYNC flag
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, TestOnRemoteRequestSyncFlag001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    option.SetFlags(MessageOption::TF_SYNC);
    
    data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_RENDER_PROCESS_READY);
    
    sptr<IRemoteStub<RSIConnectionToken>> stub1 = new IRemoteStub<RSIConnectionToken>();
    sptr<IRemoteStub<RSIConnectionToken>> stub2 = new IRemoteStub<RSIConnectionToken>();
    data.WriteRemoteObject(stub1->AsObject());
    data.WriteRemoteObject(stub2->AsObject());
    
    int result = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    ASSERT_EQ(result, ERR_NONE);
}

/**
 * @tc.name: NotifyRenderProcessReadyInvalidTokenTest
 * @tc.desc: Test NOTIFY_RENDER_PROCESS_READY with invalid interface token
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, NotifyRenderProcessReadyInvalidTokenTest, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    option.SetFlags(MessageOption::TF_ASYNC);
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_RENDER_PROCESS_READY);
    data.WriteInterfaceToken(u"invalid.token");
    auto ret = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_STATE);
}

/**
 * @tc.name: NotifyRenderProcessReadyNullServiceConnTest
 * @tc.desc: Test NOTIFY_RENDER_PROCESS_READY with null serviceToRenderConnection
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, NotifyRenderProcessReadyNullServiceConnTest, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    option.SetFlags(MessageOption::TF_ASYNC);
    ASSERT_TRUE(data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor()));
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_RENDER_PROCESS_READY);
    data.WriteRemoteObject(nullptr);
    data.WriteRemoteObject(new IRemoteStub<VSyncIConnectionToken>());
    auto ret = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_STATE);
}

/**
 * @tc.name: NotifyRenderProcessReadyNullConnectConnTest
 * @tc.desc: Test NOTIFY_RENDER_PROCESS_READY with null connectToRenderConnection
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, NotifyRenderProcessReadyNullConnectConnTest, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    option.SetFlags(MessageOption::TF_ASYNC);
    ASSERT_TRUE(data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor()));
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_RENDER_PROCESS_READY);
    data.WriteRemoteObject(new IRemoteStub<VSyncIConnectionToken>());
    data.WriteRemoteObject(nullptr);
    auto ret = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_STATE);
}

/**
 * @tc.name: SendProcessInfoNullInfoTest
 * @tc.desc: Test SEND_PROCESS_INFO with null connectToServiceInfo
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, SendProcessInfoNullInfoTest, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    option.SetFlags(MessageOption::TF_ASYNC);
    ASSERT_TRUE(data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor()));
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::SEND_PROCESS_INFO);
    data.WriteParcelable(nullptr);
    auto ret = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_STATE);
}

/**
 * @tc.name: NotifyScreenSwitchFinishedReadFailTest
 * @tc.desc: Test NOTIFY_SCREEN_SWITCH_FINISHED when ReadUint64 fails
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderToServiceConnectionStubTest, NotifyScreenSwitchFinishedReadFailTest, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    option.SetFlags(MessageOption::TF_ASYNC);
    ASSERT_TRUE(data.WriteInterfaceToken(RSIRenderToServiceConnection::GetDescriptor()));
    uint32_t code = static_cast<uint32_t>(
        RSIRenderToServiceConnectionInterfaceCode::NOTIFY_SCREEN_SWITCH_FINISHED);
    auto ret = g_connectionStub->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_STATE);
}
} // namespace OHOS::Rosen