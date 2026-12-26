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

#include "gtest/gtest.h"
#include "gmock/gmock.h"

#include <if_system_ability_manager.h>
#include <iremote_stub.h>
#include <iservice_registry.h>
#include <mutex>
#include <refbase.h>
#include <system_ability_definition.h>
#include <unistd.h>

#include "rs_render_pipeline.h"
#include "transaction/zidl/rs_render_to_service_connection_proxy.h"
#include "transaction/zidl/rs_irender_to_service_connection_ipc_interface_code.h"
#include "render_server/transaction/rs_render_connect_parcel_info.h"
#include "feature/hyper_graphic_manager/hgm_info_parcel.h"
#include "parameters.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
constexpr ScreenId TEST_SCREEN_ID = 1;
constexpr uint64_t TEST_TIMESTAMP = 1000;
constexpr uint64_t TEST_VSYNC_ID = 100;
}

class IRemoteObjectMock : public IRemoteObject {
public:
    IRemoteObjectMock() : IRemoteObject {u"IRemoteObjectMock"} {}

    ~IRemoteObjectMock() {}

    int32_t GetObjectRefCount() { return 0; }

    bool AddDeathRecipient(const sptr<DeathRecipient> &recipient) { return true; }

    bool RemoveDeathRecipient(const sptr<DeathRecipient> &recipient) { return true; }

    int Dump(int fd, const std::vector<std::u16string> &args) { return 0; }

    MOCK_METHOD4(SendRequest, int32_t(uint32_t, MessageParcel&, MessageParcel&, MessageOption&));
};

class RSRenderToServiceConnectionProxyTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static inline sptr<RSRenderToServiceConnectionProxy> proxy_ = nullptr;
    static inline sptr<IRemoteObjectMock> remoteMock_ = nullptr;
};

void RSRenderToServiceConnectionProxyTest::SetUpTestCase()
{
    OHOS::system::SetParameter("bootevent.samgr.ready", "false");
    remoteMock_ = sptr<IRemoteObjectMock>::MakeSptr();
    proxy_ = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(remoteMock_);
}

void RSRenderToServiceConnectionProxyTest::TearDownTestCase()
{
    proxy_ = nullptr;
    remoteMock_ = nullptr;
}

void RSRenderToServiceConnectionProxyTest::SetUp() {}
void RSRenderToServiceConnectionProxyTest::TearDown() {}

/**
 * @tc.name: NotifyRenderProcessInitFinished001
 * @tc.desc: Test NotifyRenderProcessInitFinished with SendRequest success and result true
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyRenderProcessInitFinished001, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Invoke(
            [](uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) {
                reply.WriteBool(true);
                return NO_ERROR;
            }
        ));
    
    sptr<IRemoteObject> serviceToRender = sptr<IRemoteObjectMock>::MakeSptr();
    sptr<IRemoteObject> connectToRender = sptr<IRemoteObjectMock>::MakeSptr();
    
    bool result = proxy->NotifyRenderProcessInitFinished(serviceToRender, connectToRender);
    ASSERT_TRUE(result);
}

/**
 * @tc.name: NotifyRenderProcessInitFinished002
 * @tc.desc: Test NotifyRenderProcessInitFinished with SendRequest success and result false
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyRenderProcessInitFinished002, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Invoke(
            [](uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) {
                reply.WriteBool(false);
                return NO_ERROR;
            }
        ));
    
    sptr<IRemoteObject> serviceToRender = sptr<IRemoteObjectMock>::MakeSptr();
    sptr<IRemoteObject> connectToRender = sptr<IRemoteObjectMock>::MakeSptr();
    
    bool result = proxy->NotifyRenderProcessInitFinished(serviceToRender, connectToRender);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: NotifyRenderProcessInitFinished003
 * @tc.desc: Test NotifyRenderProcessInitFinished with SendRequest failure
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyRenderProcessInitFinished003, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Return(ERR_INVALID_STATE));
    
    sptr<IRemoteObject> serviceToRender = sptr<IRemoteObjectMock>::MakeSptr();
    sptr<IRemoteObject> connectToRender = sptr<IRemoteObjectMock>::MakeSptr();
    
    bool result = proxy->NotifyRenderProcessInitFinished(serviceToRender, connectToRender);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: NotifyRenderProcessInitFinished004
 * @tc.desc: Test NotifyRenderProcessInitFinished with ReadBool failure
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyRenderProcessInitFinished004, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Invoke(
            [](uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) {
                return NO_ERROR;
            }
        ));
    
    sptr<IRemoteObject> serviceToRender = sptr<IRemoteObjectMock>::MakeSptr();
    sptr<IRemoteObject> connectToRender = sptr<IRemoteObjectMock>::MakeSptr();
    
    bool result = proxy->NotifyRenderProcessInitFinished(serviceToRender, connectToRender);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: NotifyRenderProcessInitFinished005
 * @tc.desc: Test NotifyRenderProcessInitFinished with nullptr serviceToRenderConnection
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyRenderProcessInitFinished005, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Return(NO_ERROR));
    
    sptr<IRemoteObject> serviceToRender = nullptr;
    sptr<IRemoteObject> connectToRender = sptr<IRemoteObjectMock>::MakeSptr();
    
    bool result = proxy->NotifyRenderProcessInitFinished(serviceToRender, connectToRender);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: NotifyRenderProcessInitFinished006
 * @tc.desc: Test NotifyRenderProcessInitFinished with nullptr connectToRenderConnection
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyRenderProcessInitFinished006, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Return(NO_ERROR));
    
    sptr<IRemoteObject> serviceToRender = sptr<IRemoteObjectMock>::MakeSptr();
    sptr<IRemoteObject> connectToRender = nullptr;
    
    bool result = proxy->NotifyRenderProcessInitFinished(serviceToRender, connectToRender);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: SendProcessInfo002
 * @tc.desc: Test SendProcessInfo with SendRequest failure
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, SendProcessInfo002, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Return(ERR_INVALID_STATE));
    
    sptr<ConnectToServiceInfo> connectToServiceInfo = sptr<ConnectToServiceInfo>::MakeSptr();
    
    auto result = proxy->SendProcessInfo(connectToServiceInfo);
    ASSERT_EQ(result, nullptr);
}

/**
 * @tc.name: SendProcessInfo003
 * @tc.desc: Test SendProcessInfo with nullptr connectToServiceInfo
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, SendProcessInfo003, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Return(NO_ERROR));
    
    sptr<ConnectToServiceInfo> connectToServiceInfo = nullptr;
    
    auto result = proxy->SendProcessInfo(connectToServiceInfo);
    ASSERT_EQ(result, nullptr);
}

/**
 * @tc.name: SendProcessInfo004
 * @tc.desc: Test SendProcessInfo with ReadParcelable returning nullptr
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, SendProcessInfo004, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Invoke(
            [](uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) {
                return NO_ERROR;
            }
        ));
    
    sptr<ConnectToServiceInfo> connectToServiceInfo = sptr<ConnectToServiceInfo>::MakeSptr();
    
    auto result = proxy->SendProcessInfo(connectToServiceInfo);
    ASSERT_EQ(result, nullptr);
}

/**
 * @tc.name: NotifyRpHgmFrameRateTest
 * @tc.desc: Test NotifyRpHgmFrameRate always returns nullptr
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyRpHgmFrameRateTest, TestSize.Level1)
{
    uint64_t timestamp = TEST_TIMESTAMP;
    uint64_t vsyncId = TEST_VSYNC_ID;
    sptr<HgmProcessToServiceInfo> processToServiceInfo = sptr<HgmProcessToServiceInfo>::MakeSptr();
    
    auto result = proxy_->NotifyRpHgmFrameRate(timestamp, vsyncId, processToServiceInfo);
    ASSERT_EQ(result, nullptr);
}

/**
 * @tc.name: NotifyRpHgmFrameRateTest002
 * @tc.desc: Test NotifyRpHgmFrameRate with nullptr processToServiceInfo
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyRpHgmFrameRateTest002, TestSize.Level1)
{
    uint64_t timestamp = TEST_TIMESTAMP;
    uint64_t vsyncId = TEST_VSYNC_ID;
    sptr<HgmProcessToServiceInfo> processToServiceInfo = nullptr;
    
    auto result = proxy_->NotifyRpHgmFrameRate(timestamp, vsyncId, processToServiceInfo);
    ASSERT_EQ(result, nullptr);
}

/**
 * @tc.name: NotifyScreenSwitchFinished001
 * @tc.desc: Test NotifyScreenSwitchFinished with success
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyScreenSwitchFinished001, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Return(NO_ERROR));
    
    proxy->NotifyScreenSwitchFinished(TEST_SCREEN_ID);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: NotifyScreenSwitchFinished002
 * @tc.desc: Test NotifyScreenSwitchFinished with SendRequest failure
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyScreenSwitchFinished002, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Return(ERR_INVALID_STATE));
    
    proxy->NotifyScreenSwitchFinished(TEST_SCREEN_ID);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: NotifyScreenSwitchFinished003
 * @tc.desc: Test NotifyScreenSwitchFinished with different screenId values
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyScreenSwitchFinished003, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Return(NO_ERROR));
    
    proxy->NotifyScreenSwitchFinished(0);
    proxy->NotifyScreenSwitchFinished(INVALID_SCREEN_ID);
    proxy->NotifyScreenSwitchFinished(10000);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: NotifyScreenSwitchFinished004
 * @tc.desc: Test NotifyScreenSwitchFinished verifies async flag is set
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyScreenSwitchFinished004, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Invoke(
            [](uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) -> int32_t {
                EXPECT_EQ(option.GetFlags(), MessageOption::TF_ASYNC);
                return NO_ERROR;
            }
        ));
    
    proxy->NotifyScreenSwitchFinished(TEST_SCREEN_ID);
}

/**
 * @tc.name: NotifyRenderProcessInitFinishedAsyncTest
 * @tc.desc: Test NotifyRenderProcessInitFinished verifies sync flag is set
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyRenderProcessInitFinishedAsyncTest, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Invoke(
            [](uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) -> int32_t {
                EXPECT_EQ(option.GetFlags(), MessageOption::TF_SYNC);
                reply.WriteBool(true);
                return NO_ERROR;
            }
        ));
    
    sptr<IRemoteObject> serviceToRender = sptr<IRemoteObjectMock>::MakeSptr();
    sptr<IRemoteObject> connectToRender = sptr<IRemoteObjectMock>::MakeSptr();
    
    proxy->NotifyRenderProcessInitFinished(serviceToRender, connectToRender);
}

/**
 * @tc.name: SendProcessInfoAsyncTest
 * @tc.desc: Test SendProcessInfo verifies sync flag is set
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, SendProcessInfoAsyncTest, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Invoke(
            [](uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) -> int32_t {
                EXPECT_EQ(option.GetFlags(), MessageOption::TF_SYNC);
                sptr<ReplyToRenderInfo> info = sptr<ReplyToRenderInfo>::MakeSptr();
                reply.WriteParcelable(info.GetRefPtr());
                return NO_ERROR;
            }
        ));
    
    sptr<ConnectToServiceInfo> connectToServiceInfo = sptr<ConnectToServiceInfo>::MakeSptr();
    
    proxy->SendProcessInfo(connectToServiceInfo);
}

/**
 * @tc.name: ConstructorTest
 * @tc.desc: Test RSRenderToServiceConnectionProxy constructor
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, ConstructorTest, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    ASSERT_NE(proxy, nullptr);
}

/**
 * @tc.name: ConstructorTest002
 * @tc.desc: Test RSRenderToServiceConnectionProxy constructor with nullptr
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, ConstructorTest002, TestSize.Level1)
{
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(nullptr);
    ASSERT_NE(proxy, nullptr);
}

/**
 * @tc.name: NotifyRenderProcessInitFinishedCodeTest
 * @tc.desc: Test NotifyRenderProcessInitFinished verifies correct code is used
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyRenderProcessInitFinishedCodeTest, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Invoke(
            [](uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) -> int32_t {
                uint32_t expectedCode =
                    static_cast<uint32_t>(RSIRenderToServiceConnectionInterfaceCode::NOTIFY_RENDER_PROCESS_READY);
                EXPECT_EQ(code, expectedCode);
                reply.WriteBool(true);
                return NO_ERROR;
            }
        ));
    
    sptr<IRemoteObject> serviceToRender = sptr<IRemoteObjectMock>::MakeSptr();
    sptr<IRemoteObject> connectToRender = sptr<IRemoteObjectMock>::MakeSptr();
    
    proxy->NotifyRenderProcessInitFinished(serviceToRender, connectToRender);
}

/**
 * @tc.name: SendProcessInfoCodeTest
 * @tc.desc: Test SendProcessInfo verifies correct code is used
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, SendProcessInfoCodeTest, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Invoke(
            [](uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) -> int32_t {
                uint32_t expectedCode =
                    static_cast<uint32_t>(RSIRenderToServiceConnectionInterfaceCode::SEND_PROCESS_INFO);
                EXPECT_EQ(code, expectedCode);
                sptr<ReplyToRenderInfo> info = sptr<ReplyToRenderInfo>::MakeSptr();
                reply.WriteParcelable(info.GetRefPtr());
                return NO_ERROR;
            }
        ));
    
    sptr<ConnectToServiceInfo> connectToServiceInfo = sptr<ConnectToServiceInfo>::MakeSptr();
    
    proxy->SendProcessInfo(connectToServiceInfo);
}

/**
 * @tc.name: NotifyScreenSwitchFinishedCodeTest
 * @tc.desc: Test NotifyScreenSwitchFinished verifies correct code is used
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyScreenSwitchFinishedCodeTest, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Invoke(
            [](uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) -> int32_t {
                uint32_t expectedCode =
                    static_cast<uint32_t>(RSIRenderToServiceConnectionInterfaceCode::NOTIFY_SCREEN_SWITCH_FINISHED);
                EXPECT_EQ(code, expectedCode);
                return NO_ERROR;
            }
        ));
    
    proxy->NotifyScreenSwitchFinished(TEST_SCREEN_ID);
}

/**
 * @tc.name: NotifyRenderProcessInitFinishedWithVariousErrors
 * @tc.desc: Test NotifyRenderProcessInitFinished with various SendRequest errors
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyRenderProcessInitFinishedWithVariousErrors, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Return(ERR_NULL_OBJECT));
    
    sptr<IRemoteObject> serviceToRender = sptr<IRemoteObjectMock>::MakeSptr();
    sptr<IRemoteObject> connectToRender = sptr<IRemoteObjectMock>::MakeSptr();
    
    bool result = proxy->NotifyRenderProcessInitFinished(serviceToRender, connectToRender);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: NotifyRenderProcessInitFinishedWithIPCError
 * @tc.desc: Test NotifyRenderProcessInitFinished with IPC error
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyRenderProcessInitFinishedWithIPCError, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Return(IPC_STUB_UNKNOW_TRANS_ERR));
    
    sptr<IRemoteObject> serviceToRender = sptr<IRemoteObjectMock>::MakeSptr();
    sptr<IRemoteObject> connectToRender = sptr<IRemoteObjectMock>::MakeSptr();
    
    bool result = proxy->NotifyRenderProcessInitFinished(serviceToRender, connectToRender);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: SendProcessInfoWithVariousErrors
 * @tc.desc: Test SendProcessInfo with various SendRequest errors
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, SendProcessInfoWithVariousErrors, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Return(ERR_NULL_OBJECT));
    
    sptr<ConnectToServiceInfo> connectToServiceInfo = sptr<ConnectToServiceInfo>::MakeSptr();
    
    auto result = proxy->SendProcessInfo(connectToServiceInfo);
    ASSERT_EQ(result, nullptr);
}

/**
 * @tc.name: SendProcessInfoWithIPCError
 * @tc.desc: Test SendProcessInfo with IPC error
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, SendProcessInfoWithIPCError, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Return(IPC_STUB_UNKNOW_TRANS_ERR));
    
    sptr<ConnectToServiceInfo> connectToServiceInfo = sptr<ConnectToServiceInfo>::MakeSptr();
    
    auto result = proxy->SendProcessInfo(connectToServiceInfo);
    ASSERT_EQ(result, nullptr);
}

/**
 * @tc.name: NotifyScreenSwitchFinishedWithVariousErrors
 * @tc.desc: Test NotifyScreenSwitchFinished with various SendRequest errors
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyScreenSwitchFinishedWithVariousErrors, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Return(ERR_NULL_OBJECT));
    
    proxy->NotifyScreenSwitchFinished(TEST_SCREEN_ID);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: NotifyScreenSwitchFinishedWithIPCError
 * @tc.desc: Test NotifyScreenSwitchFinished with IPC error
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyScreenSwitchFinishedWithIPCError, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Return(IPC_STUB_UNKNOW_TRANS_ERR));
    
    proxy->NotifyScreenSwitchFinished(TEST_SCREEN_ID);
    ASSERT_TRUE(true);
}

/**
 * @tc.name: NotifyRenderProcessInitFinishedMultipleCalls
 * @tc.desc: Test NotifyRenderProcessInitFinished multiple calls
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyRenderProcessInitFinishedMultipleCalls, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Invoke(
            [](uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) {
                reply.WriteBool(true);
                return NO_ERROR;
            }
        ));
    
    sptr<IRemoteObject> serviceToRender = sptr<IRemoteObjectMock>::MakeSptr();
    sptr<IRemoteObject> connectToRender = sptr<IRemoteObjectMock>::MakeSptr();
    
    for (int i = 0; i < 5; ++i) {
        bool result = proxy->NotifyRenderProcessInitFinished(serviceToRender, connectToRender);
        ASSERT_TRUE(result);
    }
}

/**
 * @tc.name: NotifyScreenSwitchFinishedMultipleCalls
 * @tc.desc: Test NotifyScreenSwitchFinished multiple calls
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, NotifyScreenSwitchFinishedMultipleCalls, TestSize.Level1)
{
    sptr<IRemoteObjectMock> mockRemote = sptr<IRemoteObjectMock>::MakeSptr();
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(mockRemote);
    
    EXPECT_CALL(*mockRemote, SendRequest(_, _, _, _))
        .WillRepeatedly(testing::Return(NO_ERROR));
    
    for (int i = 0; i < 5; ++i) {
        proxy->NotifyScreenSwitchFinished(TEST_SCREEN_ID);
    }
    ASSERT_TRUE(true);
}

/**
 * @tc.name: SendQuest001
 * @tc.desc: Test SendRequest with nullptr Remote, all public methods handle it gracefully
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionProxyTest, SendQuest001, TestSize.Level1)
{
    auto proxy = sptr<RSRenderToServiceConnectionProxy>::MakeSptr(nullptr);

    sptr<IRemoteObject> serviceToRender = sptr<IRemoteObjectMock>::MakeSptr();
    sptr<IRemoteObject> connectToRender = sptr<IRemoteObjectMock>::MakeSptr();
    bool result = proxy->NotifyRenderProcessInitFinished(serviceToRender, connectToRender);
    ASSERT_FALSE(result);

    sptr<ConnectToServiceInfo> connectToServiceInfo = sptr<ConnectToServiceInfo>::MakeSptr();
    auto processInfoResult = proxy->SendProcessInfo(connectToServiceInfo);
    ASSERT_EQ(processInfoResult, nullptr);

    proxy->NotifyScreenSwitchFinished(TEST_SCREEN_ID);
}

} // namespace OHOS::Rosen