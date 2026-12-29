/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <memory>
#include <string>
#include <vector>

#include "common/rs_live_direct_def.h"
#include "iconsumer_surface.h"
#include "platform/ohos/transaction/zidl/rs_client_to_service_connection_proxy.h"
#include "screen_manager/screen_types.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
namespace {
class IRemoteObjectMock : public IRemoteObject {
public:
    IRemoteObjectMock() : IRemoteObject { u"IRemoteObjectMock" }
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
} // namespace

class RSClientToServiceConnectionProxyLiveDirectTest : public testing::Test {};

/**
 * @tc.name: EnterLiveDirectModeNonOkStatusReturnsStatus
 * @tc.desc: When the service returns a non-OK status without a producer surface, the status is returned as-is.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionProxyLiveDirectTest, EnterLiveDirectModeNonOkStatusReturnsStatus, TestSize.Level1)
{
    sptr<IRemoteObjectMock> remoteObject = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToServiceConnectionProxy>(remoteObject);
    constexpr int32_t replyStatus = LIVE_DIRECT_ERR_INVALID_ARG;
    EXPECT_CALL(*remoteObject, SendRequest(_, _, _, _))
        .WillRepeatedly([replyStatus](uint32_t, MessageParcel&, MessageParcel& reply, MessageOption&) {
            reply.WriteInt32(replyStatus);
            reply.WriteBool(false); // no producer surface
            return NO_ERROR;
        });
    RSLiveDirectConfig config;
    config.width = 480;
    config.height = 320;
    sptr<Surface> producerSurface;
    int32_t ret = mockProxy->EnterLiveDirectMode(1, config, producerSurface);
    EXPECT_EQ(ret, replyStatus);
    EXPECT_EQ(producerSurface, nullptr);
}

/**
 * @tc.name: EnterLiveDirectModeWithProducerSurface
 * @tc.desc: When reply carries a valid IBufferProducer, EnterLiveDirectMode builds the producer surface and returns
 *           the service status.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionProxyLiveDirectTest, EnterLiveDirectModeWithProducerSurface, TestSize.Level1)
{
    sptr<IRemoteObjectMock> remoteObject = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToServiceConnectionProxy>(remoteObject);
    auto consumerSurface = IConsumerSurface::Create();
    ASSERT_NE(consumerSurface, nullptr);
    sptr<IBufferProducer> producer = consumerSurface->GetProducer();
    ASSERT_NE(producer, nullptr);
    EXPECT_CALL(*remoteObject, SendRequest(_, _, _, _))
        .WillRepeatedly([producer](uint32_t, MessageParcel&, MessageParcel& reply, MessageOption&) {
            reply.WriteInt32(LIVE_DIRECT_ERR_OK);
            reply.WriteBool(true);
            reply.WriteRemoteObject(producer->AsObject());
            return NO_ERROR;
        });
    RSLiveDirectConfig config;
    config.width = 480;
    config.height = 320;
    sptr<Surface> producerSurface;
    int32_t ret = mockProxy->EnterLiveDirectMode(1, config, producerSurface);
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_OK);
    EXPECT_NE(producerSurface, nullptr);
}

/**
 * @tc.name: EnterLiveDirectModeReadStatusFail
 * @tc.desc: When reply is empty, EnterLiveDirectMode returns READ_PARCEL_ERR.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionProxyLiveDirectTest, EnterLiveDirectModeReadStatusFail, TestSize.Level1)
{
    sptr<IRemoteObjectMock> remoteObject = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToServiceConnectionProxy>(remoteObject);
    EXPECT_CALL(*remoteObject, SendRequest(_, _, _, _))
        .WillRepeatedly([](uint32_t, MessageParcel&, MessageParcel&, MessageOption&) {
            return NO_ERROR; // no status written, ReadInt32 fails
        });
    RSLiveDirectConfig config;
    config.width = 480;
    config.height = 320;
    sptr<Surface> producerSurface;
    int32_t ret = mockProxy->EnterLiveDirectMode(1, config, producerSurface);
    EXPECT_EQ(ret, READ_PARCEL_ERR);
    EXPECT_EQ(producerSurface, nullptr);
}

/**
 * @tc.name: ExitLiveDirectModeReadStatusFail
 * @tc.desc: When reply is empty, ExitLiveDirectMode returns READ_PARCEL_ERR.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionProxyLiveDirectTest, ExitLiveDirectModeReadStatusFail, TestSize.Level1)
{
    sptr<IRemoteObjectMock> remoteObject = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToServiceConnectionProxy>(remoteObject);
    EXPECT_CALL(*remoteObject, SendRequest(_, _, _, _))
        .WillRepeatedly([](uint32_t, MessageParcel&, MessageParcel&, MessageOption&) {
            return NO_ERROR; // no status written, ReadInt32 fails
        });
    int32_t ret = mockProxy->ExitLiveDirectMode(1);
    EXPECT_EQ(ret, READ_PARCEL_ERR);
}

/**
 * @tc.name: SetLiveDirectRotationSendRequestError
 * @tc.desc: When SendRequest returns non-NO_ERROR, SetLiveDirectRotation returns RS_CONNECTION_ERROR.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionProxyLiveDirectTest, SetLiveDirectRotationSendRequestError, TestSize.Level1)
{
    sptr<IRemoteObjectMock> remoteObject = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToServiceConnectionProxy>(remoteObject);
    constexpr int32_t sendRequestError = 1;
    EXPECT_CALL(*remoteObject, SendRequest(_, _, _, _))
        .WillRepeatedly([sendRequestError](uint32_t, MessageParcel&, MessageParcel&, MessageOption&) {
            return sendRequestError;
        });
    int32_t ret = mockProxy->SetLiveDirectRotation(1, ScreenRotation::ROTATION_90);
    EXPECT_EQ(ret, RS_CONNECTION_ERROR);
}

/**
 * @tc.name: SetLiveDirectRotationStatusOk
 * @tc.desc: When SendRequest succeeds and reply carries a status, SetLiveDirectRotation returns it.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionProxyLiveDirectTest, SetLiveDirectRotationStatusOk, TestSize.Level1)
{
    sptr<IRemoteObjectMock> remoteObject = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToServiceConnectionProxy>(remoteObject);
    EXPECT_CALL(*remoteObject, SendRequest(_, _, _, _))
        .WillRepeatedly([](uint32_t, MessageParcel&, MessageParcel& reply, MessageOption&) {
            reply.WriteInt32(LIVE_DIRECT_ERR_OK);
            return NO_ERROR;
        });
    int32_t ret = mockProxy->SetLiveDirectRotation(1, ScreenRotation::ROTATION_90);
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_OK);
}

/**
 * @tc.name: SetLiveDirectRotationReadStatusFail
 * @tc.desc: When reply is empty, SetLiveDirectRotation returns READ_PARCEL_ERR.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSClientToServiceConnectionProxyLiveDirectTest, SetLiveDirectRotationReadStatusFail, TestSize.Level1)
{
    sptr<IRemoteObjectMock> remoteObject = new IRemoteObjectMock();
    auto mockProxy = std::make_shared<RSClientToServiceConnectionProxy>(remoteObject);
    EXPECT_CALL(*remoteObject, SendRequest(_, _, _, _))
        .WillRepeatedly([](uint32_t, MessageParcel&, MessageParcel&, MessageOption&) {
            return NO_ERROR;
        });
    int32_t ret = mockProxy->SetLiveDirectRotation(1, ScreenRotation::ROTATION_90);
    EXPECT_EQ(ret, READ_PARCEL_ERR);
}
} // namespace Rosen
} // namespace OHOS
