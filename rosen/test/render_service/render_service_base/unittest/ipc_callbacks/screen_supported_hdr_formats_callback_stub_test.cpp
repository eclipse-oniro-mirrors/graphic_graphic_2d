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

#include "gtest/gtest.h"

#include "ipc_callbacks/screen_supported_hdr_formats_callback_ipc_interface_code.h"
#include "ipc_callbacks/screen_supported_hdr_formats_callback_stub.h"
#include "screen_manager/screen_types.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RSScreenSupportedHDRFormatsCallbackStubMock : public RSScreenSupportedHDRFormatsCallbackStub {
public:
    RSScreenSupportedHDRFormatsCallbackStubMock() = default;
    virtual ~RSScreenSupportedHDRFormatsCallbackStubMock() = default;

    bool callbackCalled = false;
    ScreenId receivedScreenId = INVALID_SCREEN_ID;
    std::vector<ScreenHDRFormat> receivedHdrFormats;

    void OnScreenSupportedHDRFormatsUpdate(ScreenId id, std::vector<ScreenHDRFormat>& hdrFormats) override
    {
        callbackCalled = true;
        receivedScreenId = id;
        receivedHdrFormats = hdrFormats;
    }
};

class RSScreenSupportedHDRFormatsCallbackStubTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSScreenSupportedHDRFormatsCallbackStubTest::SetUpTestCase() {}
void RSScreenSupportedHDRFormatsCallbackStubTest::TearDownTestCase() {}
void RSScreenSupportedHDRFormatsCallbackStubTest::SetUp() {}
void RSScreenSupportedHDRFormatsCallbackStubTest::TearDown() {}

/**
 * @tc.name: OnRemoteRequest001
 * @tc.desc: Verify function OnRemoteRequest with valid data
 * @tc.type:FUNC
 */
HWTEST_F(RSScreenSupportedHDRFormatsCallbackStubTest, OnRemoteRequest001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    auto rsScreenSupportedHDRFormatsCallbackStub = std::make_shared<RSScreenSupportedHDRFormatsCallbackStubMock>();
    ASSERT_NE(rsScreenSupportedHDRFormatsCallbackStub, nullptr);

    auto code = static_cast<uint32_t>(
        RSIScreenSupportedHdrFormatsCallbackInterfaceCode::ON_SCREEN_SUPPORTED_HDR_FORMATS_UPDATE);
    data.WriteInterfaceToken(RSIScreenSupportedHdrFormatsCallback::GetDescriptor());
    data.WriteUint64(100);
    std::vector<uint32_t> hdrFormats = {static_cast<uint32_t>(ScreenHDRFormat::VIDEO_HDR10)};
    data.WriteUInt32Vector(hdrFormats);

    int res = rsScreenSupportedHDRFormatsCallbackStub->OnRemoteRequest(code, data, reply, option);
    EXPECT_TRUE(res == ERR_NONE);
    EXPECT_TRUE(rsScreenSupportedHDRFormatsCallbackStub->callbackCalled);
    EXPECT_EQ(rsScreenSupportedHDRFormatsCallbackStub->receivedScreenId, 100);
    EXPECT_EQ(rsScreenSupportedHDRFormatsCallbackStub->receivedHdrFormats.size(), 1);
    EXPECT_EQ(rsScreenSupportedHDRFormatsCallbackStub->receivedHdrFormats[0], ScreenHDRFormat::VIDEO_HDR10);
}

/**
 * @tc.name: OnRemoteRequest002
 * @tc.desc: Verify function OnRemoteRequest with invalid token
 * @tc.type:FUNC
 */
HWTEST_F(RSScreenSupportedHDRFormatsCallbackStubTest, OnRemoteRequest002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    auto rsScreenSupportedHDRFormatsCallbackStub = std::make_shared<RSScreenSupportedHDRFormatsCallbackStubMock>();
    ASSERT_NE(rsScreenSupportedHDRFormatsCallbackStub, nullptr);

    auto code = static_cast<uint32_t>(
        RSIScreenSupportedHdrFormatsCallbackInterfaceCode::ON_SCREEN_SUPPORTED_HDR_FORMATS_UPDATE);
    data.WriteInterfaceToken(u"invalid.token");

    int res = rsScreenSupportedHDRFormatsCallbackStub->OnRemoteRequest(code, data, reply, option);
    EXPECT_TRUE(res == ERR_INVALID_STATE);
}

/**
 * @tc.name: OnRemoteRequest003
 * @tc.desc: Verify function OnRemoteRequest with missing token
 * @tc.type:FUNC
 */
HWTEST_F(RSScreenSupportedHDRFormatsCallbackStubTest, OnRemoteRequest003, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    auto rsScreenSupportedHDRFormatsCallbackStub = std::make_shared<RSScreenSupportedHDRFormatsCallbackStubMock>();
    ASSERT_NE(rsScreenSupportedHDRFormatsCallbackStub, nullptr);

    auto code = static_cast<uint32_t>(
        RSIScreenSupportedHdrFormatsCallbackInterfaceCode::ON_SCREEN_SUPPORTED_HDR_FORMATS_UPDATE);

    int res = rsScreenSupportedHDRFormatsCallbackStub->OnRemoteRequest(code, data, reply, option);
    EXPECT_TRUE(res == ERR_INVALID_STATE);
}

/**
 * @tc.name: OnRemoteRequest004
 * @tc.desc: Verify function OnRemoteRequest with invalid code
 * @tc.type:FUNC
 */
HWTEST_F(RSScreenSupportedHDRFormatsCallbackStubTest, OnRemoteRequest004, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    auto rsScreenSupportedHDRFormatsCallbackStub = std::make_shared<RSScreenSupportedHDRFormatsCallbackStubMock>();
    ASSERT_NE(rsScreenSupportedHDRFormatsCallbackStub, nullptr);

    uint32_t code = std::numeric_limits<uint32_t>::max();
    data.WriteInterfaceToken(RSIScreenSupportedHdrFormatsCallback::GetDescriptor());

    int res = rsScreenSupportedHDRFormatsCallbackStub->OnRemoteRequest(code, data, reply, option);
    EXPECT_TRUE(res != ERR_NONE);
}

/**
 * @tc.name: OnRemoteRequest005
 * @tc.desc: Verify function OnRemoteRequest with missing screen id
 * @tc.type:FUNC
 */
HWTEST_F(RSScreenSupportedHDRFormatsCallbackStubTest, OnRemoteRequest005, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    auto rsScreenSupportedHDRFormatsCallbackStub = std::make_shared<RSScreenSupportedHDRFormatsCallbackStubMock>();
    ASSERT_NE(rsScreenSupportedHDRFormatsCallbackStub, nullptr);

    auto code = static_cast<uint32_t>(
        RSIScreenSupportedHdrFormatsCallbackInterfaceCode::ON_SCREEN_SUPPORTED_HDR_FORMATS_UPDATE);
    data.WriteInterfaceToken(RSIScreenSupportedHdrFormatsCallback::GetDescriptor());

    int res = rsScreenSupportedHDRFormatsCallbackStub->OnRemoteRequest(code, data, reply, option);
    EXPECT_TRUE(res == ERR_INVALID_DATA);
}

/**
 * @tc.name: OnRemoteRequest006
 * @tc.desc: Verify function OnRemoteRequest with missing hdr formats
 * @tc.type:FUNC
 */
HWTEST_F(RSScreenSupportedHDRFormatsCallbackStubTest, OnRemoteRequest006, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    auto rsScreenSupportedHDRFormatsCallbackStub = std::make_shared<RSScreenSupportedHDRFormatsCallbackStubMock>();
    ASSERT_NE(rsScreenSupportedHDRFormatsCallbackStub, nullptr);

    auto code = static_cast<uint32_t>(
        RSIScreenSupportedHdrFormatsCallbackInterfaceCode::ON_SCREEN_SUPPORTED_HDR_FORMATS_UPDATE);
    data.WriteInterfaceToken(RSIScreenSupportedHdrFormatsCallback::GetDescriptor());
    data.WriteUint64(100);

    int res = rsScreenSupportedHDRFormatsCallbackStub->OnRemoteRequest(code, data, reply, option);
    EXPECT_FALSE(res == ERR_INVALID_DATA);
}

/**
 * @tc.name: OnRemoteRequest007
 * @tc.desc: Verify function OnRemoteRequest with multiple hdr formats
 * @tc.type:FUNC
 */
HWTEST_F(RSScreenSupportedHDRFormatsCallbackStubTest, OnRemoteRequest007, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    auto rsScreenSupportedHDRFormatsCallbackStub = std::make_shared<RSScreenSupportedHDRFormatsCallbackStubMock>();
    ASSERT_NE(rsScreenSupportedHDRFormatsCallbackStub, nullptr);

    auto code = static_cast<uint32_t>(
        RSIScreenSupportedHdrFormatsCallbackInterfaceCode::ON_SCREEN_SUPPORTED_HDR_FORMATS_UPDATE);
    data.WriteInterfaceToken(RSIScreenSupportedHdrFormatsCallback::GetDescriptor());
    data.WriteUint64(100);
    std::vector<uint32_t> hdrFormats = {
        static_cast<uint32_t>(ScreenHDRFormat::VIDEO_HDR10), static_cast<uint32_t>(ScreenHDRFormat::VIDEO_HLG),
        static_cast<uint32_t>(ScreenHDRFormat::VIDEO_HDR_VIVID), static_cast<uint32_t>(ScreenHDRFormat::VIDEO_AIHDR)};
    data.WriteUInt32Vector(hdrFormats);

    int res = rsScreenSupportedHDRFormatsCallbackStub->OnRemoteRequest(code, data, reply, option);
    EXPECT_TRUE(res == ERR_NONE);
    EXPECT_TRUE(rsScreenSupportedHDRFormatsCallbackStub->callbackCalled);
    EXPECT_EQ(rsScreenSupportedHDRFormatsCallbackStub->receivedScreenId, 100);
    EXPECT_EQ(rsScreenSupportedHDRFormatsCallbackStub->receivedHdrFormats.size(), 4);
}

/**
 * @tc.name: OnRemoteRequest008
 * @tc.desc: Verify function OnRemoteRequest with empty hdr formats
 * @tc.type:FUNC
 */
HWTEST_F(RSScreenSupportedHDRFormatsCallbackStubTest, OnRemoteRequest008, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    auto rsScreenSupportedHDRFormatsCallbackStub = std::make_shared<RSScreenSupportedHDRFormatsCallbackStubMock>();
    ASSERT_NE(rsScreenSupportedHDRFormatsCallbackStub, nullptr);

    auto code = static_cast<uint32_t>(
        RSIScreenSupportedHdrFormatsCallbackInterfaceCode::ON_SCREEN_SUPPORTED_HDR_FORMATS_UPDATE);
    data.WriteInterfaceToken(RSIScreenSupportedHdrFormatsCallback::GetDescriptor());
    data.WriteUint64(100);
    std::vector<uint32_t> hdrFormats;
    data.WriteUInt32Vector(hdrFormats);

    int res = rsScreenSupportedHDRFormatsCallbackStub->OnRemoteRequest(code, data, reply, option);
    EXPECT_TRUE(res == ERR_NONE);
    EXPECT_TRUE(rsScreenSupportedHDRFormatsCallbackStub->callbackCalled);
    EXPECT_EQ(rsScreenSupportedHDRFormatsCallbackStub->receivedScreenId, 100);
    EXPECT_EQ(rsScreenSupportedHDRFormatsCallbackStub->receivedHdrFormats.size(), 0);
}

/**
 * @tc.name: OnRemoteRequest009
 * @tc.desc: Verify function OnRemoteRequest with invalid screen id read
 * @tc.type:FUNC
 */
HWTEST_F(RSScreenSupportedHDRFormatsCallbackStubTest, OnRemoteRequest009, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    auto rsScreenSupportedHDRFormatsCallbackStub = std::make_shared<RSScreenSupportedHDRFormatsCallbackStubMock>();
    ASSERT_NE(rsScreenSupportedHDRFormatsCallbackStub, nullptr);

    auto code = static_cast<uint32_t>(
        RSIScreenSupportedHdrFormatsCallbackInterfaceCode::ON_SCREEN_SUPPORTED_HDR_FORMATS_UPDATE);
    data.WriteInterfaceToken(RSIScreenSupportedHdrFormatsCallback::GetDescriptor());
    data.WriteUint32(100);  // Write wrong type

    int res = rsScreenSupportedHDRFormatsCallbackStub->OnRemoteRequest(code, data, reply, option);
    EXPECT_TRUE(res == ERR_INVALID_DATA);
}

/**
 * @tc.name: OnRemoteRequest010
 * @tc.desc: Verify function OnRemoteRequest with invalid hdr formats read
 * @tc.type:FUNC
 */
HWTEST_F(RSScreenSupportedHDRFormatsCallbackStubTest, OnRemoteRequest010, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    auto rsScreenSupportedHDRFormatsCallbackStub = std::make_shared<RSScreenSupportedHDRFormatsCallbackStubMock>();
    ASSERT_NE(rsScreenSupportedHDRFormatsCallbackStub, nullptr);

    auto code = static_cast<uint32_t>(
        RSIScreenSupportedHdrFormatsCallbackInterfaceCode::ON_SCREEN_SUPPORTED_HDR_FORMATS_UPDATE);
    data.WriteInterfaceToken(RSIScreenSupportedHdrFormatsCallback::GetDescriptor());
    data.WriteUint64(100);
    data.WriteUint32(100);  // Write wrong type instead of vector

    int res = rsScreenSupportedHDRFormatsCallbackStub->OnRemoteRequest(code, data, reply, option);
    EXPECT_TRUE(res == ERR_INVALID_DATA);
}

}  // namespace OHOS::Rosen
