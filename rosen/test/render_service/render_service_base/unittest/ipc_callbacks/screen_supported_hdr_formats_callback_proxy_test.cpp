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
#include "ipc_callbacks/screen_supported_hdr_formats_callback_proxy.h"
#include "mock_iremote_object.h"
#include "screen_manager/screen_types.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {

class RSScreenSupportedHdrFormatsCallbackProxyTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSScreenSupportedHdrFormatsCallbackProxyTest::SetUpTestCase() {}
void RSScreenSupportedHdrFormatsCallbackProxyTest::TearDownTestCase() {}
void RSScreenSupportedHdrFormatsCallbackProxyTest::SetUp() {}
void RSScreenSupportedHdrFormatsCallbackProxyTest::TearDown() {}

/**
 * @tc.name: OnScreenSupportedHDRFormatsUpdate001
 * @tc.desc: Verify the OnScreenSupportedHDRFormatsUpdate
 * @tc.type:FUNC
 */
HWTEST_F(RSScreenSupportedHdrFormatsCallbackProxyTest, OnScreenSupportedHDRFormatsUpdate001, TestSize.Level1)
{
    sptr<MockIRemoteObject> remoteMocker = new MockIRemoteObject();
    ASSERT_TRUE(remoteMocker != nullptr);
    auto screenSupportedHdrFormatsCallbackProxy =
        std::make_shared<RSScreenSupportedHdrFormatsCallbackProxy>(remoteMocker);
    ASSERT_TRUE(screenSupportedHdrFormatsCallbackProxy != nullptr);

    std::vector<ScreenHDRFormat> hdrFormats = {ScreenHDRFormat::VIDEO_HDR10};
    screenSupportedHdrFormatsCallbackProxy->OnScreenSupportedHDRFormatsUpdate(INVALID_SCREEN_ID, hdrFormats);
    ASSERT_EQ(remoteMocker->receivedCode_, static_cast<uint32_t>(
        RSIScreenSupportedHdrFormatsCallbackInterfaceCode::ON_SCREEN_SUPPORTED_HDR_FORMATS_UPDATE));
}

/**
 * @tc.name: OnScreenSupportedHDRFormatsUpdate002
 * @tc.desc: Verify the OnScreenSupportedHDRFormatsUpdate with multiple formats
 * @tc.type:FUNC
 */
HWTEST_F(RSScreenSupportedHdrFormatsCallbackProxyTest, OnScreenSupportedHDRFormatsUpdate002, TestSize.Level1)
{
    sptr<MockIRemoteObject> remoteMocker = new MockIRemoteObject();
    ASSERT_TRUE(remoteMocker != nullptr);
    auto screenSupportedHdrFormatsCallbackProxy =
        std::make_shared<RSScreenSupportedHdrFormatsCallbackProxy>(remoteMocker);
    ASSERT_TRUE(screenSupportedHdrFormatsCallbackProxy != nullptr);

    std::vector<ScreenHDRFormat> hdrFormats = {ScreenHDRFormat::VIDEO_HDR10, ScreenHDRFormat::VIDEO_HDR_VIVID,
                                               ScreenHDRFormat::VIDEO_HLG, ScreenHDRFormat::VIDEO_AIHDR};
    screenSupportedHdrFormatsCallbackProxy->OnScreenSupportedHDRFormatsUpdate(INVALID_SCREEN_ID, hdrFormats);
    ASSERT_EQ(remoteMocker->receivedCode_, static_cast<uint32_t>(
        RSIScreenSupportedHdrFormatsCallbackInterfaceCode::ON_SCREEN_SUPPORTED_HDR_FORMATS_UPDATE));
}

/**
 * @tc.name: OnScreenSupportedHDRFormatsUpdate003
 * @tc.desc: Verify the OnScreenSupportedHDRFormatsUpdate with empty formats
 * @tc.type:FUNC
 */
HWTEST_F(RSScreenSupportedHdrFormatsCallbackProxyTest, OnScreenSupportedHDRFormatsUpdate003, TestSize.Level1)
{
    sptr<MockIRemoteObject> remoteMocker = new MockIRemoteObject();
    ASSERT_TRUE(remoteMocker != nullptr);
    auto screenSupportedHdrFormatsCallbackProxy =
        std::make_shared<RSScreenSupportedHdrFormatsCallbackProxy>(remoteMocker);
    ASSERT_TRUE(screenSupportedHdrFormatsCallbackProxy != nullptr);

    std::vector<ScreenHDRFormat> hdrFormats;
    screenSupportedHdrFormatsCallbackProxy->OnScreenSupportedHDRFormatsUpdate(INVALID_SCREEN_ID, hdrFormats);
    ASSERT_EQ(remoteMocker->receivedCode_, static_cast<uint32_t>(
        RSIScreenSupportedHdrFormatsCallbackInterfaceCode::ON_SCREEN_SUPPORTED_HDR_FORMATS_UPDATE));
}

/**
 * @tc.name: OnScreenSupportedHDRFormatsUpdate004
 * @tc.desc: Verify the OnScreenSupportedHDRFormatsUpdate with valid screen id
 * @tc.type:FUNC
 */
HWTEST_F(RSScreenSupportedHdrFormatsCallbackProxyTest, OnScreenSupportedHDRFormatsUpdate004, TestSize.Level1)
{
    sptr<MockIRemoteObject> remoteMocker = new MockIRemoteObject();
    ASSERT_TRUE(remoteMocker != nullptr);
    auto screenSupportedHdrFormatsCallbackProxy =
        std::make_shared<RSScreenSupportedHdrFormatsCallbackProxy>(remoteMocker);
    ASSERT_TRUE(screenSupportedHdrFormatsCallbackProxy != nullptr);

    std::vector<ScreenHDRFormat> hdrFormats = {ScreenHDRFormat::VIDEO_HDR10};
    screenSupportedHdrFormatsCallbackProxy->OnScreenSupportedHDRFormatsUpdate(100, hdrFormats);
    ASSERT_EQ(remoteMocker->receivedCode_, static_cast<uint32_t>(
        RSIScreenSupportedHdrFormatsCallbackInterfaceCode::ON_SCREEN_SUPPORTED_HDR_FORMATS_UPDATE));
}

/**
 * @tc.name: OnScreenSupportedHDRFormatsUpdate005
 * @tc.desc: Verify the OnScreenSupportedHDRFormatsUpdate with error case
 * @tc.type:FUNC
 */
HWTEST_F(RSScreenSupportedHdrFormatsCallbackProxyTest, OnScreenSupportedHDRFormatsUpdate005, TestSize.Level1)
{
    sptr<MockIRemoteObject> remoteMocker = new MockIRemoteObject();
    ASSERT_TRUE(remoteMocker != nullptr);
    remoteMocker->sendRequestResult_ = -1;
    auto screenSupportedHdrFormatsCallbackProxy =
        std::make_shared<RSScreenSupportedHdrFormatsCallbackProxy>(remoteMocker);
    ASSERT_TRUE(screenSupportedHdrFormatsCallbackProxy != nullptr);

    std::vector<ScreenHDRFormat> hdrFormats = {ScreenHDRFormat::VIDEO_HDR10};
    screenSupportedHdrFormatsCallbackProxy->OnScreenSupportedHDRFormatsUpdate(INVALID_SCREEN_ID, hdrFormats);
    ASSERT_EQ(remoteMocker->receivedCode_, static_cast<uint32_t>(
        RSIScreenSupportedHdrFormatsCallbackInterfaceCode::ON_SCREEN_SUPPORTED_HDR_FORMATS_UPDATE));
}

/**
 * @tc.name: OnScreenSupportedHDRFormatsUpdate006
 * @tc.desc: Verify the OnScreenSupportedHDRFormatsUpdate with null remote
 * @tc.type:FUNC
 */
HWTEST_F(RSScreenSupportedHdrFormatsCallbackProxyTest, OnScreenSupportedHDRFormatsUpdate006, TestSize.Level1)
{
    auto screenSupportedHdrFormatsCallbackProxy = std::make_shared<RSScreenSupportedHdrFormatsCallbackProxy>(nullptr);
    ASSERT_TRUE(screenSupportedHdrFormatsCallbackProxy != nullptr);

    std::vector<ScreenHDRFormat> hdrFormats = {ScreenHDRFormat::VIDEO_HDR10};
    screenSupportedHdrFormatsCallbackProxy->OnScreenSupportedHDRFormatsUpdate(INVALID_SCREEN_ID, hdrFormats);
}

}  // namespace Rosen
}  // namespace OHOS
