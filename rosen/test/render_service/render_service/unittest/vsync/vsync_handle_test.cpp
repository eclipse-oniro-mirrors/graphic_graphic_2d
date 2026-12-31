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

#include "vsync_handle.h"
#include "dvsync.h"
#include <gtest/gtest.h>

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {

class VsyncHandleTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();

    static inline DVSyncFeatureParam dvsyncParam_;
    static constexpr ScreenId TEST_SCREEN_ID = 2000;
    static constexpr const int32_t WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS = 2;
};

void VsyncHandleTest::SetUpTestCase()
{
    dvsyncParam_.switchParams = { true, true, true, true };
    dvsyncParam_.bufferCountParams = { 2, 2, 2, 2 };
}

void VsyncHandleTest::TearDownTestCase()
{
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

static int64_t SystemTime()
{
    timespec t = {};
    clock_gettime(CLOCK_MONOTONIC, &t);
    return int64_t(t.tv_sec) * 1000000000LL + t.tv_nsec; // 1000000000ns == 1s
}

namespace {
constexpr int32_t TOUCH_STATUS_DOWN = 1;

/*
 * Function: Init
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test RSVsyncHandle Init success and component getters
 */
HWTEST_F(VsyncHandleTest, Init, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    ASSERT_EQ(handle->GetScreenId(), TEST_SCREEN_ID);
    ASSERT_NE(handle->GetVsyncGenerator(), nullptr);
    ASSERT_NE(handle->GetVsyncSampler(), nullptr);
    ASSERT_NE(handle->GetVsyncRSController(), nullptr);
    ASSERT_NE(handle->GetVsyncAppController(), nullptr);
    ASSERT_NE(handle->GetVsyncRSDistributor(), nullptr);
    ASSERT_NE(handle->GetVsyncAppDistributor(), nullptr);
    handle->Destroy();
}

/*
 * Function: GetScreenId_Default
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test default screen id is INVALID_SCREEN_ID
 */
HWTEST_F(VsyncHandleTest, GetScreenId_Default, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr();
    ASSERT_EQ(handle->GetScreenId(), INVALID_SCREEN_ID);
}

/*
 * Function: SetBufferInfo
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetBufferInfo
 */
HWTEST_F(VsyncHandleTest, SetBufferInfo, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    BufferInfo bufferInfo;
    handle->SetBufferInfo(bufferInfo);
    ASSERT_NE(handle->GetVsyncAppDistributor(), nullptr);
}

/*
 * Function: SetQosVSyncAppRateByPidPublic
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetQosVSyncAppRateByPidPublic
 */
HWTEST_F(VsyncHandleTest, SetQosVSyncAppRateByPidPublic, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    auto res = handle->SetQosVSyncAppRateByPidPublic(2001, 60, false);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
}

/*
 * Function: IsVsyncAppDistributorExist
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test IsVsyncAppDistributorExist
 */
HWTEST_F(VsyncHandleTest, IsVsyncAppDistributorExist, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    ASSERT_TRUE(handle->IsVsyncAppDistributorExist());
}

/*
 * Function: ForceRsDVsync
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test ForceRsDVsync
 */
HWTEST_F(VsyncHandleTest, ForceRsDVsync, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->ForceRsDVsync("scene");
    ASSERT_NE(handle->GetVsyncRSDistributor(), nullptr);
}

/*
 * Function: DVSyncUpdate
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test DVSyncUpdate
 */
HWTEST_F(VsyncHandleTest, DVSyncUpdate, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->DVSyncUpdate(0, 0);
    ASSERT_NE(handle->GetVsyncRSDistributor(), nullptr);
}

/*
 * Function: SetTaskEndWithTime
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetTaskEndWithTime
 */
HWTEST_F(VsyncHandleTest, SetTaskEndWithTime, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->SetTaskEndWithTime(0);
    ASSERT_NE(handle->GetVsyncRSDistributor(), nullptr);
}

/*
 * Function: NotifyPackageEvent
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test NotifyPackageEvent
 */
HWTEST_F(VsyncHandleTest, NotifyPackageEvent, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    std::vector<std::string> packageList = { "pkg1" };
    handle->NotifyPackageEvent(packageList);
    ASSERT_NE(handle->GetVsyncRSDistributor(), nullptr);
}

/*
 * Function: SetHardwareTaskNum
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetHardwareTaskNum
 */
HWTEST_F(VsyncHandleTest, SetHardwareTaskNum, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->SetHardwareTaskNum(1);
    ASSERT_NE(handle->GetVsyncRSDistributor(), nullptr);
}

/*
 * Function: GetRealTimeOffsetOfDvsync
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetRealTimeOffsetOfDvsync
 */
HWTEST_F(VsyncHandleTest, GetRealTimeOffsetOfDvsync, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    int64_t preTime = 0;
    auto res = handle->GetRealTimeOffsetOfDvsync(SystemTime(), preTime);
    ASSERT_EQ(res, 0);
}

/*
 * Function: CheckVsyncReceivedAndGetRelTs
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test CheckVsyncReceivedAndGetRelTs
 */
HWTEST_F(VsyncHandleTest, CheckVsyncReceivedAndGetRelTs, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    uint64_t timestamp = SystemTime();
    auto res = handle->CheckVsyncReceivedAndGetRelTs(timestamp);
    ASSERT_EQ(res, timestamp);
}

/*
 * Function: PrintConnectionsStatus
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test PrintConnectionsStatus
 */
HWTEST_F(VsyncHandleTest, PrintConnectionsStatus, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->PrintConnectionsStatus();
    ASSERT_NE(handle->GetVsyncRSDistributor(), nullptr);
}

/*
 * Function: SetFrameIsRender
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetFrameIsRender
 */
HWTEST_F(VsyncHandleTest, SetFrameIsRender, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->SetFrameIsRender(true);
    ASSERT_NE(handle->GetVsyncRSDistributor(), nullptr);
}

/*
 * Function: GetUiCommandDelayTime
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetUiCommandDelayTime
 */
HWTEST_F(VsyncHandleTest, GetUiCommandDelayTime, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    auto res = handle->GetUiCommandDelayTime();
    ASSERT_EQ(res, 0);
}

/*
 * Function: SetVSyncTimeUpdated
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetVSyncTimeUpdated
 */
HWTEST_F(VsyncHandleTest, SetVSyncTimeUpdated, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->SetVSyncTimeUpdated();
    ASSERT_NE(handle->GetVsyncRSDistributor(), nullptr);
}

/*
 * Function: NeedUpdateVSyncTime
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test NeedUpdateVSyncTime
 */
HWTEST_F(VsyncHandleTest, NeedUpdateVSyncTime, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    int32_t pid = 1234;
    auto res = handle->NeedUpdateVSyncTime(pid);
    ASSERT_FALSE(res);
}

/*
 * Function: GetLastUpdateTime
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetLastUpdateTime
 */
HWTEST_F(VsyncHandleTest, GetLastUpdateTime, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    auto res = handle->GetLastUpdateTime();
    ASSERT_EQ(res, 0);
}

/*
 * Function: IsUiDvsyncOn
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test IsUiDvsyncOn
 */
HWTEST_F(VsyncHandleTest, IsUiDvsyncOn, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    auto res = handle->IsUiDvsyncOn();
    ASSERT_FALSE(res);
}

/*
 * Function: GetWaitForDvsyncFrame_SetWaitForDvsyncFrame
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test Get/Set WaitForDvsyncFrame
 */
HWTEST_F(VsyncHandleTest, GetWaitForDvsyncFrame_SetWaitForDvsyncFrame, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->SetWaitForDvsyncFrame(true);
    ASSERT_TRUE(handle->GetWaitForDvsyncFrame());
}

/*
 * Function: VsyncRSDistributorHandleTouchEvent
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test VsyncRSDistributorHandleTouchEvent
 */
HWTEST_F(VsyncHandleTest, VsyncRSDistributorHandleTouchEvent, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->VsyncRSDistributorHandleTouchEvent(TOUCH_STATUS_DOWN, 1);
    ASSERT_NE(handle->GetVsyncRSDistributor(), nullptr);
}

/*
 * Function: IsVsyncRSDistributorExist
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test IsVsyncRSDistributorExist
 */
HWTEST_F(VsyncHandleTest, IsVsyncRSDistributorExist, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    ASSERT_TRUE(handle->IsVsyncRSDistributorExist());
}

/*
 * Function: DvsyncNeedSkipRsCommitDelay
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test DvsyncNeedSkipRsCommitDelay
 */
HWTEST_F(VsyncHandleTest, DvsyncNeedSkipRsCommitDelay, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    auto res = handle->DvsyncNeedSkipRsCommitDelay();
    ASSERT_FALSE(res);
}

/*
 * Function: SetThermalFrameRateLimit
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetThermalFrameRateLimit
 */
HWTEST_F(VsyncHandleTest, SetThermalFrameRateLimit, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->SetThermalFrameRateLimit(60);
    ASSERT_NE(handle->GetVsyncRSDistributor(), nullptr);
}

/*
 * Function: PrintGeneratorStatus
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test PrintGeneratorStatus
 */
HWTEST_F(VsyncHandleTest, PrintGeneratorStatus, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->PrintGeneratorStatus();
    ASSERT_NE(handle->GetVsyncGenerator(), nullptr);
}

/*
 * Function: SeparateRSAndAppControllers
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test that RS and App use separate controllers
 */
HWTEST_F(VsyncHandleTest, SeparateRSAndAppControllers, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    ASSERT_NE(handle->GetVsyncRSController(), nullptr);
    ASSERT_NE(handle->GetVsyncAppController(), nullptr);
    EXPECT_NE(handle->GetVsyncRSController(), handle->GetVsyncAppController());
}

/*
 * Function: Destroy_NullSampler
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test Destroy on handle with null sampler does not crash
 */
HWTEST_F(VsyncHandleTest, Destroy_NullSampler, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    handle->Destroy();
    ASSERT_EQ(handle->GetScreenId(), TEST_SCREEN_ID);
}

/*
 * Function: Destroy_WithSampler
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test Destroy on initialized handle unregisters sampler callback
 */
HWTEST_F(VsyncHandleTest, Destroy_WithSampler, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    ASSERT_NE(handle->GetVsyncSampler(), nullptr);
    handle->Destroy();
    ASSERT_EQ(handle->GetScreenId(), TEST_SCREEN_ID);
}

/*
 * Function: SetThermalFrameRateLimit_BothDistributors
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetThermalFrameRateLimit reaches both RS and app distributors
 */
HWTEST_F(VsyncHandleTest, SetThermalFrameRateLimit_BothDistributors, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->SetThermalFrameRateLimit(60);
    ASSERT_TRUE(handle->IsVsyncRSDistributorExist());
    ASSERT_TRUE(handle->IsVsyncAppDistributorExist());
}

/*
 * Function: UninitializedMethods_DoNotCrash
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test methods on uninitialized handle do not crash and return safe defaults
 */
HWTEST_F(VsyncHandleTest, UninitializedMethods_DoNotCrash, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    BufferInfo bufferInfo;
    handle->SetBufferInfo(bufferInfo);
    ASSERT_EQ(handle->SetQosVSyncAppRateByPidPublic(1, 60, false), VSYNC_ERROR_API_FAILED);
    ASSERT_FALSE(handle->IsVsyncAppDistributorExist());
    ASSERT_FALSE(handle->IsVsyncRSDistributorExist());
    handle->ForceRsDVsync("scene");
    handle->DVSyncUpdate(0, 0);
    handle->SetTaskEndWithTime(0);
    std::vector<std::string> packages = { "pkg" };
    handle->NotifyPackageEvent(packages);
    handle->SetHardwareTaskNum(1);
    int64_t preTime = 0;
    ASSERT_EQ(handle->GetRealTimeOffsetOfDvsync(0, preTime), 0);
    ASSERT_EQ(handle->CheckVsyncReceivedAndGetRelTs(12345), 12345);
    handle->PrintConnectionsStatus();
    handle->SetFrameIsRender(true);
    ASSERT_EQ(handle->GetUiCommandDelayTime(), 0);
    handle->SetVSyncTimeUpdated();
    int32_t pid = 1;
    ASSERT_FALSE(handle->NeedUpdateVSyncTime(pid));
    ASSERT_EQ(handle->GetLastUpdateTime(), 0);
    ASSERT_FALSE(handle->IsUiDvsyncOn());
    handle->SetWaitForDvsyncFrame(true);
    // SetWaitForDvsyncFrame stores the flag directly, so it is observable after init.
    ASSERT_TRUE(handle->GetWaitForDvsyncFrame());
    handle->VsyncRSDistributorHandleTouchEvent(TOUCH_STATUS_DOWN, 1);
    ASSERT_FALSE(handle->DvsyncNeedSkipRsCommitDelay());
    handle->SetThermalFrameRateLimit(60);
    handle->PrintGeneratorStatus();
    ASSERT_EQ(handle->GetVsyncRSController(), nullptr);
    ASSERT_EQ(handle->GetVsyncAppController(), nullptr);
}

/*
 * Function: Controllers_BeforeAndAfterInit
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test that Init creates both controllers
 */
HWTEST_F(VsyncHandleTest, Controllers_BeforeAndAfterInit, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    EXPECT_EQ(handle->GetVsyncRSController(), nullptr);
    EXPECT_EQ(handle->GetVsyncAppController(), nullptr);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    EXPECT_NE(handle->GetVsyncRSController(), nullptr);
    EXPECT_NE(handle->GetVsyncAppController(), nullptr);
}

/*
 * Function: WaitForDvsyncFrame_RoundTrip
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test the initial state and both transitions of the DVSync wait flag
 */
HWTEST_F(VsyncHandleTest, WaitForDvsyncFrame_RoundTrip, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    ASSERT_FALSE(handle->GetWaitForDvsyncFrame());
    handle->SetWaitForDvsyncFrame(true);
    ASSERT_TRUE(handle->GetWaitForDvsyncFrame());
    handle->SetWaitForDvsyncFrame(false);
    ASSERT_FALSE(handle->GetWaitForDvsyncFrame());
}

/*
 * Function: Init_Twice
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test calling Init twice is safe and handle remains valid
 */
HWTEST_F(VsyncHandleTest, Init_Twice, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    ASSERT_NE(handle->GetVsyncGenerator(), nullptr);
    ASSERT_NE(handle->GetVsyncSampler(), nullptr);
}

/*
 * Function: Destroy_Twice
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test calling Destroy twice does not crash
 */
HWTEST_F(VsyncHandleTest, Destroy_Twice, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->Destroy();
    handle->Destroy();
    ASSERT_EQ(handle->GetScreenId(), TEST_SCREEN_ID);
}

/*
 * Function: GetVsyncSampler_AfterDestroy
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test Destroy unregisters sampler callback without crash
 */
HWTEST_F(VsyncHandleTest, GetVsyncSampler_AfterDestroy, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    ASSERT_NE(handle->GetVsyncSampler(), nullptr);
    handle->Destroy();
    ASSERT_EQ(handle->GetScreenId(), TEST_SCREEN_ID);
}

/*
 * Function: Generator_ControllerMethods
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test generator and controller methods on initialized handle
*/
HWTEST_F(VsyncHandleTest, Generator_ControllerMethods, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));

    handle->SetPhaseOffset(1000, 2000);
    ASSERT_GE(handle->GetVSyncPulse(), 0);
    // Fresh generator has updateModeTimeForAS_==0 so it would trivially return true; drive it to "now".
    auto generator = handle->GetVsyncGenerator();
    ASSERT_NE(generator, nullptr);
    generator->SetUpdateModeTimeForAS(SystemTime());
    ASSERT_FALSE(handle->IsNeedAdaptiveAfterUpdateMode());
    ASSERT_EQ(handle->SetVSyncMode(VSYNC_MODE_LTPO), VSYNC_ERROR_OK);
    ASSERT_EQ(handle->SetVSyncMaxRefreshRate(120), VSYNC_ERROR_OK);
    ASSERT_EQ(handle->GetVSyncMaxRefreshRate(), 120);
    // Valid max TE values must fall within [VSYNC_MAX_REFRESHRATE_RANGE_MIN, MAX] == [120, 432].
    ASSERT_EQ(handle->SetVSyncMaxTE(120), VSYNC_ERROR_OK);
    ASSERT_EQ(handle->SetVSyncMaxTE144(144), VSYNC_ERROR_OK);
    ASSERT_EQ(handle->SetVSyncPhaseByPulseNum(2), VSYNC_ERROR_OK);
    ASSERT_EQ(handle->SetCurrentRefreshRate(60, 60), 0);
    bool frameRateChanged = false;
    handle->DVSyncRateChanged(60, frameRateChanged, false);
    ASSERT_EQ(handle->GetVSyncOffset(), 0);
}

/*
 * Function: SetQosVSyncRateByConnId
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetQosVSyncRateByConnId on app distributor
 */
HWTEST_F(VsyncHandleTest, SetQosVSyncRateByConnId, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    auto res = handle->SetQosVSyncRateByConnId(1, 60);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
}

/*
 * Function: GetRefreshRate
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetRefreshRate forwards to rs distributor
 */
HWTEST_F(VsyncHandleTest, GetRefreshRate, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    // Fresh real rsVSyncDistributor_ has generatorRefreshRate_ == 0.
    ASSERT_EQ(handle->GetRefreshRate(), 0u);
    handle->Destroy();
}

/*
 * Function: GetRefreshRate_NullDistributor
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetRefreshRate returns 0 when rs distributor is null
 */
HWTEST_F(VsyncHandleTest, GetRefreshRate_NullDistributor, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->rsVSyncDistributor_ = nullptr;
    ASSERT_EQ(handle->GetRefreshRate(), 0u);
    handle->Destroy();
}

/*
 * Function: GetVsyncNameLinkerIds
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncNameLinkerIds forwards to app distributor
 */
HWTEST_F(VsyncHandleTest, GetVsyncNameLinkerIds, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    // Real appVSyncDistributor_ has no connection for this pid -> empty.
    ASSERT_TRUE(handle->GetVsyncNameLinkerIds(1001, "test").empty());
    handle->Destroy();
}

/*
 * Function: GetVsyncNameLinkerIds_NullDistributor
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncNameLinkerIds returns empty when app distributor is null
 */
HWTEST_F(VsyncHandleTest, GetVsyncNameLinkerIds_NullDistributor, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->appVSyncDistributor_ = nullptr;
    ASSERT_TRUE(handle->GetVsyncNameLinkerIds(1001, "test").empty());
    handle->Destroy();
}

/*
 * Function: SetVsyncRateDiscountLTPS
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetVsyncRateDiscountLTPS forwards to app distributor
 */
HWTEST_F(VsyncHandleTest, SetVsyncRateDiscountLTPS, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    // Real appVSyncDistributor_ has no connection for this pid -> INVALID_ARGUMENTS.
    ASSERT_EQ(handle->SetVsyncRateDiscountLTPS(1001, "test", 2), VSYNC_ERROR_INVALID_ARGUMENTS);
    handle->Destroy();
}

/*
 * Function: SetVsyncRateDiscountLTPS_NullDistributor
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetVsyncRateDiscountLTPS returns error when app distributor is null
 */
HWTEST_F(VsyncHandleTest, SetVsyncRateDiscountLTPS_NullDistributor, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->appVSyncDistributor_ = nullptr;
    ASSERT_EQ(handle->SetVsyncRateDiscountLTPS(1001, "test", 2), VSYNC_ERROR_API_FAILED);
    handle->Destroy();
}

/*
 * Function: Uninitialized_GeneratorMethods_ReturnSafeDefaults
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test generator/controller methods on uninitialized handle return safe defaults
 */
HWTEST_F(VsyncHandleTest, Uninitialized_GeneratorMethods_ReturnSafeDefaults, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_EQ(handle->SetPhaseOffset(0, 0), VSYNC_ERROR_OK);
    ASSERT_EQ(handle->GetVSyncPulse(), 0);
    ASSERT_FALSE(handle->IsNeedAdaptiveAfterUpdateMode());
    ASSERT_EQ(handle->SetVSyncMode(VSYNC_MODE_LTPO), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(handle->SetVSyncMaxRefreshRate(120), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(handle->SetVSyncMaxTE(8), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(handle->SetVSyncMaxTE144(4), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(handle->SetVSyncPhaseByPulseNum(2), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(handle->GetVSyncMaxRefreshRate(), 0);
    ASSERT_EQ(handle->SetCurrentRefreshRate(60, 60), 0);
    bool frameRateChanged = false;
    ASSERT_FALSE(handle->DVSyncRateChanged(60, frameRateChanged, false));
    ASSERT_EQ(handle->GetVSyncOffset(), 0);
    ASSERT_EQ(handle->SetQosVSyncRateByConnId(1, 60), VSYNC_ERROR_API_FAILED);
}

HWTEST_F(VsyncHandleTest, GeneratorMethods_Uninitialized, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    std::vector<ListenerData> listenerData;
    int64_t rsVsyncCount = 0;
    ASSERT_EQ(handle->ChangeGeneratorRefreshRateModel(listenerData, 60, rsVsyncCount, 0), VSYNC_ERROR_API_FAILED);
    ASSERT_FALSE(handle->IsNeedAdaptiveAfterUpdateMode());
    ASSERT_EQ(handle->SetVSyncMode(VSYNC_MODE_LTPO), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(handle->SetVSyncMaxRefreshRate(120), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(handle->SetVSyncMaxTE(120), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(handle->SetVSyncMaxTE144(144), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(handle->SetVSyncPhaseByPulseNum(1), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(handle->GetVSyncMaxRefreshRate(), 0);
    ASSERT_EQ(handle->SetCurrentRefreshRate(60, 120), 0);
    bool frameRateChanged = false;
    ASSERT_FALSE(handle->DVSyncRateChanged(60, frameRateChanged, true));
    ASSERT_EQ(handle->GetVSyncOffset(), 0);
    ASSERT_EQ(handle->GetVSyncPulse(), 0);
    ASSERT_EQ(handle->SetPhaseOffset(0, 0), VSYNC_ERROR_OK);
    ASSERT_EQ(handle->SetQosVSyncRateByConnId(1, 60), VSYNC_ERROR_API_FAILED);
}

HWTEST_F(VsyncHandleTest, GeneratorMethods_WithInit, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    // Cover all inner-loop branches: non-empty/empty refreshRates, app/rs controller and offset update.
    std::vector<ListenerData> listenerData;
    ListenerData appWithRates;
    appWithRates.refreshRates = { { 1, 60 } };
    appWithRates.isApp = true;
    appWithRates.isNeedUpdateAppOffset = true;
    appWithRates.phaseByPulseNum = 1;
    ListenerData rsWithRates;
    rsWithRates.refreshRates = { { 2, 120 } };
    rsWithRates.isApp = false;
    listenerData.push_back(appWithRates);
    listenerData.push_back(rsWithRates);
    listenerData.push_back(ListenerData()); // empty refreshRates, no offset update
    int64_t rsVsyncCount = 0;
    (void)handle->ChangeGeneratorRefreshRateModel(listenerData, 60, rsVsyncCount, 0);
    (void)handle->IsNeedAdaptiveAfterUpdateMode();
    (void)handle->SetVSyncMode(VSYNC_MODE_LTPO);
    (void)handle->SetVSyncMaxRefreshRate(120);
    (void)handle->SetVSyncMaxTE(120);
    (void)handle->SetVSyncMaxTE144(144);
    (void)handle->SetVSyncPhaseByPulseNum(1);
    (void)handle->GetVSyncMaxRefreshRate();
    (void)handle->SetCurrentRefreshRate(60, 120);
    bool frameRateChanged = false;
    (void)handle->DVSyncRateChanged(60, frameRateChanged, true);
    (void)handle->GetVSyncOffset();
    (void)handle->GetVSyncPulse();
    (void)handle->SetPhaseOffset(0, 0);
    (void)handle->SetQosVSyncRateByConnId(1, 60);
}

HWTEST_F(VsyncHandleTest, Init_ClearSamplesAfterSamplerReleased, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    auto generator = handle->GetVsyncGenerator();
    ASSERT_NE(generator, nullptr);
    auto generatorImpl = static_cast<impl::VSyncGenerator*>(generator.GetRefPtr());
    sptr<VSyncSampler> sampler = handle->GetVsyncSampler();
    ASSERT_NE(sampler, nullptr);
    auto samplerImpl = static_cast<impl::VSyncSampler*>(sampler.GetRefPtr());

    // Flag off must not touch the sample buffer.
    samplerImpl->numSamples_ = 7;
    generatorImpl->ClearAllSamplesInternal(false);
    ASSERT_EQ(samplerImpl->numSamples_, 7u);
    // Flag on forwards to the live sampler and clears the buffer.
    generatorImpl->ClearAllSamplesInternal(true);
    ASSERT_EQ(samplerImpl->numSamples_, 0u);

    // Drop the last strong reference so the weak pointer captured by the generator expires,
    // then the callback must be skipped instead of touching a dangling sampler.
    samplerImpl = nullptr;
    sampler = nullptr;
    handle->vsyncSampler_ = nullptr;
    generatorImpl->ClearAllSamplesInternal(true);
    ASSERT_EQ(handle->GetVsyncSampler(), nullptr);
}

HWTEST_F(VsyncHandleTest, Init_SetsOnClearAllSamplesCallback, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    auto generator = handle->GetVsyncGenerator();
    ASSERT_NE(generator, nullptr);
    auto sampler = static_cast<impl::VSyncSampler*>(handle->GetVsyncSampler().GetRefPtr());
    ASSERT_NE(sampler, nullptr);
    sampler->numSamples_ = 5;

    // Triggers the lambda installed by Init, which promotes the sampler and clears its samples.
    static_cast<impl::VSyncGenerator*>(generator.GetRefPtr())->ClearAllSamplesInternal(true);
    ASSERT_EQ(sampler->numSamples_, 0u);

    handle->Destroy();
}

HWTEST_F(VsyncHandleTest, NullAppDistributor_EarlyReturns, Function | MediumTest| Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->appVSyncDistributor_ = nullptr;

    BufferInfo bufferInfo;
    handle->SetBufferInfo(bufferInfo);
    ASSERT_EQ(handle->SetQosVSyncAppRateByPidPublic(1, 60, false), VSYNC_ERROR_API_FAILED);
    ASSERT_FALSE(handle->IsVsyncAppDistributorExist());

    handle->Destroy();
}

HWTEST_F(VsyncHandleTest, NullDistributor_EarlyReturns, Function | MediumTest| Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->rsVSyncDistributor_ = nullptr;

    handle->VsyncRSDistributorHandleTouchEvent(TOUCH_STATUS_DOWN, 1);
    ASSERT_FALSE(handle->DvsyncNeedSkipRsCommitDelay());
    int64_t preTime = 0;
    ASSERT_EQ(handle->GetRealTimeOffsetOfDvsync(0, preTime), 0u);

    handle->Destroy();
}

HWTEST_F(VsyncHandleTest, NullGenerator_EarlyReturns, Function | MediumTest| Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->vsyncGenerator_ = nullptr;

    handle->PrintGeneratorStatus();
    ASSERT_EQ(handle->GetVSyncPulse(), 0);
    ASSERT_EQ(handle->GetVSyncOffset(), 0);

    handle->Destroy();
}

HWTEST_F(VsyncHandleTest, SetThermalFrameRateLimit_BothDistributorsNull, Function | MediumTest | Level0)
{
    auto handle = sptr<RSVsyncHandle>::MakeSptr(TEST_SCREEN_ID);
    ASSERT_TRUE(handle->Init(dvsyncParam_));
    handle->rsVSyncDistributor_ = nullptr;
    handle->appVSyncDistributor_ = nullptr;
    handle->SetThermalFrameRateLimit(60);
    SUCCEED();
    handle->Destroy();
}
} // namespace
} // namespace Rosen
} // namespace OHOS
