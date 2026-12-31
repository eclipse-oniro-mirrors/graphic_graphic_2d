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

#include "multi_vsync_manager.h"
#include "multi_vsync_manager_agent.h"
#include "vsync_iconnection_token.h"
#include <gtest/gtest.h>

using namespace testing;
using namespace testing::ext;

constexpr int32_t TOUCH_STATUS_DOWN = 1;
constexpr int32_t TOUCH_STATUS_UP = 0;

namespace OHOS {
namespace Rosen {

class MultiVsyncManagerAgentTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();

    static inline sptr<RSMultiVsyncManager> vsyncManager_;
    static inline sptr<RSMultiVsyncManagerAgent> vsyncManagerAgent_;
    static inline sptr<RSScreenManager> screenManager_;
    static constexpr ScreenId TEST_SCREEN_ID = 1000;
    static constexpr const int32_t WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS = 2;
};

void MultiVsyncManagerAgentTest::SetUpTestCase()
{
    screenManager_ = sptr<RSScreenManager>::MakeSptr();
    vsyncManager_ = sptr<RSMultiVsyncManager>::MakeSptr();
    if (!vsyncManager_->init(screenManager_)) {
        RS_LOGE("multi vsync manager agent case::%{public}s: vsync init failed", __func__);
    }
    vsyncManager_->OnScreenConnected(TEST_SCREEN_ID, nullptr);
    vsyncManagerAgent_ = static_cast<RSMultiVsyncManagerAgent*>(vsyncManager_->GetVsyncManagerAgent().GetRefPtr());
}

void MultiVsyncManagerAgentTest::TearDownTestCase()
{
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
    vsyncManagerAgent_ = nullptr;
    vsyncManager_ = nullptr;
    screenManager_ = nullptr;
}

static int64_t SystemTime()
{
    timespec t = {};
    clock_gettime(CLOCK_MONOTONIC, &t);
    return int64_t(t.tv_sec) * 1000000000LL + t.tv_nsec; // 1000000000ns == 1s
}

namespace {
/*
 * Function: Initialize_Uninitialize
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test agent lifecycle
 */
HWTEST_F(MultiVsyncManagerAgentTest, Initialize_Uninitialize, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    agent->Initialize(vsyncManager_);
    ASSERT_NE(agent->GetVsyncAppDistributor(), nullptr);
    agent->Uninitialize();
    ASSERT_EQ(agent->GetVsyncAppDistributor(), nullptr);
}

/*
 * Function: CreateAppVsyncConnection
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test CreateAppVsyncConnection overloads
 */
HWTEST_F(MultiVsyncManagerAgentTest, CreateAppVsyncConnection, Function | MediumTest | Level0)
{
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn1 = vsyncManagerAgent_->CreateAppVsyncConnection("test1", token, 1, 10);
    ASSERT_NE(conn1, nullptr);

    VSyncConnParam param;
    param.id = 2;
    param.windowNodeId = 20;
    param.screenId = TEST_SCREEN_ID;
    auto conn2 = vsyncManagerAgent_->CreateAppVsyncConnection("test2", token, param);
    ASSERT_NE(conn2, nullptr);
}

/*
 * Function: CreateAppVsyncConnection_Uninitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test CreateAppVsyncConnection returns null when uninitialized
 */
HWTEST_F(MultiVsyncManagerAgentTest, CreateAppVsyncConnection_Uninitialized, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = agent->CreateAppVsyncConnection("test", token, 1, 10);
    ASSERT_EQ(conn, nullptr);
}

/*
 * Function: AddAppVsyncConnection
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test AddAppVsyncConnection overloads
 */
HWTEST_F(MultiVsyncManagerAgentTest, AddAppVsyncConnection, Function | MediumTest | Level0)
{
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = vsyncManagerAgent_->CreateAppVsyncConnection("test_add", token, 3, 30);
    ASSERT_NE(conn, nullptr);
    auto res = vsyncManagerAgent_->AddAppVsyncConnection(conn, 30);
    ASSERT_EQ(res, VSYNC_ERROR_OK);

    VSyncConnParam param;
    param.id = 4;
    param.windowNodeId = 40;
    param.screenId = TEST_SCREEN_ID;
    auto conn2 = vsyncManagerAgent_->CreateAppVsyncConnection("test_add2", token, param);
    res = vsyncManagerAgent_->AddAppVsyncConnection(conn2, param);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
}

/*
 * Function: AddAppVsyncConnection_Uninitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test AddAppVsyncConnection returns API_FAILED when uninitialized
 */
HWTEST_F(MultiVsyncManagerAgentTest, AddAppVsyncConnection_Uninitialized, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = sptr<VSyncConnection>::MakeSptr(nullptr, "test", token->AsObject());
    auto res = agent->AddAppVsyncConnection(conn, 0);
    ASSERT_EQ(res, VSYNC_ERROR_API_FAILED);
}

/*
 * Function: GetVsyncAppDistributor
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncAppDistributor default and specific screen
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetVsyncAppDistributor, Function | MediumTest | Level0)
{
    auto distributor = vsyncManagerAgent_->GetVsyncAppDistributor();
    ASSERT_NE(distributor, nullptr);
    auto screenDistributor = vsyncManagerAgent_->GetVsyncAppDistributor(TEST_SCREEN_ID);
    ASSERT_NE(screenDistributor, nullptr);
}

/*
 * Function: MigrateAppVsyncConnection
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test MigrateAppVsyncConnection
 */
HWTEST_F(MultiVsyncManagerAgentTest, MigrateAppVsyncConnection, Function | MediumTest | Level0)
{
    constexpr ScreenId dstScreenId = 1001;
    vsyncManager_->OnScreenConnected(dstScreenId, nullptr);
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = vsyncManagerAgent_->CreateAppVsyncConnection("test_migrate", token, 5, 50);
    ASSERT_NE(conn, nullptr);
    auto res = vsyncManagerAgent_->AddAppVsyncConnection(conn, 50);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
    res = vsyncManagerAgent_->MigrateAppVsyncConnection(conn, dstScreenId);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
}

/*
 * Function: SetBufferInfo
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetBufferInfo default and specific screen
 */
HWTEST_F(MultiVsyncManagerAgentTest, SetBufferInfo, Function | MediumTest | Level0)
{
    BufferInfo bufferInfo;
    vsyncManagerAgent_->SetBufferInfo(bufferInfo);
    vsyncManagerAgent_->SetBufferInfo(bufferInfo, TEST_SCREEN_ID);
    ASSERT_NE(vsyncManagerAgent_, nullptr);
}

/*
 * Function: SetQosVSyncAppRateByPidPublic
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetQosVSyncAppRateByPidPublic
 */
HWTEST_F(MultiVsyncManagerAgentTest, SetQosVSyncAppRateByPidPublic, Function | MediumTest | Level0)
{
    auto res = vsyncManagerAgent_->SetQosVSyncAppRateByPidPublic(1001, 60, false);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
    res = vsyncManagerAgent_->SetQosVSyncAppRateByPidPublic(1001, 60, false, TEST_SCREEN_ID);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
}

/*
 * Function: IsVsyncAppDistributorExist
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test IsVsyncAppDistributorExist
 */
HWTEST_F(MultiVsyncManagerAgentTest, IsVsyncAppDistributorExist, Function | MediumTest | Level0)
{
    auto res = vsyncManagerAgent_->IsVsyncAppDistributorExist();
    ASSERT_TRUE(res);
    res = vsyncManagerAgent_->IsVsyncAppDistributorExist(TEST_SCREEN_ID);
    ASSERT_TRUE(res);
}

/*
 * Function: GetSurfaceNodeLinkerIds
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetSurfaceNodeLinkerIds
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetSurfaceNodeLinkerIds, Function | MediumTest | Level0)
{
    auto res = vsyncManagerAgent_->GetSurfaceNodeLinkerIds(99999);
    ASSERT_TRUE(res.empty());
}

/*
 * Function: GetRefreshRate
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetRefreshRate default and specific screen
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetRefreshRate, Function | MediumTest | Level0)
{
    // Handle non-null -> real rsVSyncDistributor_ with generatorRefreshRate_ == 0.
    ASSERT_EQ(vsyncManagerAgent_->GetRefreshRate(), 0u);
    ASSERT_EQ(vsyncManagerAgent_->GetRefreshRate(TEST_SCREEN_ID), 0u);
}

/*
 * Function: GetRefreshRate_Uninitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetRefreshRate returns 0 when manager is uninitialized
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetRefreshRate_Uninitialized, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    ASSERT_EQ(agent->GetRefreshRate(), 0u);
}

/*
 * Function: GetVsyncNameLinkerIds
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncNameLinkerIds default and specific screen
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetVsyncNameLinkerIds, Function | MediumTest | Level0)
{
    auto res = vsyncManagerAgent_->GetVsyncNameLinkerIds(1001, "test");
    ASSERT_TRUE(res.empty());
    res = vsyncManagerAgent_->GetVsyncNameLinkerIds(1001, "test", TEST_SCREEN_ID);
    ASSERT_TRUE(res.empty());
}

/*
 * Function: GetVsyncNameLinkerIds_Uninitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncNameLinkerIds returns empty when manager is uninitialized
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetVsyncNameLinkerIds_Uninitialized, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    ASSERT_TRUE(agent->GetVsyncNameLinkerIds(1001, "test").empty());
}

/*
 * Function: GetVsyncNameLinkerIds_NullDistributorPerScreen
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncNameLinkerIds returns empty when per-screen app distributor is null
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetVsyncNameLinkerIds_NullDistributorPerScreen,
    Function | MediumTest | Level0)
{
    auto manager = sptr<RSMultiVsyncManager>::MakeSptr();
    ASSERT_TRUE(manager->init(screenManager_));
    constexpr ScreenId LOCAL_SCREEN_ID = 1020;
    manager->OnScreenConnected(LOCAL_SCREEN_ID, nullptr);
    auto agent = static_cast<RSMultiVsyncManagerAgent*>(manager->GetVsyncManagerAgent().GetRefPtr());
    ASSERT_NE(agent, nullptr);

    ASSERT_FALSE(manager->GetAllScreenIds().empty());
    for (auto& entry : manager->vsyncHandles_) {
        entry.second->appVSyncDistributor_ = nullptr;
    }
    ASSERT_TRUE(agent->GetVsyncNameLinkerIds(1001, "test").empty());

    manager->OnScreenDisconnected(LOCAL_SCREEN_ID, nullptr);
    agent = nullptr;
    manager = nullptr;
}

/*
 * Function: SetVsyncRateDiscountLTPS
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetVsyncRateDiscountLTPS default and specific screen
 */
HWTEST_F(MultiVsyncManagerAgentTest, SetVsyncRateDiscountLTPS, Function | MediumTest | Level0)
{
    // Real appVSyncDistributor_ has no connection for this pid -> INVALID_ARGUMENTS.
    auto res = vsyncManagerAgent_->SetVsyncRateDiscountLTPS(1001, "test", 2);
    ASSERT_EQ(res, VSYNC_ERROR_INVALID_ARGUMENTS);
    res = vsyncManagerAgent_->SetVsyncRateDiscountLTPS(1001, "test", 2, TEST_SCREEN_ID);
    ASSERT_EQ(res, VSYNC_ERROR_INVALID_ARGUMENTS);
}

/*
 * Function: SetVsyncRateDiscountLTPS_Uninitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetVsyncRateDiscountLTPS returns error when manager is uninitialized
 */
HWTEST_F(MultiVsyncManagerAgentTest, SetVsyncRateDiscountLTPS_Uninitialized, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    ASSERT_EQ(agent->SetVsyncRateDiscountLTPS(1001, "test", 2), VSYNC_ERROR_API_FAILED);
}

/*
 * Function: ForceRsDVsync
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test ForceRsDVsync default and specific screen
 */
HWTEST_F(MultiVsyncManagerAgentTest, ForceRsDVsync, Function | MediumTest | Level0)
{
    vsyncManagerAgent_->ForceRsDVsync("scene1");
    vsyncManagerAgent_->ForceRsDVsync("scene2", TEST_SCREEN_ID);
    ASSERT_NE(vsyncManagerAgent_, nullptr);
}

/*
 * Function: DVSyncUpdate
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test DVSyncUpdate
 */
HWTEST_F(MultiVsyncManagerAgentTest, DVSyncUpdate, Function | MediumTest | Level0)
{
    vsyncManagerAgent_->DVSyncUpdate(0, 0);
    vsyncManagerAgent_->DVSyncUpdate(0, 0, TEST_SCREEN_ID);
    ASSERT_NE(vsyncManagerAgent_, nullptr);
}

/*
 * Function: SetTaskEndWithTime
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetTaskEndWithTime
 */
HWTEST_F(MultiVsyncManagerAgentTest, SetTaskEndWithTime, Function | MediumTest | Level0)
{
    vsyncManagerAgent_->SetTaskEndWithTime(0);
    vsyncManagerAgent_->SetTaskEndWithTime(0, TEST_SCREEN_ID);
    ASSERT_NE(vsyncManagerAgent_, nullptr);
}

/*
 * Function: NotifyPackageEvent
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test NotifyPackageEvent
 */
HWTEST_F(MultiVsyncManagerAgentTest, NotifyPackageEvent, Function | MediumTest | Level0)
{
    std::vector<std::string> packageList = { "pkg1", "pkg2" };
    vsyncManagerAgent_->NotifyPackageEvent(packageList);
    vsyncManagerAgent_->NotifyPackageEvent(packageList, TEST_SCREEN_ID);
    ASSERT_NE(vsyncManagerAgent_, nullptr);
}

/*
 * Function: SetHardwareTaskNum
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetHardwareTaskNum
 */
HWTEST_F(MultiVsyncManagerAgentTest, SetHardwareTaskNum, Function | MediumTest | Level0)
{
    vsyncManagerAgent_->SetHardwareTaskNum(1);
    vsyncManagerAgent_->SetHardwareTaskNum(2, TEST_SCREEN_ID);
    ASSERT_NE(vsyncManagerAgent_, nullptr);
}

/*
 * Function: GetRealTimeOffsetOfDvsync
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetRealTimeOffsetOfDvsync
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetRealTimeOffsetOfDvsync, Function | MediumTest | Level0)
{
    int64_t preTime = 0;
    int64_t time = SystemTime();
    auto res = vsyncManagerAgent_->GetRealTimeOffsetOfDvsync(time, preTime);
    ASSERT_EQ(res, 0);
    res = vsyncManagerAgent_->GetRealTimeOffsetOfDvsync(time, preTime, TEST_SCREEN_ID);
    ASSERT_EQ(res, 0);
}

/*
 * Function: CheckVsyncReceivedAndGetRelTs
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test CheckVsyncReceivedAndGetRelTs
 */
HWTEST_F(MultiVsyncManagerAgentTest, CheckVsyncReceivedAndGetRelTs, Function | MediumTest | Level0)
{
    uint64_t timestamp = SystemTime();
    auto res = vsyncManagerAgent_->CheckVsyncReceivedAndGetRelTs(timestamp);
    ASSERT_EQ(res, 0);
    res = vsyncManagerAgent_->CheckVsyncReceivedAndGetRelTs(timestamp, TEST_SCREEN_ID);
    ASSERT_EQ(res, 0);
}

/*
 * Function: PrintConnectionsStatus
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test PrintConnectionsStatus
 */
HWTEST_F(MultiVsyncManagerAgentTest, PrintConnectionsStatus, Function | MediumTest | Level0)
{
    vsyncManagerAgent_->PrintConnectionsStatus();
    vsyncManagerAgent_->PrintConnectionsStatus(TEST_SCREEN_ID);
    ASSERT_NE(vsyncManagerAgent_, nullptr);
}

/*
 * Function: SetFrameIsRender
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetFrameIsRender
 */
HWTEST_F(MultiVsyncManagerAgentTest, SetFrameIsRender, Function | MediumTest | Level0)
{
    vsyncManagerAgent_->SetFrameIsRender(true);
    vsyncManagerAgent_->SetFrameIsRender(false, TEST_SCREEN_ID);
    ASSERT_NE(vsyncManagerAgent_, nullptr);
}

/*
 * Function: GetUiCommandDelayTime
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetUiCommandDelayTime
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetUiCommandDelayTime, Function | MediumTest | Level0)
{
    auto res = vsyncManagerAgent_->GetUiCommandDelayTime();
    ASSERT_EQ(res, 0);
    res = vsyncManagerAgent_->GetUiCommandDelayTime(TEST_SCREEN_ID);
    ASSERT_EQ(res, 0);
}

/*
 * Function: SetVSyncTimeUpdated
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetVSyncTimeUpdated
 */
HWTEST_F(MultiVsyncManagerAgentTest, SetVSyncTimeUpdated, Function | MediumTest | Level0)
{
    vsyncManagerAgent_->SetVSyncTimeUpdated();
    vsyncManagerAgent_->SetVSyncTimeUpdated(TEST_SCREEN_ID);
    ASSERT_NE(vsyncManagerAgent_, nullptr);
}

/*
 * Function: NeedUpdateVSyncTime
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test NeedUpdateVSyncTime
 */
HWTEST_F(MultiVsyncManagerAgentTest, NeedUpdateVSyncTime, Function | MediumTest | Level0)
{
    int32_t pid = 1234;
    auto res = vsyncManagerAgent_->NeedUpdateVSyncTime(pid);
    ASSERT_FALSE(res);
    res = vsyncManagerAgent_->NeedUpdateVSyncTime(pid, TEST_SCREEN_ID);
    ASSERT_FALSE(res);
}

/*
 * Function: GetLastUpdateTime
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetLastUpdateTime
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetLastUpdateTime, Function | MediumTest | Level0)
{
    auto res = vsyncManagerAgent_->GetLastUpdateTime();
    ASSERT_EQ(res, 0);
    res = vsyncManagerAgent_->GetLastUpdateTime(TEST_SCREEN_ID);
    ASSERT_EQ(res, 0);
}

/*
 * Function: IsUiDvsyncOn
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test IsUiDvsyncOn
 */
HWTEST_F(MultiVsyncManagerAgentTest, IsUiDvsyncOn, Function | MediumTest | Level0)
{
    auto res = vsyncManagerAgent_->IsUiDvsyncOn();
    ASSERT_FALSE(res);
    res = vsyncManagerAgent_->IsUiDvsyncOn(TEST_SCREEN_ID);
    ASSERT_FALSE(res);
}

/*
 * Function: GetWaitForDvsyncFrame_SetWaitForDvsyncFrame
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test Get/Set WaitForDvsyncFrame
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetWaitForDvsyncFrame_SetWaitForDvsyncFrame, Function | MediumTest | Level0)
{
    vsyncManagerAgent_->SetWaitForDvsyncFrame(true);
    EXPECT_TRUE(vsyncManagerAgent_->GetWaitForDvsyncFrame());
    vsyncManagerAgent_->SetWaitForDvsyncFrame(false, TEST_SCREEN_ID);
    EXPECT_FALSE(vsyncManagerAgent_->GetWaitForDvsyncFrame(TEST_SCREEN_ID));
}

/*
 * Function: VsyncRSDistributorHandleTouchEvent
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test VsyncRSDistributorHandleTouchEvent
 */
HWTEST_F(MultiVsyncManagerAgentTest, VsyncRSDistributorHandleTouchEvent, Function | MediumTest | Level0)
{
    vsyncManagerAgent_->VsyncRSDistributorHandleTouchEvent(TOUCH_STATUS_DOWN, 1);
    vsyncManagerAgent_->VsyncRSDistributorHandleTouchEvent(TOUCH_STATUS_UP, 0, TEST_SCREEN_ID);
    ASSERT_NE(vsyncManagerAgent_, nullptr);
}

/*
 * Function: IsVsyncRSDistributorExist
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test IsVsyncRSDistributorExist
 */
HWTEST_F(MultiVsyncManagerAgentTest, IsVsyncRSDistributorExist, Function | MediumTest | Level0)
{
    auto res = vsyncManagerAgent_->IsVsyncRSDistributorExist();
    ASSERT_TRUE(res);
    res = vsyncManagerAgent_->IsVsyncRSDistributorExist(TEST_SCREEN_ID);
    ASSERT_TRUE(res);
}

/*
 * Function: DvsyncNeedSkipRsCommitDelay
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test DvsyncNeedSkipRsCommitDelay
 */
HWTEST_F(MultiVsyncManagerAgentTest, DvsyncNeedSkipRsCommitDelay, Function | MediumTest | Level0)
{
    auto res = vsyncManagerAgent_->DvsyncNeedSkipRsCommitDelay();
    ASSERT_FALSE(res);
    res = vsyncManagerAgent_->DvsyncNeedSkipRsCommitDelay(TEST_SCREEN_ID);
    ASSERT_FALSE(res);
}

/*
 * Function: SetThermalFrameRateLimit
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetThermalFrameRateLimit
 */
HWTEST_F(MultiVsyncManagerAgentTest, SetThermalFrameRateLimit, Function | MediumTest | Level0)
{
    vsyncManagerAgent_->SetThermalFrameRateLimit(60);
    vsyncManagerAgent_->SetThermalFrameRateLimit(90, TEST_SCREEN_ID);
    ASSERT_NE(vsyncManagerAgent_, nullptr);
}

/*
 * Function: GetVsyncGenerator
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncGenerator default and specific screen
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetVsyncGenerator, Function | MediumTest | Level0)
{
    auto res = vsyncManagerAgent_->GetVsyncGenerator();
    ASSERT_NE(res, nullptr);
    res = vsyncManagerAgent_->GetVsyncGenerator(TEST_SCREEN_ID);
    ASSERT_NE(res, nullptr);
}

/*
 * Function: PrintGeneratorStatus
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test PrintGeneratorStatus
 */
HWTEST_F(MultiVsyncManagerAgentTest, PrintGeneratorStatus, Function | MediumTest | Level0)
{
    vsyncManagerAgent_->PrintGeneratorStatus();
    vsyncManagerAgent_->PrintGeneratorStatus(TEST_SCREEN_ID);
    ASSERT_NE(vsyncManagerAgent_, nullptr);
}

/*
 * Function: GetVsyncSampler
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncSampler default and specific screen
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetVsyncSampler, Function | MediumTest | Level0)
{
    auto res = vsyncManagerAgent_->GetVsyncSampler();
    ASSERT_NE(res, nullptr);
    res = vsyncManagerAgent_->GetVsyncSampler(TEST_SCREEN_ID);
    ASSERT_NE(res, nullptr);
}

/*
 * Function: GetVsyncSampler_Uninitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncSampler returns null when uninitialized
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetVsyncSampler_Uninitialized, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    auto res = agent->GetVsyncSampler();
    ASSERT_EQ(res, nullptr);
}

/*
 * Function: GetVsyncAppDistributor_Uninitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncAppDistributor returns null when uninitialized
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetVsyncAppDistributor_Uninitialized, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    auto res = agent->GetVsyncAppDistributor();
    ASSERT_EQ(res, nullptr);
    res = agent->GetVsyncAppDistributor(TEST_SCREEN_ID);
    ASSERT_EQ(res, nullptr);
}

/*
 * Function: GetVsyncGenerator_Uninitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncGenerator returns null when uninitialized
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetVsyncGenerator_Uninitialized, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    auto res = agent->GetVsyncGenerator();
    ASSERT_EQ(res, nullptr);
}

/*
 * Function: GetSurfaceNodeLinkerIds_Uninitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetSurfaceNodeLinkerIds returns empty when uninitialized
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetSurfaceNodeLinkerIds_Uninitialized, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    auto res = agent->GetSurfaceNodeLinkerIds(0);
    ASSERT_TRUE(res.empty());
}

/*
 * Function: MigrateAppVsyncConnection_Uninitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test MigrateAppVsyncConnection returns API_FAILED when uninitialized
 */
HWTEST_F(MultiVsyncManagerAgentTest, MigrateAppVsyncConnection_Uninitialized, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = sptr<VSyncConnection>::MakeSptr(nullptr, "test", token->AsObject());
    auto res = agent->MigrateAppVsyncConnection(conn, TEST_SCREEN_ID);
    ASSERT_EQ(res, VSYNC_ERROR_API_FAILED);
}

/*
 * Function: CheckVsyncReceivedAndGetRelTs_Uninitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test CheckVsyncReceivedAndGetRelTs returns timestamp when uninitialized
 */
HWTEST_F(MultiVsyncManagerAgentTest, CheckVsyncReceivedAndGetRelTs_Uninitialized, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    uint64_t timestamp = SystemTime();
    auto res = agent->CheckVsyncReceivedAndGetRelTs(timestamp);
    ASSERT_EQ(res, timestamp);
}

/*
 * Function: SetBufferInfo_Uninitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetBufferInfo does not crash when uninitialized
 */
HWTEST_F(MultiVsyncManagerAgentTest, SetBufferInfo_Uninitialized, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    BufferInfo bufferInfo;
    agent->SetBufferInfo(bufferInfo);
    agent->SetBufferInfo(bufferInfo, TEST_SCREEN_ID);
    ASSERT_EQ(agent->GetVsyncAppDistributor(), nullptr);
}

/*
 * Function: AddAppVsyncConnection_NullConnection
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test AddAppVsyncConnection with null connection
 */
HWTEST_F(MultiVsyncManagerAgentTest, AddAppVsyncConnection_NullConnection, Function | MediumTest | Level0)
{
    auto res = vsyncManagerAgent_->AddAppVsyncConnection(nullptr, 0);
    ASSERT_EQ(res, VSYNC_ERROR_NULLPTR);
}

/*
 * Function: DoGetHandle_InvalidScreenId
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test DoGetHandle with INVALID_SCREEN_ID returns non-null handle
 */
HWTEST_F(MultiVsyncManagerAgentTest, DoGetHandle_InvalidScreenId, Function | MediumTest | Level0)
{
    auto handle = vsyncManagerAgent_->DoGetHandle(INVALID_SCREEN_ID);
    ASSERT_NE(handle, nullptr);
}

/*
 * Function: GetRealTimeOffsetOfDvsync_Uninitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetRealTimeOffsetOfDvsync returns 0 when uninitialized
 */
HWTEST_F(MultiVsyncManagerAgentTest, GetRealTimeOffsetOfDvsync_Uninitialized, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    int64_t preTime = 0;
    auto res = agent->GetRealTimeOffsetOfDvsync(SystemTime(), preTime);
    ASSERT_EQ(res, 0);
}

/*
 * Function: Uninitialized_HandleOperations_ReturnSafeDefaults
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test all handle-based operations return safe defaults when agent uninitialized
 */
HWTEST_F(MultiVsyncManagerAgentTest, Uninitialized_HandleOperations_ReturnSafeDefaults, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    BufferInfo bufferInfo;
    agent->SetBufferInfo(bufferInfo);
    ASSERT_EQ(agent->SetQosVSyncAppRateByPidPublic(1, 60, false), VSYNC_ERROR_API_FAILED);
    ASSERT_FALSE(agent->IsVsyncAppDistributorExist());
    std::vector<std::string> packages = { "pkg" };
    agent->NotifyPackageEvent(packages);
    agent->ForceRsDVsync("scene");
    agent->DVSyncUpdate(0, 0);
    agent->SetTaskEndWithTime(0);
    agent->SetHardwareTaskNum(1);
    agent->PrintConnectionsStatus();
    agent->SetFrameIsRender(true);
    ASSERT_EQ(agent->GetUiCommandDelayTime(), 0);
    agent->SetVSyncTimeUpdated();
    int32_t pid = 1;
    ASSERT_FALSE(agent->NeedUpdateVSyncTime(pid));
    ASSERT_EQ(agent->GetLastUpdateTime(), 0);
    ASSERT_FALSE(agent->IsUiDvsyncOn());
    agent->SetWaitForDvsyncFrame(true);
    ASSERT_FALSE(agent->GetWaitForDvsyncFrame());
    agent->VsyncRSDistributorHandleTouchEvent(TOUCH_STATUS_DOWN, 1);
    ASSERT_FALSE(agent->IsVsyncRSDistributorExist());
    ASSERT_FALSE(agent->DvsyncNeedSkipRsCommitDelay());
    agent->SetThermalFrameRateLimit(60);
    agent->PrintGeneratorStatus();
}

/*
 * Function: AddAppVsyncConnectionParam_Uninitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test AddAppVsyncConnection with VSyncConnParam returns API_FAILED when uninitialized
 */
HWTEST_F(MultiVsyncManagerAgentTest, AddAppVsyncConnectionParam_Uninitialized, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = sptr<VSyncConnection>::MakeSptr(nullptr, "test", token->AsObject());
    VSyncConnParam param;
    param.id = 1;
    param.windowNodeId = 10;
    param.screenId = TEST_SCREEN_ID;
    auto res = agent->AddAppVsyncConnection(conn, param);
    ASSERT_EQ(res, VSYNC_ERROR_API_FAILED);
}

/*
 * Function: CreateAppVsyncConnection_WithScreenId
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test CreateAppVsyncConnection binds to specific screen as FIXED
 */
HWTEST_F(MultiVsyncManagerAgentTest, CreateAppVsyncConnection_WithScreenId, Function | MediumTest | Level0)
{
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    VSyncConnParam param;
    param.id = 7;
    param.windowNodeId = 70;
    param.screenId = TEST_SCREEN_ID;
    auto conn = vsyncManagerAgent_->CreateAppVsyncConnection("test_fixed", token, param);
    ASSERT_NE(conn, nullptr);
    ASSERT_EQ(conn->GetDistributor(), vsyncManagerAgent_->GetVsyncAppDistributor(TEST_SCREEN_ID));
}

/*
 * Function: CreateAppVsyncConnection_Floating
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test CreateAppVsyncConnection with INVALID_SCREEN_ID binds as FLOATING
 */
HWTEST_F(MultiVsyncManagerAgentTest, CreateAppVsyncConnection_Floating, Function | MediumTest | Level0)
{
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    VSyncConnParam param;
    param.id = 8;
    param.windowNodeId = 80;
    param.screenId = INVALID_SCREEN_ID;
    auto conn = vsyncManagerAgent_->CreateAppVsyncConnection("test_floating", token, param);
    ASSERT_NE(conn, nullptr);
    ASSERT_EQ(conn->GetDistributor(), vsyncManagerAgent_->GetVsyncAppDistributor(INVALID_SCREEN_ID));
}

/*
 * Function: AddAppVsyncConnection_SpecificScreen
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test AddAppVsyncConnection with a specific screen ID succeeds
 */
HWTEST_F(MultiVsyncManagerAgentTest, AddAppVsyncConnection_SpecificScreen, Function | MediumTest | Level0)
{
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    VSyncConnParam param;
    param.id = 9;
    param.windowNodeId = 90;
    param.screenId = TEST_SCREEN_ID;
    auto conn = vsyncManagerAgent_->CreateAppVsyncConnection("test_specific", token, param);
    ASSERT_NE(conn, nullptr);
    auto res = vsyncManagerAgent_->AddAppVsyncConnection(conn, param);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
}

/*
 * Function: CreateAppVsyncConnection_FixedBindType
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test CreateAppVsyncConnection with specific screen sets FIXED bind type
 */
HWTEST_F(MultiVsyncManagerAgentTest, CreateAppVsyncConnection_FixedBindType, Function | MediumTest | Level0)
{
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    VSyncConnParam param;
    param.id = 10;
    param.windowNodeId = 100;
    param.screenId = TEST_SCREEN_ID;
    auto conn = vsyncManagerAgent_->CreateAppVsyncConnection("test_bind_fixed", token, param);
    ASSERT_NE(conn, nullptr);
    ASSERT_EQ(conn->bindType_, ConnectionBindType::FIXED_SCREEN);
}
/*
 * Function: Generator_ControllerMethods_DefaultAndSpecific
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test generator and controller methods on default and specific screens
 */
HWTEST_F(MultiVsyncManagerAgentTest, Generator_ControllerMethods_DefaultAndSpecific, Function | MediumTest | Level0)
{
    ASSERT_EQ(vsyncManagerAgent_->SetPhaseOffset(1000, 2000), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncManagerAgent_->SetPhaseOffset(1000, 2000, TEST_SCREEN_ID), VSYNC_ERROR_OK);
    ASSERT_GE(vsyncManagerAgent_->GetVSyncPulse(), 0);
    ASSERT_GE(vsyncManagerAgent_->GetVSyncPulse(TEST_SCREEN_ID), 0);

    // IsNeedAdaptiveAfterUpdateMode returns true when now - updateModeTimeForAS_ > 2*period.
    // A freshly initialized generator has updateModeTimeForAS_ == 0, so drive it to "now"
    // first to deterministically assert the blocked (false) state.
    auto generator = vsyncManagerAgent_->GetVsyncGenerator(TEST_SCREEN_ID);
    ASSERT_NE(generator, nullptr);
    generator->SetUpdateModeTimeForAS(SystemTime());
    ASSERT_FALSE(vsyncManagerAgent_->IsNeedAdaptiveAfterUpdateMode());
    ASSERT_FALSE(vsyncManagerAgent_->IsNeedAdaptiveAfterUpdateMode(TEST_SCREEN_ID));

    ASSERT_EQ(vsyncManagerAgent_->SetVSyncMode(VSYNC_MODE_LTPO), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncManagerAgent_->SetVSyncMode(VSYNC_MODE_LTPO, TEST_SCREEN_ID), VSYNC_ERROR_OK);

    ASSERT_EQ(vsyncManagerAgent_->SetVSyncMaxRefreshRate(120), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncManagerAgent_->SetVSyncMaxRefreshRate(120, TEST_SCREEN_ID), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncManagerAgent_->GetVSyncMaxRefreshRate(), 120);
    ASSERT_EQ(vsyncManagerAgent_->GetVSyncMaxRefreshRate(TEST_SCREEN_ID), 120);

    // SetVSyncMaxTE / SetVSyncMaxTE144 only accept values within
    // [VSYNC_MAX_REFRESHRATE_RANGE_MIN(120), VSYNC_MAX_REFRESHRATE_RANGE_MAX(432)].
    ASSERT_EQ(vsyncManagerAgent_->SetVSyncMaxTE(120), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncManagerAgent_->SetVSyncMaxTE(120, TEST_SCREEN_ID), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncManagerAgent_->SetVSyncMaxTE144(144), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncManagerAgent_->SetVSyncMaxTE144(144, TEST_SCREEN_ID), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncManagerAgent_->SetVSyncPhaseByPulseNum(2), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncManagerAgent_->SetVSyncPhaseByPulseNum(2, TEST_SCREEN_ID), VSYNC_ERROR_OK);

    ASSERT_EQ(vsyncManagerAgent_->SetCurrentRefreshRate(60, 60), 0);
    ASSERT_EQ(vsyncManagerAgent_->SetCurrentRefreshRate(60, 60, TEST_SCREEN_ID), 0);

    bool frameRateChanged = false;
    vsyncManagerAgent_->DVSyncRateChanged(60, frameRateChanged, false);
    vsyncManagerAgent_->DVSyncRateChanged(60, frameRateChanged, false, TEST_SCREEN_ID);
    ASSERT_EQ(vsyncManagerAgent_->GetVSyncOffset(), 0);
    ASSERT_EQ(vsyncManagerAgent_->GetVSyncOffset(TEST_SCREEN_ID), 0);

    ASSERT_EQ(vsyncManagerAgent_->SetQosVSyncRateByConnId(1, 60), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncManagerAgent_->SetQosVSyncRateByConnId(1, 60, TEST_SCREEN_ID), VSYNC_ERROR_OK);
}

/*
 * Function: Generator_ControllerMethods_Uninitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test generator and controller methods return safe defaults when uninitialized
 */
HWTEST_F(MultiVsyncManagerAgentTest, Generator_ControllerMethods_Uninitialized, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    ASSERT_EQ(agent->SetPhaseOffset(0, 0), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->GetVSyncPulse(), 0);
    ASSERT_FALSE(agent->IsNeedAdaptiveAfterUpdateMode());
    ASSERT_EQ(agent->SetVSyncMode(VSYNC_MODE_LTPO), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->SetVSyncMaxRefreshRate(120), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->GetVSyncMaxRefreshRate(), 0);
    ASSERT_EQ(agent->SetVSyncMaxTE(8), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->SetVSyncMaxTE144(4), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->SetVSyncPhaseByPulseNum(2), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->SetCurrentRefreshRate(60, 60), 0);
    bool frameRateChanged = false;
    ASSERT_FALSE(agent->DVSyncRateChanged(60, frameRateChanged, false));
    ASSERT_EQ(agent->GetVSyncOffset(), 0);
    ASSERT_EQ(agent->SetQosVSyncRateByConnId(1, 60), VSYNC_ERROR_API_FAILED);
}

/*
 * Function: UnknownScreen
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Reject an unknown screen without modifying the fallback handle.
 */
HWTEST_F(MultiVsyncManagerAgentTest, UnknownScreen, Function | MediumTest | Level0)
{
    // Use an id that is never connected on the shared fixture (1000 and 1001 are connected by other cases).
    constexpr ScreenId unknownId = 9999;
    auto fallback = vsyncManager_->nullVsyncHandle_;
    ASSERT_NE(fallback, nullptr);
    bool wait = fallback->GetWaitForDvsyncFrame();
    vsyncManagerAgent_->SetWaitForDvsyncFrame(!wait, unknownId);
    EXPECT_EQ(fallback->GetWaitForDvsyncFrame(), wait);
    EXPECT_FALSE(vsyncManagerAgent_->IsVsyncAppDistributorExist(unknownId));
    EXPECT_FALSE(vsyncManagerAgent_->IsVsyncRSDistributorExist(unknownId));
    EXPECT_EQ(vsyncManagerAgent_->GetVsyncAppDistributor(unknownId), nullptr);
    EXPECT_EQ(vsyncManagerAgent_->CheckVsyncReceivedAndGetRelTs(123, unknownId), 0);
    EXPECT_EQ(vsyncManagerAgent_->GetVSyncMaxRefreshRate(unknownId), 0);
    EXPECT_EQ(vsyncManagerAgent_->SetVSyncMaxTE(120, unknownId), VSYNC_ERROR_INVALID_ARGUMENTS);
    EXPECT_EQ(vsyncManagerAgent_->SetPhaseOffset(0, 0, unknownId), VSYNC_ERROR_INVALID_ARGUMENTS);
    EXPECT_EQ(vsyncManagerAgent_->SetQosVSyncRateByConnId(1, 60, unknownId), VSYNC_ERROR_INVALID_ARGUMENTS);
    EXPECT_EQ(vsyncManagerAgent_->GetVsyncSampler(unknownId), fallback->GetVsyncSampler());
    EXPECT_EQ(vsyncManagerAgent_->GetVsyncGenerator(unknownId), fallback->GetVsyncGenerator());
}

/*
 * Function: ScreenDisconnectedBeforeAdd
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Recheck the requested screen when adding a connection after disconnect.
 */
HWTEST_F(MultiVsyncManagerAgentTest, ScreenDisconnectedBeforeAdd, Function | MediumTest | Level0)
{
    auto manager = sptr<RSMultiVsyncManager>::MakeSptr();
    ASSERT_TRUE(manager->init(screenManager_));
    auto agent = manager->GetVsyncManagerAgent();
    ASSERT_NE(agent, nullptr);
    ASSERT_EQ(agent->GetVsyncAppDistributor(), manager->nullVsyncHandle_->GetVsyncAppDistributor());

    VSyncConnParam param;
    param.screenId = TEST_SCREEN_ID;
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    ASSERT_EQ(agent->CreateAppVsyncConnection("unknown", token, param), nullptr);
    ASSERT_EQ(manager->OnScreenConnected(TEST_SCREEN_ID, nullptr), TEST_SCREEN_ID);
    auto conn = agent->CreateAppVsyncConnection("fixed", token, param);
    ASSERT_NE(conn, nullptr);
    manager->OnScreenDisconnected(TEST_SCREEN_ID, nullptr);
    EXPECT_EQ(agent->AddAppVsyncConnection(conn, param), VSYNC_ERROR_INVALID_ARGUMENTS);
    EXPECT_NE(conn->GetDistributor(), agent->GetVsyncAppDistributor());
}

/*
 * Function: DoGetHandle_AfterUninitialize_ReturnsNull
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test DoGetHandle returns null after Uninitialize
 */
HWTEST_F(MultiVsyncManagerAgentTest, DoGetHandle_AfterUninitialize_ReturnsNull, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    agent->Initialize(vsyncManager_);
    ASSERT_NE(agent->DoGetHandle(INVALID_SCREEN_ID), nullptr);
    agent->Uninitialize();
    ASSERT_EQ(agent->DoGetHandle(INVALID_SCREEN_ID), nullptr);
}

/*
 * Function: AddAppVsyncConnection_InvalidScreenId
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test AddAppVsyncConnection with INVALID_SCREEN_ID binds to floating distributor
 */
HWTEST_F(MultiVsyncManagerAgentTest, AddAppVsyncConnection_InvalidScreenId, Function | MediumTest | Level0)
{
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    VSyncConnParam param;
    param.id = 11;
    param.windowNodeId = 110;
    param.screenId = INVALID_SCREEN_ID;
    auto conn = vsyncManagerAgent_->CreateAppVsyncConnection("test_invalid_screen", token, param);
    ASSERT_NE(conn, nullptr);
    auto res = vsyncManagerAgent_->AddAppVsyncConnection(conn, param);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
}

HWTEST_F(MultiVsyncManagerAgentTest, CreateAppVsyncConnection_NoDistributor, Function | MediumTest | Level0)
{
    auto manager = sptr<RSMultiVsyncManager>::MakeSptr();
    ASSERT_TRUE(manager->init(screenManager_));
    constexpr ScreenId LOCAL_SCREEN_ID = 1020;
    manager->OnScreenConnected(LOCAL_SCREEN_ID, nullptr);
    auto agent = static_cast<RSMultiVsyncManagerAgent*>(manager->GetVsyncManagerAgent().GetRefPtr());
    ASSERT_NE(agent, nullptr);

    // Detach the app distributor from every handle so the null-distributor branches are exercised.
    for (auto& entry : manager->vsyncHandles_) {
        entry.second->appVSyncDistributor_ = nullptr;
    }
    manager->nullVsyncHandle_->appVSyncDistributor_ = nullptr;

    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    // First overload: default screen falls back to nullVsyncHandle_.
    ASSERT_EQ(agent->CreateAppVsyncConnection("test_no_dist", token, 1, 10), nullptr);
    // Param overload against a disconnected screen also falls back to nullVsyncHandle_.
    VSyncConnParam param;
    param.id = 2;
    param.windowNodeId = 20;
    param.screenId = LOCAL_SCREEN_ID + 1;
    ASSERT_EQ(agent->CreateAppVsyncConnection("test_no_dist_param", token, param), nullptr);

    manager->OnScreenDisconnected(LOCAL_SCREEN_ID, nullptr);
    agent = nullptr;
    manager = nullptr;
}

HWTEST_F(MultiVsyncManagerAgentTest, GeneratorDelegation_Uninitialized, Function | MediumTest | Level0)
{
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    std::vector<ListenerData> listenerData;
    int64_t rsVsyncCount = 0;
    ASSERT_EQ(agent->ChangeGeneratorRefreshRateModel(listenerData, 60, rsVsyncCount, 0),
              VSYNC_ERROR_API_FAILED);
    ASSERT_FALSE(agent->IsNeedAdaptiveAfterUpdateMode());
    ASSERT_EQ(agent->SetVSyncMode(VSYNC_MODE_LTPO), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->SetVSyncMaxRefreshRate(120), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->SetVSyncMaxTE(120), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->SetVSyncMaxTE144(144), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->SetVSyncPhaseByPulseNum(1), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->GetVSyncMaxRefreshRate(), 0);
    ASSERT_EQ(agent->SetCurrentRefreshRate(60, 120), 0);
    bool frameRateChanged = false;
    ASSERT_FALSE(agent->DVSyncRateChanged(60, frameRateChanged, true));
    ASSERT_EQ(agent->GetVSyncOffset(), 0);
    ASSERT_EQ(agent->GetVSyncPulse(), 0);
    ASSERT_EQ(agent->SetPhaseOffset(0, 0), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->SetQosVSyncRateByConnId(1, 60), VSYNC_ERROR_API_FAILED);
}

HWTEST_F(MultiVsyncManagerAgentTest, GeneratorDelegation_WithHandle, Function | MediumTest | Level0)
{
    // Use an isolated manager/agent so the shared fixture state is not mutated by generator calls.
    auto manager = sptr<RSMultiVsyncManager>::MakeSptr();
    ASSERT_TRUE(manager->init(screenManager_));
    constexpr ScreenId LOCAL_SCREEN_ID = 1010;
    manager->OnScreenConnected(LOCAL_SCREEN_ID, nullptr);
    auto agent = static_cast<RSMultiVsyncManagerAgent*>(manager->GetVsyncManagerAgent().GetRefPtr());
    ASSERT_NE(agent, nullptr);

    std::vector<ListenerData> listenerData;
    int64_t rsVsyncCount = 0;
    (void)agent->ChangeGeneratorRefreshRateModel(
        listenerData, 60, rsVsyncCount, 0, LOCAL_SCREEN_ID);
    (void)agent->IsNeedAdaptiveAfterUpdateMode(LOCAL_SCREEN_ID);
    (void)agent->SetVSyncMode(VSYNC_MODE_LTPO, LOCAL_SCREEN_ID);
    (void)agent->SetVSyncMaxRefreshRate(120, LOCAL_SCREEN_ID);
    (void)agent->SetVSyncMaxTE(120, LOCAL_SCREEN_ID);
    (void)agent->SetVSyncMaxTE144(144, LOCAL_SCREEN_ID);
    (void)agent->SetVSyncPhaseByPulseNum(1, LOCAL_SCREEN_ID);
    (void)agent->GetVSyncMaxRefreshRate(LOCAL_SCREEN_ID);
    (void)agent->SetCurrentRefreshRate(60, 120, LOCAL_SCREEN_ID);
    bool frameRateChanged = false;
    (void)agent->DVSyncRateChanged(60, frameRateChanged, true, LOCAL_SCREEN_ID);
    (void)agent->GetVSyncOffset(LOCAL_SCREEN_ID);
    (void)agent->GetVSyncPulse(LOCAL_SCREEN_ID);
    ASSERT_EQ(agent->SetPhaseOffset(0, 0, LOCAL_SCREEN_ID), VSYNC_ERROR_OK);
    (void)agent->SetQosVSyncRateByConnId(1, 60, LOCAL_SCREEN_ID);

    manager->OnScreenDisconnected(LOCAL_SCREEN_ID, nullptr);
    agent = nullptr;
    manager = nullptr;
}

HWTEST_F(MultiVsyncManagerAgentTest, GetSurfaceNodeLinkerIds_NullDistributorPerScreen, Function | MediumTest | Level0)
{
    auto manager = sptr<RSMultiVsyncManager>::MakeSptr();
    ASSERT_TRUE(manager->init(screenManager_));
    constexpr ScreenId LOCAL_SCREEN_ID = 1030;
    manager->OnScreenConnected(LOCAL_SCREEN_ID, nullptr);
    auto agent = static_cast<RSMultiVsyncManagerAgent*>(manager->GetVsyncManagerAgent().GetRefPtr());
    ASSERT_NE(agent, nullptr);

    ASSERT_FALSE(manager->GetAllScreenIds().empty());
    for (auto& entry : manager->vsyncHandles_) {
        entry.second->appVSyncDistributor_ = nullptr;
    }
    auto res = agent->GetSurfaceNodeLinkerIds(0);
    ASSERT_TRUE(res.empty());

    manager->OnScreenDisconnected(LOCAL_SCREEN_ID, nullptr);
    agent = nullptr;
    manager = nullptr;
}

HWTEST_F(MultiVsyncManagerAgentTest, UninitializedAgent_NullHandleBranches, Function | MediumTest | Level0)
{
    constexpr ScreenId UNKNOWN_SCREEN_ID = 12345;
    auto agent = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    ASSERT_NE(agent, nullptr);

    agent->ForceRsDVsync("scene", UNKNOWN_SCREEN_ID);
    agent->DVSyncUpdate(1, 2, UNKNOWN_SCREEN_ID);
    agent->SetTaskEndWithTime(1, UNKNOWN_SCREEN_ID);
    agent->NotifyPackageEvent({}, UNKNOWN_SCREEN_ID);
    agent->SetHardwareTaskNum(1, UNKNOWN_SCREEN_ID);
    int64_t preTime = 0;
    ASSERT_EQ(agent->GetRealTimeOffsetOfDvsync(1, preTime, UNKNOWN_SCREEN_ID), 0u);
    ASSERT_EQ(agent->CheckVsyncReceivedAndGetRelTs(77, UNKNOWN_SCREEN_ID), 77u);
    agent->PrintConnectionsStatus(UNKNOWN_SCREEN_ID);
    agent->SetFrameIsRender(true, UNKNOWN_SCREEN_ID);
    ASSERT_EQ(agent->GetUiCommandDelayTime(UNKNOWN_SCREEN_ID), 0);
    agent->SetVSyncTimeUpdated(UNKNOWN_SCREEN_ID);
    int32_t pid = 0;
    ASSERT_FALSE(agent->NeedUpdateVSyncTime(pid, UNKNOWN_SCREEN_ID));
    ASSERT_EQ(agent->GetLastUpdateTime(UNKNOWN_SCREEN_ID), 0);
    ASSERT_FALSE(agent->IsUiDvsyncOn(UNKNOWN_SCREEN_ID));
    ASSERT_FALSE(agent->GetWaitForDvsyncFrame(UNKNOWN_SCREEN_ID));
    agent->SetWaitForDvsyncFrame(true, UNKNOWN_SCREEN_ID);
    agent->VsyncRSDistributorHandleTouchEvent(1, 1, UNKNOWN_SCREEN_ID);
    ASSERT_FALSE(agent->IsVsyncRSDistributorExist(UNKNOWN_SCREEN_ID));
    ASSERT_FALSE(agent->DvsyncNeedSkipRsCommitDelay(UNKNOWN_SCREEN_ID));
    agent->SetThermalFrameRateLimit(60, UNKNOWN_SCREEN_ID);
    agent->PrintGeneratorStatus(UNKNOWN_SCREEN_ID);
    ASSERT_EQ(agent->SetPhaseOffset(1, 1, UNKNOWN_SCREEN_ID), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->GetVSyncPulse(UNKNOWN_SCREEN_ID), 0);
    std::vector<ListenerData> listenerData;
    int64_t rsVsyncCount = 0;
    ASSERT_EQ(agent->ChangeGeneratorRefreshRateModel(listenerData, 60, rsVsyncCount, 0, UNKNOWN_SCREEN_ID),
        VSYNC_ERROR_API_FAILED);
    ASSERT_FALSE(agent->IsNeedAdaptiveAfterUpdateMode(UNKNOWN_SCREEN_ID));
    ASSERT_EQ(agent->SetVSyncMode(VSYNC_MODE_LTPS, UNKNOWN_SCREEN_ID), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->SetVSyncMaxRefreshRate(60, UNKNOWN_SCREEN_ID), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->SetVSyncMaxTE(1, UNKNOWN_SCREEN_ID), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->SetVSyncMaxTE144(1, UNKNOWN_SCREEN_ID), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->SetVSyncPhaseByPulseNum(1, UNKNOWN_SCREEN_ID), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->GetVSyncMaxRefreshRate(UNKNOWN_SCREEN_ID), 0u);
    ASSERT_EQ(agent->SetCurrentRefreshRate(60, 60, UNKNOWN_SCREEN_ID), 0);
    bool frameRateChanged = false;
    ASSERT_FALSE(agent->DVSyncRateChanged(60, frameRateChanged, true, UNKNOWN_SCREEN_ID));
    ASSERT_EQ(agent->GetVSyncOffset(UNKNOWN_SCREEN_ID), 0);
    ASSERT_EQ(agent->SetQosVSyncRateByConnId(1, 1, UNKNOWN_SCREEN_ID), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(agent->SetQosVSyncAppRateByPidPublic(1, 60, false, UNKNOWN_SCREEN_ID), VSYNC_ERROR_API_FAILED);
    ASSERT_FALSE(agent->IsVsyncAppDistributorExist(UNKNOWN_SCREEN_ID));
    BufferInfo bufferInfo;
    agent->SetBufferInfo(bufferInfo, UNKNOWN_SCREEN_ID);
}
} // namespace
} // namespace Rosen
} // namespace OHOS
