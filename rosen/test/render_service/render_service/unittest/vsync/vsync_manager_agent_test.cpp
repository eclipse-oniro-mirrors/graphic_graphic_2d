/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "vsync_agent_registry.h"
#include "vsync_manager.h"
#include "vsync_manager_agent.h"
#include <gtest/gtest.h>

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {

class VSyncManagerAgentTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();

    static inline sptr<RSVsyncManager> vsyncManager_;
    static inline sptr<RSVsyncManagerAgent> vsyncManagerAgent_;
    static inline sptr<RSScreenManager> screenManager_;
    static constexpr const int32_t WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS = 2;
};

void VSyncManagerAgentTest::SetUpTestCase()
{
    screenManager_ = sptr<RSScreenManager>::MakeSptr();
    vsyncManager_ = sptr<RSVsyncManager>::MakeSptr();
    if (!vsyncManager_->init(screenManager_)) {
        RS_LOGE("vsync manager case::%{public}s: vsync init failed", __func__);
    }
    vsyncManagerAgent_ = static_cast<RSVsyncManagerAgent*>(vsyncManager_->GetVsyncManagerAgent().GetRefPtr());
}

void VSyncManagerAgentTest::TearDownTestCase()
{
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
    screenManager_ = nullptr;
    vsyncManager_ = nullptr;
    vsyncManagerAgent_ = nullptr;
}

static int64_t SystemTime()
{
    timespec t = {};
    clock_gettime(CLOCK_MONOTONIC, &t);
    return int64_t(t.tv_sec) * 1000000000LL + t.tv_nsec; // 1000000000ns == 1s
}

namespace {
/*
* Function: IsVsyncRSDistributorExist
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test IsVsyncRSDistributorExist
 */
HWTEST_F(VSyncManagerAgentTest, IsVsyncRSDistributorExist, Function | MediumTest| Level0)
{
    auto res = vsyncManagerAgent_->IsVsyncRSDistributorExist();
    ASSERT_TRUE(res);
}

/*
* Function: IsVsyncAppDistributorExist
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test IsVsyncAppDistributorExist
 */
HWTEST_F(VSyncManagerAgentTest, IsVsyncAppDistributorExist, Function | MediumTest| Level0)
{
    auto res = vsyncManagerAgent_->IsVsyncAppDistributorExist();
    ASSERT_TRUE(res);
}

/*
* Function: ForceRsDVsync
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test ForceRsDVsync
 */
HWTEST_F(VSyncManagerAgentTest, ForceRsDVsync, Function | MediumTest| Level0)
{
    std::string sceneId = "TestSceneId";
    auto rsDistributor = vsyncManagerAgent_->rsVsyncDistributor_;
    vsyncManagerAgent_->ForceRsDVsync(sceneId);
    vsyncManagerAgent_->rsVsyncDistributor_ = nullptr;
    vsyncManagerAgent_->ForceRsDVsync(sceneId);
    vsyncManagerAgent_->rsVsyncDistributor_ = rsDistributor;
    ASSERT_NE(vsyncManagerAgent_->rsVsyncDistributor_, nullptr);
}

/*
* Function: DVSyncUpdate
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test DVSyncUpdate
 */
HWTEST_F(VSyncManagerAgentTest, DVSyncUpdate, Function | MediumTest| Level0)
{
    uint64_t dvsyncTime = 0;
    uint64_t vsyncTime = 0;
    auto rsDistributor = vsyncManagerAgent_->rsVsyncDistributor_;
    vsyncManagerAgent_->DVSyncUpdate(dvsyncTime, vsyncTime);
    vsyncManagerAgent_->rsVsyncDistributor_ = nullptr;
    vsyncManagerAgent_->DVSyncUpdate(dvsyncTime, vsyncTime);
    vsyncManagerAgent_->rsVsyncDistributor_ = rsDistributor;
    ASSERT_NE(vsyncManagerAgent_->rsVsyncDistributor_, nullptr);
}

/*
* Function: SetTaskEndWithTime
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test SetTaskEndWithTime
 */
HWTEST_F(VSyncManagerAgentTest, SetTaskEndWithTime, Function | MediumTest| Level0)
{
    uint64_t time = 0;
    auto rsDistributor = vsyncManagerAgent_->rsVsyncDistributor_;
    vsyncManagerAgent_->SetTaskEndWithTime(time);
    vsyncManagerAgent_->rsVsyncDistributor_ = nullptr;
    vsyncManagerAgent_->SetTaskEndWithTime(time);
    vsyncManagerAgent_->rsVsyncDistributor_ = rsDistributor;
    ASSERT_NE(vsyncManagerAgent_->rsVsyncDistributor_, nullptr);
}

/*
* Function: NotifyPackageEvent
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test NotifyPackageEvent
 */
HWTEST_F(VSyncManagerAgentTest, NotifyPackageEvent, Function | MediumTest| Level0)
{
    std::vector<std::string> packageList;
    packageList.push_back("test");
    auto rsDistributor = vsyncManagerAgent_->rsVsyncDistributor_;
    vsyncManagerAgent_->NotifyPackageEvent(packageList);
    vsyncManagerAgent_->rsVsyncDistributor_ = nullptr;
    vsyncManagerAgent_->NotifyPackageEvent(packageList);
    vsyncManagerAgent_->rsVsyncDistributor_ = rsDistributor;
    ASSERT_NE(vsyncManagerAgent_->rsVsyncDistributor_, nullptr);
}

/*
* Function: SetBufferInfo
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test SetBufferInfo
 */
HWTEST_F(VSyncManagerAgentTest, SetBufferInfo, Function | MediumTest| Level0)
{
    BufferInfo bufferInfo;
    auto appDistributor = vsyncManagerAgent_->appVSyncDistributor_;
    vsyncManagerAgent_->SetBufferInfo(bufferInfo);
    vsyncManagerAgent_->appVSyncDistributor_ = nullptr;
    vsyncManagerAgent_->SetBufferInfo(bufferInfo);
    vsyncManagerAgent_->appVSyncDistributor_ = appDistributor;
    ASSERT_NE(vsyncManagerAgent_->appVSyncDistributor_, nullptr);
}

/*
* Function: GetRealTimeOffsetOfDvsync
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test GetRealTimeOffsetOfDvsync
 */
HWTEST_F(VSyncManagerAgentTest, GetRealTimeOffsetOfDvsync, Function | MediumTest| Level0)
{
    int64_t time = SystemTime();
    int64_t preTime = 0;
    auto rsDistributor = vsyncManagerAgent_->rsVsyncDistributor_;
    uint64_t res = vsyncManagerAgent_->GetRealTimeOffsetOfDvsync(time, preTime);
    ASSERT_EQ(res, 0);
    vsyncManagerAgent_->rsVsyncDistributor_ = nullptr;
    res = vsyncManagerAgent_->GetRealTimeOffsetOfDvsync(time, preTime);
    ASSERT_EQ(res, 0);
    vsyncManagerAgent_->rsVsyncDistributor_ = rsDistributor;
}

/*
* Function: SetHardwareTaskNum
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test SetHardwareTaskNum
 */
HWTEST_F(VSyncManagerAgentTest, SetHardwareTaskNum, Function | MediumTest| Level0)
{
    uint32_t num = 1;
    auto rsDistributor = vsyncManagerAgent_->rsVsyncDistributor_;
    vsyncManagerAgent_->SetHardwareTaskNum(num);
    vsyncManagerAgent_->rsVsyncDistributor_ = nullptr;
    vsyncManagerAgent_->SetHardwareTaskNum(num);
    vsyncManagerAgent_->rsVsyncDistributor_ = rsDistributor;
    ASSERT_NE(vsyncManagerAgent_->rsVsyncDistributor_, nullptr);
}

/*
* Function: CheckVsyncReceivedAndGetRelTs
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test CheckVsyncReceivedAndGetRelTs
 */
HWTEST_F(VSyncManagerAgentTest, CheckVsyncReceivedAndGetRelTs, Function | MediumTest| Level0)
{
    uint64_t timestamp = SystemTime();
    auto rsDistributor = vsyncManagerAgent_->rsVsyncDistributor_;
    uint64_t res = vsyncManagerAgent_->CheckVsyncReceivedAndGetRelTs(timestamp);
    ASSERT_EQ(res, timestamp);
    vsyncManagerAgent_->rsVsyncDistributor_ = nullptr;
    res = vsyncManagerAgent_->CheckVsyncReceivedAndGetRelTs(timestamp);
    ASSERT_EQ(res, timestamp);
    vsyncManagerAgent_->rsVsyncDistributor_ = rsDistributor;
}

/*
* Function: PrintConnectionsStatus
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test PrintConnectionsStatus
 */
HWTEST_F(VSyncManagerAgentTest, PrintConnectionsStatus, Function | MediumTest| Level0)
{
    auto rsDistributor = vsyncManagerAgent_->rsVsyncDistributor_;
    vsyncManagerAgent_->PrintConnectionsStatus();
    vsyncManagerAgent_->rsVsyncDistributor_ = nullptr;
    vsyncManagerAgent_->PrintConnectionsStatus();
    vsyncManagerAgent_->rsVsyncDistributor_ = rsDistributor;
    ASSERT_NE(vsyncManagerAgent_->rsVsyncDistributor_, nullptr);
}

/*
* Function: PrintGeneratorStatus
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test PrintGeneratorStatus
 */
HWTEST_F(VSyncManagerAgentTest, PrintGeneratorStatus, Function | MediumTest| Level0)
{
    auto generator = vsyncManagerAgent_->vsyncGenerator_;
    vsyncManagerAgent_->PrintGeneratorStatus();
    vsyncManagerAgent_->vsyncGenerator_ = nullptr;
    vsyncManagerAgent_->PrintGeneratorStatus();
    vsyncManagerAgent_->vsyncGenerator_ = generator;
    ASSERT_NE(vsyncManagerAgent_->vsyncGenerator_, nullptr);
}

/*
* Function: SetFrameIsRender
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test SetFrameIsRender
 */
HWTEST_F(VSyncManagerAgentTest, SetFrameIsRender, Function | MediumTest| Level0)
{
    bool isRender = true;
    auto rsDistributor = vsyncManagerAgent_->rsVsyncDistributor_;
    vsyncManagerAgent_->SetFrameIsRender(isRender);
    vsyncManagerAgent_->rsVsyncDistributor_ = nullptr;
    vsyncManagerAgent_->SetFrameIsRender(isRender);
    vsyncManagerAgent_->rsVsyncDistributor_ = rsDistributor;
    ASSERT_NE(vsyncManagerAgent_->rsVsyncDistributor_, nullptr);
}

/*
* Function: GetUiCommandDelayTime
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test GetUiCommandDelayTime
 */
HWTEST_F(VSyncManagerAgentTest, GetUiCommandDelayTime, Function | MediumTest| Level0)
{
    auto rsDistributor = vsyncManagerAgent_->rsVsyncDistributor_;
    int64_t res = vsyncManagerAgent_->GetUiCommandDelayTime();
    ASSERT_EQ(res, 0);
    vsyncManagerAgent_->rsVsyncDistributor_ = nullptr;
    res = vsyncManagerAgent_->GetUiCommandDelayTime();
    vsyncManagerAgent_->rsVsyncDistributor_ = rsDistributor;
    ASSERT_EQ(res, 0);
}

/*
* Function: SetVSyncTimeUpdated
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test SetVSyncTimeUpdated
 */
HWTEST_F(VSyncManagerAgentTest, SetVSyncTimeUpdated, Function | MediumTest| Level0)
{
    auto rsDistributor = vsyncManagerAgent_->rsVsyncDistributor_;
    vsyncManagerAgent_->SetVSyncTimeUpdated();
    vsyncManagerAgent_->rsVsyncDistributor_ = nullptr;
    vsyncManagerAgent_->SetVSyncTimeUpdated();
    vsyncManagerAgent_->rsVsyncDistributor_ = rsDistributor;
    ASSERT_NE(vsyncManagerAgent_->rsVsyncDistributor_, nullptr);
}

/*
* Function: NeedUpdateVSyncTime
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test NeedUpdateVSyncTime
 */
HWTEST_F(VSyncManagerAgentTest, NeedUpdateVSyncTime, Function | MediumTest| Level0)
{
    int32_t pid = 1234;
    auto rsDistributor = vsyncManagerAgent_->rsVsyncDistributor_;
    bool res = vsyncManagerAgent_->NeedUpdateVSyncTime(pid);
    ASSERT_FALSE(res);
    vsyncManagerAgent_->rsVsyncDistributor_ = nullptr;
    res = vsyncManagerAgent_->NeedUpdateVSyncTime(pid);
    vsyncManagerAgent_->rsVsyncDistributor_ = rsDistributor;
    ASSERT_FALSE(res);
}

/*
* Function: GetLastUpdateTime
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test GetLastUpdateTime
 */
HWTEST_F(VSyncManagerAgentTest, GetLastUpdateTime, Function | MediumTest| Level0)
{
    auto rsDistributor = vsyncManagerAgent_->rsVsyncDistributor_;
    int64_t res = vsyncManagerAgent_->GetLastUpdateTime();
    ASSERT_EQ(res, 0);
    vsyncManagerAgent_->rsVsyncDistributor_ = nullptr;
    res = vsyncManagerAgent_->GetLastUpdateTime();
    vsyncManagerAgent_->rsVsyncDistributor_ = rsDistributor;
    ASSERT_EQ(res, 0);
}

/*
* Function: IsUiDvsyncOn
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test IsUiDvsyncOn
 */
HWTEST_F(VSyncManagerAgentTest, IsUiDvsyncOn, Function | MediumTest| Level0)
{
    auto rsDistributor = vsyncManagerAgent_->rsVsyncDistributor_;
    bool res = vsyncManagerAgent_->IsUiDvsyncOn();
    ASSERT_FALSE(res);
    vsyncManagerAgent_->rsVsyncDistributor_ = nullptr;
    res = vsyncManagerAgent_->IsUiDvsyncOn();
    vsyncManagerAgent_->rsVsyncDistributor_ = rsDistributor;
    ASSERT_FALSE(res);
}

/*
* Function: GetWaitForDvsyncFrame
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test GetWaitForDvsyncFrame
 */
HWTEST_F(VSyncManagerAgentTest, GetWaitForDvsyncFrame, Function | MediumTest| Level0)
{
    bool init = vsyncManagerAgent_->GetWaitForDvsyncFrame();
    bool wait = true;
    vsyncManagerAgent_->SetWaitForDvsyncFrame(wait);
    bool res = vsyncManagerAgent_->GetWaitForDvsyncFrame();
    ASSERT_TRUE(res);
    wait = false;
    vsyncManagerAgent_->SetWaitForDvsyncFrame(wait);
    res = vsyncManagerAgent_->GetWaitForDvsyncFrame();
    ASSERT_FALSE(res);
    vsyncManagerAgent_->SetWaitForDvsyncFrame(init);
}

/*
* Function: SetQosVSyncAppRateByPidPublic
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test SetQosVSyncAppRateByPidPublic
 */
HWTEST_F(VSyncManagerAgentTest, SetQosVSyncAppRateByPidPublic, Function | MediumTest| Level0)
{
    uint32_t pid = 1234;
    uint32_t rate = 60;
    bool isSystemAnimateScene = true;
    auto appDistributor = vsyncManagerAgent_->appVSyncDistributor_;
    auto res = vsyncManagerAgent_->SetQosVSyncAppRateByPidPublic(pid, rate, isSystemAnimateScene);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
    vsyncManagerAgent_->appVSyncDistributor_ = nullptr;
    res = vsyncManagerAgent_->SetQosVSyncAppRateByPidPublic(pid, rate, isSystemAnimateScene);
    vsyncManagerAgent_->appVSyncDistributor_ = appDistributor;
    ASSERT_EQ(res, VSYNC_ERROR_API_FAILED);
}

/*
* Function: AddAppVsyncConnection
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test AddAppVsyncConnection
 */
HWTEST_F(VSyncManagerAgentTest, AddAppVsyncConnection, Function | MediumTest| Level0)
{
    std::string name = "test";
    sptr<VSyncIConnectionToken> vsyncToken = new IRemoteStub<VSyncIConnectionToken>();
    uint64_t id = 10;
    uint64_t windowNodeId = 1;
    auto appDistributor = vsyncManagerAgent_->appVSyncDistributor_;
    sptr<VSyncConnection> conn = vsyncManagerAgent_->CreateAppVsyncConnection(name, vsyncToken, id, windowNodeId);
    ASSERT_NE(conn, nullptr);
    auto res = vsyncManagerAgent_->AddAppVsyncConnection(conn, windowNodeId);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
    vsyncManagerAgent_->appVSyncDistributor_ = nullptr;
    res = vsyncManagerAgent_->AddAppVsyncConnection(conn, windowNodeId);
    vsyncManagerAgent_->appVSyncDistributor_ = appDistributor;
    ASSERT_EQ(res, VSYNC_ERROR_API_FAILED);
}

/*
* Function: DvsyncNeedSkipRsCommitDelay
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test DvsyncNeedSkipRsCommitDelay
 */
HWTEST_F(VSyncManagerAgentTest, DvsyncNeedSkipRsCommitDelay, Function | MediumTest| Level0)
{
    auto rsDistributor = vsyncManagerAgent_->rsVsyncDistributor_;
    bool res = vsyncManagerAgent_->DvsyncNeedSkipRsCommitDelay();
    ASSERT_FALSE(res);
    vsyncManagerAgent_->rsVsyncDistributor_ = nullptr;
    res = vsyncManagerAgent_->DvsyncNeedSkipRsCommitDelay();
    vsyncManagerAgent_->rsVsyncDistributor_ = rsDistributor;
    ASSERT_FALSE(res);
}

/*
* Function: VsyncRSDistributorHandleTouchEvent
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test VsyncRSDistributorHandleTouchEvent
 */
HWTEST_F(VSyncManagerAgentTest, VsyncRSDistributorHandleTouchEvent, Function | MediumTest| Level0)
{
    int32_t touchStatus = TouchStatus::TOUCH_DOWN;
    int32_t touchCnt = 1;
    auto rsDistributor = vsyncManagerAgent_->rsVsyncDistributor_;
    vsyncManagerAgent_->VsyncRSDistributorHandleTouchEvent(touchStatus, touchCnt);
    vsyncManagerAgent_->rsVsyncDistributor_ = nullptr;
    vsyncManagerAgent_->VsyncRSDistributorHandleTouchEvent(touchStatus, touchCnt);
    vsyncManagerAgent_->rsVsyncDistributor_ = rsDistributor;
    ASSERT_NE(vsyncManagerAgent_->rsVsyncDistributor_, nullptr);
}

/*
 * Function: Initialize_Uninitialize
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test Initialize/Uninitialize changes manager reference
 */
HWTEST_F(VSyncManagerAgentTest, Initialize_Uninitialize, Function | MediumTest | Level0)
{
    auto agent = sptr<RSVsyncManagerAgent>::MakeSptr(nullptr, nullptr, nullptr);
    agent->Initialize(vsyncManager_);
    ASSERT_EQ(agent->SetPhaseOffset(0, 0), VSYNC_ERROR_OK);
    agent->Uninitialize();
    ASSERT_EQ(agent->SetPhaseOffset(0, 0), VSYNC_ERROR_API_FAILED);
}

/*
 * Function: CreateAppVsyncConnection_ParamOverload
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test CreateAppVsyncConnection VSyncConnParam overload
 */
HWTEST_F(VSyncManagerAgentTest, CreateAppVsyncConnection_ParamOverload, Function | MediumTest | Level0)
{
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    VSyncConnParam param;
    param.id = 1;
    param.windowNodeId = 10;
    param.screenId = 0;
    auto conn = vsyncManagerAgent_->CreateAppVsyncConnection("test", token, param);
    ASSERT_NE(conn, nullptr);
}

/*
 * Function: AddAppVsyncConnection_ParamOverload
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test AddAppVsyncConnection VSyncConnParam overload
 */
HWTEST_F(VSyncManagerAgentTest, AddAppVsyncConnection_ParamOverload, Function | MediumTest | Level0)
{
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    VSyncConnParam param;
    param.id = 2;
    param.windowNodeId = 20;
    param.screenId = 0;
    auto conn = vsyncManagerAgent_->CreateAppVsyncConnection("test", token, param);
    ASSERT_NE(conn, nullptr);
    auto appDistributor = vsyncManagerAgent_->appVSyncDistributor_;
    auto res = vsyncManagerAgent_->AddAppVsyncConnection(conn, param);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
    vsyncManagerAgent_->appVSyncDistributor_ = nullptr;
    res = vsyncManagerAgent_->AddAppVsyncConnection(conn, param);
    vsyncManagerAgent_->appVSyncDistributor_ = appDistributor;
    ASSERT_EQ(res, VSYNC_ERROR_API_FAILED);
}

/*
 * Function: SetPhaseOffset_Uninitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetPhaseOffset returns API_FAILED when agent is not initialized
 */
HWTEST_F(VSyncManagerAgentTest, SetPhaseOffset_Uninitialized, Function | MediumTest | Level0)
{
    auto agent = sptr<RSVsyncManagerAgent>::MakeSptr(nullptr, nullptr, nullptr);
    ASSERT_EQ(agent->SetPhaseOffset(0, 0), VSYNC_ERROR_API_FAILED);
}

/*
 * Function: GetVsyncSampler
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncSampler returns non-null sampler
 */
HWTEST_F(VSyncManagerAgentTest, GetVsyncSampler, Function | MediumTest | Level0)
{
    auto sampler = vsyncManagerAgent_->GetVsyncSampler();
    ASSERT_NE(sampler, nullptr);
}

/*
 * Function: GetSurfaceNodeLinkerIds_WithAndWithoutDistributor
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetSurfaceNodeLinkerIds returns empty when distributor is null
 */
HWTEST_F(VSyncManagerAgentTest, GetSurfaceNodeLinkerIds_WithAndWithoutDistributor, Function | MediumTest | Level0)
{
    auto appDistributor = vsyncManagerAgent_->appVSyncDistributor_;
    auto res = vsyncManagerAgent_->GetSurfaceNodeLinkerIds(0);
    vsyncManagerAgent_->appVSyncDistributor_ = nullptr;
    auto resNull = vsyncManagerAgent_->GetSurfaceNodeLinkerIds(0);
    vsyncManagerAgent_->appVSyncDistributor_ = appDistributor;
    ASSERT_EQ(resNull.size(), 0u);
}

/*
 * Function: GetRefreshRate
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetRefreshRate with and without rs distributor
 */
HWTEST_F(VSyncManagerAgentTest, GetRefreshRate, Function | MediumTest | Level0)
{
    auto rsDistributor = vsyncManagerAgent_->rsVsyncDistributor_;
    // Real rsVsyncDistributor_ has generatorRefreshRate_ == 0.
    auto res = vsyncManagerAgent_->GetRefreshRate();
    ASSERT_EQ(res, 0u);
    vsyncManagerAgent_->rsVsyncDistributor_ = nullptr;
    res = vsyncManagerAgent_->GetRefreshRate();
    vsyncManagerAgent_->rsVsyncDistributor_ = rsDistributor;
    ASSERT_EQ(res, 0u);
}

/*
 * Function: GetVsyncNameLinkerIds
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncNameLinkerIds with and without app distributor
 */
HWTEST_F(VSyncManagerAgentTest, GetVsyncNameLinkerIds, Function | MediumTest | Level0)
{
    auto appDistributor = vsyncManagerAgent_->appVSyncDistributor_;
    auto res = vsyncManagerAgent_->GetVsyncNameLinkerIds(1001, "test");
    ASSERT_TRUE(res.empty());
    vsyncManagerAgent_->appVSyncDistributor_ = nullptr;
    auto resNull = vsyncManagerAgent_->GetVsyncNameLinkerIds(1001, "test");
    vsyncManagerAgent_->appVSyncDistributor_ = appDistributor;
    ASSERT_TRUE(resNull.empty());
}

/*
 * Function: SetVsyncRateDiscountLTPS
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetVsyncRateDiscountLTPS with and without app distributor
 */
HWTEST_F(VSyncManagerAgentTest, SetVsyncRateDiscountLTPS, Function | MediumTest | Level0)
{
    auto appDistributor = vsyncManagerAgent_->appVSyncDistributor_;
    // Real distributor has no connection for this pid -> INVALID_ARGUMENTS.
    auto res = vsyncManagerAgent_->SetVsyncRateDiscountLTPS(1001, "test", 2);
    ASSERT_EQ(res, VSYNC_ERROR_INVALID_ARGUMENTS);
    vsyncManagerAgent_->appVSyncDistributor_ = nullptr;
    res = vsyncManagerAgent_->SetVsyncRateDiscountLTPS(1001, "test", 2);
    vsyncManagerAgent_->appVSyncDistributor_ = appDistributor;
    ASSERT_EQ(res, VSYNC_ERROR_API_FAILED);
}

HWTEST_F(VSyncManagerAgentTest, CreateVSyncGenerator_MultiScreenBranches, Function | MediumTest | Level0)
{
    auto& registry = VsyncAgentRegistry::GetInstance();
    const bool savedEnabled = registry.IsMultiScreenVsyncEnabled();
    const sptr<IVSyncManagerAgent> savedAgent = registry.GetAgent();

    // Multi-screen disabled: legacy singleton path.
    registry.SetMultiScreenVsyncEnabled(false);
    ASSERT_NE(CreateVSyncGenerator(1), nullptr);

    // Multi-screen enabled but no agent: returns null.
    registry.SetMultiScreenVsyncEnabled(true);
    registry.SetAgent(nullptr);
    ASSERT_EQ(CreateVSyncGenerator(1), nullptr);

    // Multi-screen enabled with a real agent: delegates to the agent's generator.
    registry.SetAgent(vsyncManagerAgent_);
    ASSERT_EQ(CreateVSyncGenerator(1), vsyncManagerAgent_->GetVsyncGenerator(1));

    // Restore registry state to avoid polluting other suites.
    registry.SetAgent(savedAgent);
    registry.SetMultiScreenVsyncEnabled(savedEnabled);
}

HWTEST_F(VSyncManagerAgentTest, Delegation_EmptyAgent, Function | MediumTest | Level0)
{
    auto agent = sptr<RSVsyncManagerAgent>::MakeSptr(nullptr, nullptr, nullptr);
    ASSERT_EQ(agent->GetVSyncPulse(), 0);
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
    ASSERT_EQ(agent->SetQosVSyncRateByConnId(1, 60), VSYNC_ERROR_API_FAILED);
    agent->SetThermalFrameRateLimit(60);
    std::vector<ListenerData> listenerData;
    int64_t rsVsyncCount = 0;
    ASSERT_EQ(agent->ChangeGeneratorRefreshRateModel(listenerData, 60, rsVsyncCount, 0), VSYNC_ERROR_API_FAILED);
    // SetPhaseOffset returns API_FAILED because manager_ is not initialized.
    ASSERT_EQ(agent->SetPhaseOffset(0, 0), VSYNC_ERROR_API_FAILED);
}

HWTEST_F(VSyncManagerAgentTest, GeneratorDelegation_Valid, Function | MediumTest | Level0)
{
    (void)vsyncManagerAgent_->GetVSyncPulse();
    (void)vsyncManagerAgent_->IsNeedAdaptiveAfterUpdateMode();
    (void)vsyncManagerAgent_->SetVSyncMode(VSYNC_MODE_LTPO);
    (void)vsyncManagerAgent_->SetVSyncMaxRefreshRate(120);
    (void)vsyncManagerAgent_->SetVSyncMaxTE(120);
    (void)vsyncManagerAgent_->SetVSyncMaxTE144(144);
    (void)vsyncManagerAgent_->SetVSyncPhaseByPulseNum(1);
    (void)vsyncManagerAgent_->GetVSyncMaxRefreshRate();
    (void)vsyncManagerAgent_->SetCurrentRefreshRate(60, 120);
    bool frameRateChanged = false;
    (void)vsyncManagerAgent_->DVSyncRateChanged(60, frameRateChanged, true);
    (void)vsyncManagerAgent_->GetVSyncOffset();
    ASSERT_EQ(vsyncManagerAgent_->SetPhaseOffset(0, 0), VSYNC_ERROR_OK);
    (void)vsyncManagerAgent_->SetQosVSyncRateByConnId(1, 60);
    vsyncManagerAgent_->SetThermalFrameRateLimit(60);

    // Cover the inner loop of ChangeGeneratorRefreshRateModel (non-empty/empty rates, app/rs, offset).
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
    listenerData.push_back(ListenerData());
    int64_t rsVsyncCount = 0;
    (void)vsyncManagerAgent_->ChangeGeneratorRefreshRateModel(listenerData, 60, rsVsyncCount, 0);
}

HWTEST_F(VSyncManagerAgentTest, GetVsyncGenerator_GetVsyncAppDistributor, Function | MediumTest | Level0)
{
    ASSERT_NE(vsyncManagerAgent_->GetVsyncGenerator(), nullptr);
    ASSERT_NE(vsyncManagerAgent_->GetVsyncAppDistributor(), nullptr);
    auto emptyAgent = sptr<RSVsyncManagerAgent>::MakeSptr(nullptr, nullptr, nullptr);
    ASSERT_EQ(emptyAgent->GetVsyncGenerator(), nullptr);
    ASSERT_EQ(emptyAgent->GetVsyncAppDistributor(), nullptr);
}

HWTEST_F(VSyncManagerAgentTest, InitializeUninitialize_ManagerRef, Function | MediumTest | Level0)
{
    auto agent = sptr<RSVsyncManagerAgent>::MakeSptr(nullptr, nullptr, nullptr);
    agent->Initialize(vsyncManager_);
    ASSERT_NE(agent->manager_.promote(), nullptr);
    agent->Uninitialize();
    ASSERT_EQ(agent->manager_.promote(), nullptr);
}

HWTEST_F(VSyncManagerAgentTest, MigrateAppVsyncConnection, Function | MediumTest | Level0)
{
    // The single-screen RSVsyncManagerAgent does not support cross-screen migration; it always
    // returns VSYNC_ERROR_NOT_SUPPORT regardless of the arguments. The success path is covered by
    // MultiVsyncManagerAgentTest.MigrateAppVsyncConnection.
    ASSERT_EQ(vsyncManagerAgent_->MigrateAppVsyncConnection(nullptr, 1), VSYNC_ERROR_NOT_SUPPORT);
    sptr<VSyncConnection> conn = new VSyncConnection(nullptr, "MigrateConn");
    ASSERT_EQ(vsyncManagerAgent_->MigrateAppVsyncConnection(conn, 1), VSYNC_ERROR_NOT_SUPPORT);
}

HWTEST_F(VSyncManagerAgentTest, SetPhaseOffset_NullControllers, Function | MediumTest | Level0)
{
    auto manager = sptr<RSVsyncManager>::MakeSptr();
    ASSERT_TRUE(manager->init(screenManager_));
    auto agent = sptr<RSVsyncManagerAgent>::MakeSptr(manager->vsyncGenerator_, nullptr, nullptr);
    agent->Initialize(manager);

    manager->appVSyncController_ = nullptr;
    manager->rsVSyncController_ = nullptr;
    ASSERT_EQ(agent->SetPhaseOffset(0, 0), VSYNC_ERROR_OK);

    // vsyncGenerator_ null makes ChangeGeneratorRefreshRateModel bail out early.
    std::vector<ListenerData> listenerData;
    int64_t rsVsyncCount = 0;
    auto emptyGenAgent = sptr<RSVsyncManagerAgent>::MakeSptr(nullptr, nullptr, nullptr);
    emptyGenAgent->Initialize(manager);
    ASSERT_EQ(emptyGenAgent->ChangeGeneratorRefreshRateModel(listenerData, 60, rsVsyncCount, 0),
        VSYNC_ERROR_API_FAILED);
    // Generator present but manager not set: the second operand of the null guard applies.
    auto noMgrAgent = sptr<RSVsyncManagerAgent>::MakeSptr(manager->vsyncGenerator_, nullptr, nullptr);
    ASSERT_EQ(noMgrAgent->ChangeGeneratorRefreshRateModel(listenerData, 60, rsVsyncCount, 0),
        VSYNC_ERROR_API_FAILED);
}

HWTEST_F(VSyncManagerAgentTest, VSyncConnection_MigrateToScreen_WithAgent, Function | MediumTest | Level0)
{
    // MigrateToScreen delegates to the bound agent. With the single-screen agent it returns
    // VSYNC_ERROR_NOT_SUPPORT, so the bind type must stay unchanged (not promoted to FIXED_SCREEN).
    sptr<VSyncConnection> conn = new VSyncConnection(nullptr, "MigrateConn");
    conn->SetAgent(vsyncManagerAgent_);
    conn->SetConnectionBindType(ConnectionBindType::MAIN_SCREEN);
    ASSERT_EQ(conn->MigrateToScreen(1), VSYNC_ERROR_NOT_SUPPORT);
    ASSERT_EQ(conn->bindType_, ConnectionBindType::MAIN_SCREEN);
}
} // namespace
} // namespace Rosen
} // namespace OHOS
