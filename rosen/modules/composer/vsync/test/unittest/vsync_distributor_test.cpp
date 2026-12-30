/*
 * Copyright (c) 2021 Huawei Device Co., Ltd.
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
#include <gtest/gtest.h>
#include "vsync_distributor.h"
#include "vsync_controller.h"
#include "vsync_iconnection_token.h"
#include "dvsync.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
class VSyncDistributorTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();

    static inline sptr<VSyncController> vsyncController = nullptr;
    static inline sptr<VSyncDistributor> vsyncDistributor = nullptr;
    static inline sptr<VSyncGenerator> vsyncGenerator = nullptr;
    static inline sptr<VSyncConnection> vsyncConnection = nullptr;
    static constexpr const int32_t WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS = 2;
private:
    void InitConnParam(sptr<VSyncConnection> vsyncConnection, bool isRequestWithTimestampOnly,
        bool triggerThisTime, int64_t addTime, bool rate);
};

void VSyncDistributorTest::InitConnParam(sptr<VSyncConnection> vsyncConnection, bool isRequestWithTimestampOnly,
    bool triggerThisTime, int64_t addTime, bool rate)
{
    vsyncConnection->isRequestWithTimestampOnly_ = isRequestWithTimestampOnly; // reset
    vsyncConnection->triggerThisTime_ = triggerThisTime;
    if (addTime != -1) {
        EXPECT_EQ(vsyncConnection->AddRequestVsyncTimestamp(addTime), true);
    }
    vsyncConnection->rate_ = rate;
}

void VSyncDistributorTest::SetUpTestCase()
{
    vsyncGenerator = CreateVSyncGenerator();
    vsyncController = new VSyncController(vsyncGenerator, 0);
    vsyncDistributor = new VSyncDistributor(vsyncController, "VSyncConnection");
    vsyncConnection = new VSyncConnection(vsyncDistributor, "VSyncConnection");
}

void VSyncDistributorTest::TearDownTestCase()
{
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
    vsyncGenerator = nullptr;
    DestroyVSyncGenerator();
    vsyncController = nullptr;
    vsyncDistributor = nullptr;
    vsyncConnection = nullptr;
}

void RequestNativeVSyncCallbackTest() {};
namespace {
/*
* Function: AddConnection001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call AddConnection
 */
HWTEST_F(VSyncDistributorTest, AddConnection001, Function | MediumTest| Level3)
{
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->AddConnection(nullptr), VSYNC_ERROR_NULLPTR);
}

/*
* Function: AddConnection002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call AddConnection
 */
HWTEST_F(VSyncDistributorTest, AddConnection002, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->AddConnection(conn), VSYNC_ERROR_OK);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->AddConnection(conn), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
}

/*
* Function: AddConnection003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call AddConnection
 */
HWTEST_F(VSyncDistributorTest, AddConnection003, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    conn->proxyPid_ = 65537; // MAX PID = 65536
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->AddConnection(conn), VSYNC_ERROR_API_FAILED);
}

/*
* Function: RemoveConnection001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call RemoveConnection
 */
HWTEST_F(VSyncDistributorTest, RemoveConnection001, Function | MediumTest| Level3)
{
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->RemoveConnection(nullptr), VSYNC_ERROR_NULLPTR);
}

/*
* Function: RemoveConnection002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call RemoveConnection
 */
HWTEST_F(VSyncDistributorTest, RemoveConnection002, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_INVALID_ARGUMENTS);
}

/*
* Function: RemoveConnection003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call RemoveConnection
 */
HWTEST_F(VSyncDistributorTest, RemoveConnection003, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    VSyncDistributorTest::vsyncDistributor->AddConnection(conn);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
}

/*
 * @tc.name: CheckVsyncReceivedAndGetRelTs001
 * @tc.desc: Test For CheckVsyncReceivedAndGetRelTs
 * @tc.type: FUNC
 * @tc.require: issueIC989U
 */
HWTEST_F(VSyncDistributorTest, CheckVsyncReceivedAndGetRelTs001, Function | MediumTest| Level3)
{
    uint64_t timestamp = 10;
    auto res = VSyncDistributorTest::vsyncDistributor->CheckVsyncReceivedAndGetRelTs(timestamp);
    ASSERT_EQ(res, timestamp);
}

/*
* Function: RequestNextVSync001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call RequestNextVSync
 */
HWTEST_F(VSyncDistributorTest, RequestNextVSync001, Function | MediumTest| Level3)
{
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->RequestNextVSync(nullptr), VSYNC_ERROR_NULLPTR);
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

/*
* Function: RequestNextVSync002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call RequestNextVSync
 */
HWTEST_F(VSyncDistributorTest, RequestNextVSync002, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->RequestNextVSync(conn), VSYNC_ERROR_INVALID_ARGUMENTS);
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

/*
* Function: RequestNextVSync003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call RequestNextVSync
 */
HWTEST_F(VSyncDistributorTest, RequestNextVSync003, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    VSyncDistributorTest::vsyncDistributor->AddConnection(conn);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->RequestNextVSync(conn), VSYNC_ERROR_OK);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

/*
* Function: RequestNextVSync004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call RequestNextVSync
 */
HWTEST_F(VSyncDistributorTest, RequestNextVSync004, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    VSyncDistributorTest::vsyncDistributor->AddConnection(conn);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->RequestNextVSync(conn, "unknown", 0), VSYNC_ERROR_OK);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

/*
* Function: RequestNextVSync005
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call RequestNextVSync
 */
HWTEST_F(VSyncDistributorTest, RequestNextVSync005, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    VSyncDistributorTest::vsyncDistributor->AddConnection(conn);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->RequestNextVSync(conn, "UrgentSelfdrawing", 0), VSYNC_ERROR_OK);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

/*
* Function: RequestNextVSync006
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call RequestNextVSync
 */
HWTEST_F(VSyncDistributorTest, RequestNextVSync006, Function | MediumTest| Level3)
{
    bool isRs = vsyncDistributor->isRs_;
    {
        vsyncDistributor->isRs_ = true;
        sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "rs");
        vsyncDistributor->AddConnection(conn);
        EXPECT_EQ(vsyncDistributor->RequestNextVSync(conn, "rs", 0, 1000000000), VSYNC_ERROR_OK);
        EXPECT_EQ(conn->requestVsyncTimestamp_.size(), 1);
        EXPECT_EQ(vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
        sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
    }

    {
        vsyncDistributor->isRs_ = false;
        sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "Nors");
        vsyncDistributor->AddConnection(conn);
        EXPECT_EQ(vsyncDistributor->RequestNextVSync(conn, "Nors", 0, 1000000000), VSYNC_ERROR_OK);
        EXPECT_EQ(conn->requestVsyncTimestamp_.size(), 0);
        EXPECT_EQ(vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
        sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
    }
    vsyncDistributor->isRs_ = isRs;
}

/*
* Function: SetVSyncRate001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call SetVSyncRate
 */
HWTEST_F(VSyncDistributorTest, SetVSyncRate001, Function | MediumTest| Level3)
{
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->SetVSyncRate(0, nullptr), VSYNC_ERROR_INVALID_ARGUMENTS);
}

/*
* Function: SetVSyncRate002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call SetVSyncRate
 */
HWTEST_F(VSyncDistributorTest, SetVSyncRate002, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->SetVSyncRate(1, conn), VSYNC_ERROR_INVALID_ARGUMENTS);
}

/*
* Function: SetVSyncRate003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call SetVSyncRate
 */
HWTEST_F(VSyncDistributorTest, SetVSyncRate003, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    VSyncDistributorTest::vsyncDistributor->AddConnection(conn);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->SetVSyncRate(1, conn), VSYNC_ERROR_OK);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
}

/*
* Function: SetVSyncRate004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call SetVSyncRate
 */
HWTEST_F(VSyncDistributorTest, SetVSyncRate004, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    VSyncDistributorTest::vsyncDistributor->AddConnection(conn);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->SetVSyncRate(1, conn), VSYNC_ERROR_OK);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->SetVSyncRate(1, conn), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
}

/*
* Function: SetHighPriorityVSyncRate001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call SetHighPriorityVSyncRate with abnormal parameters and check ret
 */
HWTEST_F(VSyncDistributorTest, SetHighPriorityVSyncRate001, Function | MediumTest| Level3)
{
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->SetHighPriorityVSyncRate(0, nullptr),
              VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->SetHighPriorityVSyncRate(1, nullptr),
              VSYNC_ERROR_INVALID_ARGUMENTS);
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->SetHighPriorityVSyncRate(1, conn), VSYNC_ERROR_INVALID_ARGUMENTS);
}

/*
* Function: SetHighPriorityVSyncRate002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call SetHighPriorityVSyncRate with normal parameters and check ret
 */
HWTEST_F(VSyncDistributorTest, SetHighPriorityVSyncRate002, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    VSyncDistributorTest::vsyncDistributor->AddConnection(conn);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->SetHighPriorityVSyncRate(1, conn), VSYNC_ERROR_OK);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->SetHighPriorityVSyncRate(1, conn), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->SetHighPriorityVSyncRate(2, conn), VSYNC_ERROR_OK);
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
}

/*
* Function: SetFrameIsRender001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call SetFrameIsRender with render is true
 */
HWTEST_F(VSyncDistributorTest, SetFrameIsRender001, Function | MediumTest| Level3)
{
    VSyncDistributorTest::vsyncDistributor->SetFrameIsRender(true);
}

/*
* Function: SetFrameIsRender002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call SetFrameIsRender with render is false
 */
HWTEST_F(VSyncDistributorTest, SetFrameIsRender002, Function | MediumTest| Level3)
{
    VSyncDistributorTest::vsyncDistributor->SetFrameIsRender(false);
}

/*
* Function: GetRealTimeOffsetOfDvsync001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call GetRealTimeOffsetOfDvsync
 */
HWTEST_F(VSyncDistributorTest, GetRealTimeOffsetOfDvsync001, Function | MediumTest| Level3)
{
    int64_t time = 1000;
    int64_t preTime = 0;
    uint64_t offset = VSyncDistributorTest::vsyncDistributor->GetRealTimeOffsetOfDvsync(time, preTime);
    ASSERT_EQ(offset, 0);
}

/*
* Function: UpdatePendingReferenceTime001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call UpdatePendingReferenceTime
 */
HWTEST_F(VSyncDistributorTest, UpdatePendingReferenceTime001, Function | MediumTest| Level3)
{
    int64_t timeStamp = 0;
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    auto res = VSyncDistributorTest::vsyncDistributor->SetUiDvsyncSwitch(true, conn);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
    VSyncDistributorTest::vsyncDistributor->UpdatePendingReferenceTime(timeStamp);
}

/*
* Function: SetHardwareTaskNum001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call SetHardwareTaskNum
 */
HWTEST_F(VSyncDistributorTest, SetHardwareTaskNum001, Function | MediumTest| Level3)
{
    uint32_t num = 0;
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    auto res = VSyncDistributorTest::vsyncDistributor->SetUiDvsyncSwitch(true, conn);
    VSyncDistributorTest::vsyncDistributor->SetHardwareTaskNum(num);
    VSyncDistributorTest::vsyncDistributor->SetTaskEndWithTime(0);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
}

/*
* Function: GetUiCommandDelayTime001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call GetUiCommandDelayTime
 */
HWTEST_F(VSyncDistributorTest, GetUiCommandDelayTime001, Function | MediumTest| Level3)
{
    vsyncDistributor->isRs_ = false;
    VSyncDistributorTest::vsyncDistributor->GetUiCommandDelayTime();
    ASSERT_EQ(vsyncDistributor->isRs_, false);
}

/*
* Function: SetUiDvsyncConfig001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call SetUiDvsyncConfig
 */
HWTEST_F(VSyncDistributorTest, SetUiDvsyncConfig001, Function | MediumTest| Level3)
{
    uint32_t bufferCount = 2;
    std::vector<std::string> rsDvsyncAnimationList {};
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->SetUiDvsyncConfig(bufferCount, false, false,
        rsDvsyncAnimationList), VSYNC_ERROR_OK);
}

/*
* Function: SetUiDvsyncConfig002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call SetUiDvsyncConfig
 */
HWTEST_F(VSyncDistributorTest, SetUiDvsyncConfig002, Function | MediumTest| Level3)
{
    uint32_t bufferCount = 2;
    std::vector<std::string> rsDvsyncAnimationList = {"APP_SWIPER_FLING", "ABILITY_OR_PAGE_SWITCH"};
    ASSERT_EQ(VSyncDistributorTest::vsyncDistributor->SetUiDvsyncConfig(bufferCount, false, false,
        rsDvsyncAnimationList), VSYNC_ERROR_OK);
}

/*
* Function: SetUiDvsyncSwitchTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call SetUiDvsyncSwitch
 */
HWTEST_F(VSyncDistributorTest, SetUiDvsyncSwitchTest, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    ASSERT_EQ(conn->SetUiDvsyncSwitch(true), VSYNC_ERROR_OK);
    ASSERT_EQ(conn->SetUiDvsyncSwitch(false), VSYNC_ERROR_OK);
    ASSERT_EQ(conn->SetUiDvsyncSwitch(true, FromWhom::INNER), VSYNC_ERROR_OK);
    ASSERT_EQ(conn->SetUiDvsyncSwitch(false, FromWhom::API), VSYNC_ERROR_OK);
}

/*
* Function: SetUiDvsyncConfigTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call SetUiDvsyncConfig
 */
HWTEST_F(VSyncDistributorTest, SetUiDvsyncConfigTest, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    std::vector<std::string> rsDvsyncAnimationList {};
    ASSERT_EQ(conn->SetUiDvsyncConfig(1, false, false, rsDvsyncAnimationList), VSYNC_ERROR_OK);
}

/*
* Function: SetUiDvsyncConfigTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call SetUiDvsyncConfig
 */
HWTEST_F(VSyncDistributorTest, SetUiDvsyncConfigTest001, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "VSyncDistributorTest");
    std::vector<std::string> rsDvsyncAnimationList = {"APP_SWIPER_FLING", "ABILITY_OR_PAGE_SWITCH"};
    ASSERT_EQ(conn->SetUiDvsyncConfig(1, false, false, rsDvsyncAnimationList), VSYNC_ERROR_OK);
}

/*
* Function: AddConnectionOverFlowTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call AddConnection over 256 times
 */
HWTEST_F(VSyncDistributorTest, AddConnectionOverFlowTest, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    for (int i = 0; i < 257; i++) { // add 257 connections
        sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "WM_" + std::to_string(i+1));
        ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_OK);
        conns.emplace_back(conn);
    }
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "WM_1234");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_API_FAILED);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
}

/*
* Function: OnVSyncTriggerTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test OnVSyncTrigger
 */
HWTEST_F(VSyncDistributorTest, OnVSyncTriggerTest001, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    for (int i = 0; i < 10; i++) { // add 10 connections
        sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "WM_" + std::to_string(i+1));
        ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_OK);
        conns.emplace_back(conn);
    }
    vsyncDistributor->OnVSyncTrigger(1000000000, 8333333, 120, VSYNC_MODE_LTPO, 360);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
}

/*
* Function: OnVSyncTriggerTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test OnVSyncTrigger
 */
HWTEST_F(VSyncDistributorTest, OnVSyncTriggerTest002, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    for (int i = 0; i < 10; i++) { // add 10 connections
        sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "WM_" + std::to_string(i+1));
        ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_OK);
        conns.emplace_back(conn);
    }
    vsyncDistributor->OnVSyncTrigger(1000000000, -8333333, 120, VSYNC_MODE_LTPO, 360);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
}

/*
* Function: OnVSyncTriggerTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test OnVSyncTrigger
 */
HWTEST_F(VSyncDistributorTest, OnVSyncTriggerTest003, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    for (int i = 0; i < 10; i++) { // add 10 connections
        sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "WM_" + std::to_string(i+1));
        ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_OK);
        conns.emplace_back(conn);
    }
    vsyncDistributor->OnVSyncTrigger(1000000000, 8333333, 120, VSYNC_MODE_LTPS, 360);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
}

/*
* Function: OnVSyncTriggerTest004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test OnVSyncTrigger
 */
HWTEST_F(VSyncDistributorTest, OnVSyncTriggerTest004, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;

    sptr<VSyncConnection> conn1 = new VSyncConnection(vsyncDistributor, "Test_1");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn1, 1), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncDistributor->RequestNextVSync(conn1, "Test_1"), GSERROR_OK);
    conns.emplace_back(conn1);

    sptr<VSyncConnection> conn2 = new VSyncConnection(vsyncDistributor, "Test_2");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn2, 1), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncDistributor->RequestNextVSync(conn2, "Test_2", 0, 100000000), GSERROR_OK);
    conns.emplace_back(conn2);

    sptr<VSyncConnection> conn3 = new VSyncConnection(vsyncDistributor, "Test_3");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn3, 1), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncDistributor->RequestNextVSync(conn3, "Test_3"), GSERROR_OK);
    ASSERT_EQ(vsyncDistributor->RequestNextVSync(conn3, "Test_3", 0, 100000000), GSERROR_OK);
    conns.emplace_back(conn3);

    sptr<VSyncConnection> conn4 = new VSyncConnection(vsyncDistributor, "Test_4");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn4, 1), VSYNC_ERROR_OK);
    conns.emplace_back(conn4);

    VSyncMode vsyncMode = vsyncDistributor->vsyncMode_; // record
    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPO;
    vsyncDistributor->OnVSyncTrigger(1000000000, 8333333, 120, VSYNC_MODE_LTPO, 360);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
    vsyncDistributor->vsyncMode_ = vsyncMode;
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

/**
 * Function: OnVSyncTriggerTest005
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test OnVSyncTrigger
 */
HWTEST_F(VSyncDistributorTest, OnVSyncTriggerTest005, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;

    sptr<VSyncConnection> conn1 = new VSyncConnection(vsyncDistributor, "Test_1");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn1, 1), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncDistributor->RequestNextVSync(conn1, "Test_1"), GSERROR_OK);
    conn1->rate_ = 60;
    conns.emplace_back(conn1);

    sptr<VSyncConnection> conn2 = new VSyncConnection(vsyncDistributor, "Test_2");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn2, 1), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncDistributor->RequestNextVSync(conn2, "Test_2", 0, 100000000), GSERROR_OK);
    conn2->rate_ = 120;
    conns.emplace_back(conn2);

    sptr<VSyncConnection> conn3 = new VSyncConnection(vsyncDistributor, "Test_3");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn3, 1), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncDistributor->RequestNextVSync(conn3, "Test_3"), GSERROR_OK);
    ASSERT_EQ(vsyncDistributor->RequestNextVSync(conn3, "Test_3", 0, 100000000), GSERROR_OK);
    conn3->rate_ = 0;
    conns.emplace_back(conn3);

    sptr<VSyncConnection> conn4 = new VSyncConnection(vsyncDistributor, "Test_4");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn4, 1), VSYNC_ERROR_OK);
    conn4->rate_ = 30;
    conns.emplace_back(conn4);

    sptr<VSyncConnection> conn5 = new VSyncConnection(vsyncDistributor, "Test_5");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn5, 1), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncDistributor->RequestNextVSync(conn5, "Test_5", 0, 1100000000), GSERROR_OK);
    conn5->rate_ = 30;
    conns.emplace_back(conn5);

    VSyncMode vsyncMode = vsyncDistributor->vsyncMode_; // record
    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPO;
    vsyncDistributor->OnVSyncTrigger(1000000000, 8333333, 120, vsyncDistributor->vsyncMode_, 360);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
    vsyncDistributor->vsyncMode_ = vsyncMode;
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

/**
 * Function: OnVSyncTriggerTest006
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test OnVSyncTrigger
 */
HWTEST_F(VSyncDistributorTest, OnVSyncTriggerTest006, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;

    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "rs");
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, false); // should inited to false
    EXPECT_EQ(conn->AddRequestVsyncTimestamp(1000000000), true);
    conn->rate_ = 0;
    ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncDistributor->RequestNextVSync(conn, "Test_6", 0, 1000000000), GSERROR_OK);
    conns.emplace_back(conn);

    VSyncMode vsyncMode = vsyncDistributor->vsyncMode_; // record
    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPO;
    vsyncDistributor->OnVSyncTrigger(1000000000, 8333333, 120, vsyncDistributor->vsyncMode_, 360);
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, false);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
    vsyncDistributor->vsyncMode_ = vsyncMode;
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

/**
 * Function: OnVSyncTriggerTest007
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test OnVSyncTrigger
 */
HWTEST_F(VSyncDistributorTest, OnVSyncTriggerTest007, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "rs");
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, false); // should inited to false
    EXPECT_EQ(conn->AddRequestVsyncTimestamp(1000000000), true);
    conn->rate_ = 0;

    ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_OK);
    conns.emplace_back(conn);
    VSyncMode vsyncMode = vsyncDistributor->vsyncMode_; // record
    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPO;
    vsyncDistributor->OnVSyncTrigger(1000000000, 8333333, 120, vsyncDistributor->vsyncMode_, 360);
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, true);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
    vsyncDistributor->vsyncMode_ = vsyncMode;
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

/**
 * Function: OnVSyncTriggerTest008
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test OnVSyncTrigger
 */
HWTEST_F(VSyncDistributorTest, OnVSyncTriggerTest008, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "rs");
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, false); // should inited to false

    conn->rate_ = -1;
    conn->highPriorityState_ = false;

    ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_OK);
    conns.emplace_back(conn);

    VSyncMode vsyncMode = vsyncDistributor->vsyncMode_; // record
    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPS;
    vsyncDistributor->OnVSyncTrigger(1000000000, 8333333, 120, vsyncDistributor->vsyncMode_, 360);
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, false);

    EXPECT_EQ(conn->AddRequestVsyncTimestamp(1000000000), true);
    vsyncDistributor->OnVSyncTrigger(1000000000, 8333333, 120, vsyncDistributor->vsyncMode_, 360);
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, true);

    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
    vsyncDistributor->vsyncMode_ = vsyncMode;
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

/**
 * Function: OnVSyncTriggerTest009
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test OnVSyncTrigger
 */
HWTEST_F(VSyncDistributorTest, OnVSyncTriggerTest009, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "rs");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_OK);
    conns.emplace_back(conn);
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, false); // should inited to false
    VSyncMode vsyncMode = vsyncDistributor->vsyncMode_; // record
    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPO;

    InitConnParam(conn, false, true, 1000000000, 1);
    vsyncDistributor->OnVSyncTrigger(1000000000, 8333333, 120, vsyncDistributor->vsyncMode_, 360);
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, false);
    conn->requestVsyncTimestamp_.clear();

    InitConnParam(conn, false, true, 1000000000, -1);
    vsyncDistributor->OnVSyncTrigger(1000000000, 8333333, 120, vsyncDistributor->vsyncMode_, 360);
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, false);
    conn->requestVsyncTimestamp_.clear();

    InitConnParam(conn, false, true, -1, 1);
    vsyncDistributor->OnVSyncTrigger(1000000000, 8333333, 120, vsyncDistributor->vsyncMode_, 360);
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, false);
    conn->requestVsyncTimestamp_.clear();

    InitConnParam(conn, false, true, -1, -1);
    vsyncDistributor->OnVSyncTrigger(1000000000, 8333333, 120, vsyncDistributor->vsyncMode_, 360);
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, false);
    conn->requestVsyncTimestamp_.clear();

    InitConnParam(conn, false, false, -1, 1);
    vsyncDistributor->OnVSyncTrigger(1000000000, 8333333, 120, vsyncDistributor->vsyncMode_, 360);
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, false);
    conn->requestVsyncTimestamp_.clear();

    InitConnParam(conn, false, false, -1, -1);
    vsyncDistributor->OnVSyncTrigger(1000000000, 8333333, 120, vsyncDistributor->vsyncMode_, 360);
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, false);
    conn->requestVsyncTimestamp_.clear();

    InitConnParam(conn, false, false, 1000000000, 1);
    vsyncDistributor->OnVSyncTrigger(1000000000, 8333333, 120, vsyncDistributor->vsyncMode_, 360);
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, true);
    conn->requestVsyncTimestamp_.clear();

    InitConnParam(conn, false, false, 1000000000, -1);
    vsyncDistributor->OnVSyncTrigger(1000000000, 8333333, 120, vsyncDistributor->vsyncMode_, 360);
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, true);
    conn->requestVsyncTimestamp_.clear();

    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
    vsyncDistributor->vsyncMode_ = vsyncMode;
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

/**
 * Function: OnVSyncTriggerTest010
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test OnVSyncTrigger
 */
HWTEST_F(VSyncDistributorTest, OnVSyncTriggerTest010, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "rs");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_OK);
    conns.emplace_back(conn);
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, false); // should inited to false
    VSyncMode vsyncMode = vsyncDistributor->vsyncMode_; // record
    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPS;

    conn->highPriorityState_ = true;
    conn->highPriorityRate_ = 1;
    conn->rate_ = 0;
    conn->triggerThisTime_ = false;
    EXPECT_EQ(conn->AddRequestVsyncTimestamp(1000000000), true);
    vsyncDistributor->OnVSyncTrigger(1000000000, 8333333, 120, vsyncDistributor->vsyncMode_, 360);
    EXPECT_EQ(conn->isRequestWithTimestampOnly_, true);
    conn->requestVsyncTimestamp_.clear();
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
    vsyncDistributor->vsyncMode_ = vsyncMode;
}

/*
* Function: SetQosVSyncRateByPidTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetQosVSyncRateByPid
 */
HWTEST_F(VSyncDistributorTest, SetQosVSyncRateByPidTest001, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    for (int i = 0; i < 10; i++) { // add 10 connections
        sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "WM_" + std::to_string(i+1));
        ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_OK);
        conns.emplace_back(conn);
    }
    ASSERT_EQ(vsyncDistributor->SetQosVSyncRateByPid(0, 2, false), VSYNC_ERROR_OK);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
}

/*
* Function: SetQosVSyncRateByPidTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetQosVSyncRateByPid
 */
HWTEST_F(VSyncDistributorTest, SetQosVSyncRateByPidTest002, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    for (int i = 0; i < 10; i++) { // add 10 connections
        sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "WM_" + std::to_string(i+1));
        ASSERT_EQ(vsyncDistributor->AddConnection(conn), VSYNC_ERROR_OK);
        conns.emplace_back(conn);
    }
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn), VSYNC_ERROR_OK);
    conns.emplace_back(conn);
    ASSERT_EQ(vsyncDistributor->SetQosVSyncRateByPid(0, 1, false), VSYNC_ERROR_INVALID_ARGUMENTS);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
}

/*
* Function: SetQosVSyncRateByPidTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetQosVSyncRateByPid
 */
HWTEST_F(VSyncDistributorTest, SetQosVSyncRateByPidTest003, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    for (int i = 0; i < 10; i++) { // add 10 connections
        sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "WM_" + std::to_string(i+1));
        ASSERT_EQ(vsyncDistributor->AddConnection(conn), VSYNC_ERROR_OK);
        conns.emplace_back(conn);
    }
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn), VSYNC_ERROR_OK);
    conns.emplace_back(conn);
    ASSERT_EQ(vsyncDistributor->SetQosVSyncRateByPid(0, 2, true), VSYNC_ERROR_INVALID_ARGUMENTS);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
}

/*
* Function: SetQosVSyncRateByPidTest004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetQosVSyncRateByPid
 */
HWTEST_F(VSyncDistributorTest, SetQosVSyncRateByPidTest004, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    for (int i = 0; i < 10; i++) { // add 10 connections
        sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "WM_" + std::to_string(i+1));
        ASSERT_EQ(vsyncDistributor->AddConnection(conn), VSYNC_ERROR_OK);
        conns.emplace_back(conn);
    }
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn), VSYNC_ERROR_OK);
    conns.emplace_back(conn);
    ASSERT_EQ(vsyncDistributor->SetQosVSyncRateByPid(0, 1, true), VSYNC_ERROR_INVALID_ARGUMENTS);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
}

/*
* Function: SetQosVSyncRateByPidTest005
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetQosVSyncRateByPid
 */
HWTEST_F(VSyncDistributorTest, SetQosVSyncRateByPidTest005, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    for (int i = 0; i < 10; i++) { // add 10 connections
        sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "WM_" + std::to_string(i+1));
        ASSERT_EQ(vsyncDistributor->AddConnection(conn), VSYNC_ERROR_OK);
        conns.emplace_back(conn);
    }
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn), VSYNC_ERROR_OK);
    conns.emplace_back(conn);
    ASSERT_EQ(vsyncDistributor->SetQosVSyncRateByPid(1, 1, true), VSYNC_ERROR_OK);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
}

/*
* Function: SetQosVSyncRateByPidTest006
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetQosVSyncRateByPid
 */
HWTEST_F(VSyncDistributorTest, SetQosVSyncRateByPidTest006, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    for (int i = 0; i < 10; i++) { // add 10 connections
        sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "WM_" + std::to_string(i+1));
        ASSERT_EQ(vsyncDistributor->AddConnection(conn), VSYNC_ERROR_OK);
        ASSERT_EQ(vsyncDistributor->SetHighPriorityVSyncRate(1, conn), VSYNC_ERROR_OK);
        conns.emplace_back(conn);
    }
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn), VSYNC_ERROR_OK);
    conns.emplace_back(conn);
    ASSERT_EQ(vsyncDistributor->SetQosVSyncRateByPid(1, 1, true), VSYNC_ERROR_OK);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
}

/*
* Function: SetQosVSyncRateTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetQosVSyncRate
 */
HWTEST_F(VSyncDistributorTest, SetQosVSyncRateTest001, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    for (int i = 0; i < 10; i++) { // add 10 connections
        sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "WM_" + std::to_string(i+1));
        ASSERT_EQ(vsyncDistributor->AddConnection(conn), VSYNC_ERROR_OK);
        ASSERT_EQ(vsyncDistributor->SetHighPriorityVSyncRate(1, conn), VSYNC_ERROR_OK);
        conns.emplace_back(conn);
    }
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn), VSYNC_ERROR_OK);
    conns.emplace_back(conn);
    ASSERT_EQ(vsyncDistributor->SetQosVSyncRate(0xffffffffff, 1, true), VSYNC_ERROR_INVALID_ARGUMENTS);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
}

/*
* Function: SetQosVSyncRateTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetQosVSyncRate
 */
HWTEST_F(VSyncDistributorTest, SetQosVSyncRateTest002, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    for (int i = 0; i < 10; i++) { // add 10 connections
        sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "WM_" + std::to_string(i+1));
        ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_OK);
        ASSERT_EQ(vsyncDistributor->SetHighPriorityVSyncRate(1, conn), VSYNC_ERROR_OK);
        conns.emplace_back(conn);
    }
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn), VSYNC_ERROR_OK);
    conns.emplace_back(conn);
    ASSERT_EQ(vsyncDistributor->SetQosVSyncRate(0x1ffffffff, 1, true), VSYNC_ERROR_OK);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
}

/*
* Function: SetQosVSyncRateTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetQosVSyncRate
 */
HWTEST_F(VSyncDistributorTest, SetQosVSyncRateTest003, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    for (int i = 0; i < 10; i++) { // add 10 connections
        sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "WM_" + std::to_string(i+1));
        ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_OK);
        conns.emplace_back(conn);
    }
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn), VSYNC_ERROR_OK);
    conns.emplace_back(conn);
    ASSERT_EQ(vsyncDistributor->SetQosVSyncRate(0x1ffffffff, 1, true), VSYNC_ERROR_OK);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }
}

/*
* Function: SetQosVSyncRateByPidPublicTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetQosVSyncRateByPidPublic
 */
HWTEST_F(VSyncDistributorTest, SetQosVSyncRateByPidPublicTest001, Function | MediumTest| Level3)
{
    std::vector<sptr<VSyncConnection>> conns;
    for (int i = 0; i < 10; i++) { // add 10 connections
        sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "WM_" + std::to_string(i+1));
        ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_OK);
        conns.emplace_back(conn);
    }
    ASSERT_EQ(vsyncDistributor->SetQosVSyncRateByPidPublic(0, 1, false), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncDistributor->SetQosVSyncRateByPidPublic(0, 2, false), VSYNC_ERROR_OK);
    for (int i = 0; i < conns.size(); i++) {
        ASSERT_EQ(vsyncDistributor->RemoveConnection(conns[i]), VSYNC_ERROR_OK);
    }

    // pid not found
    ASSERT_EQ(vsyncDistributor->SetQosVSyncRateByPidPublic(1, 2, false), VSYNC_ERROR_OK);
}

/*
* Function: TriggerNextConnPostEventTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test TriggerNext 2. test ConnPostEvent
 */
HWTEST_F(VSyncDistributorTest, TriggerNextConnPostEventTest001, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    conn->requestVsyncTimestamp_.clear();
    vsyncDistributor->TriggerNext(conn);
    vsyncDistributor->ConnPostEvent(conn, 10000000, 8333333, 1);
    ASSERT_EQ(conn->requestVsyncTimestamp_.size(), 0);
}

/*
* Function: ConnectionsPostEventTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test ConnectionsPostEvent
 */
HWTEST_F(VSyncDistributorTest, ConnectionsPostEventTest001, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    std::vector<sptr<VSyncConnection>> conns = {conn};
    int64_t now = 10000000;
    int64_t period = 16666666;
    int64_t generatorRefreshRate = 60;
    int64_t vsyncCount = 1;
    bool isDvsyncController = false;
    vsyncDistributor->ConnectionsPostEvent(conns, now, period, generatorRefreshRate, vsyncCount, isDvsyncController);
    int64_t receiveData[3];
    int32_t length = conn->socketPair_->ReceiveData(receiveData, sizeof(receiveData));
    ASSERT_GT(length, 0);
}

/*
* Function: ConnectionsPostEventTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test ConnectionsPostEvent
 */
HWTEST_F(VSyncDistributorTest, ConnectionsPostEventTest002, Function | MediumTest| Level3)
{
    const uint32_t MAX_VSYNC_QUEUE_SIZE = 30;
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "rs");
    conn->isRequestWithTimestampOnly_ = true;
    std::vector<sptr<VSyncConnection>> conns = {conn};
    int64_t now = 10000000;
    int64_t period = 16666666;
    int64_t generatorRefreshRate = 60;
    int64_t vsyncCount = 1;
    bool isDvsyncController = false;
    int64_t timeDiff = 1000000; // ns
    for (int32_t i = 0; i < MAX_VSYNC_QUEUE_SIZE; i++) {
        int64_t addTime = now + (i + 1) * timeDiff;
        EXPECT_EQ(conn->AddRequestVsyncTimestamp(addTime), true);
    }

    // this will Not PostEvent
    vsyncDistributor->ConnectionsPostEvent(conns, now, period, generatorRefreshRate, vsyncCount, isDvsyncController);
    EXPECT_EQ(conn->requestVsyncTimestamp_.size(), MAX_VSYNC_QUEUE_SIZE);

    // distributor do not post event, so ReceiveData should be fail
    int64_t receiveData[3];
    int32_t length = conn->socketPair_->ReceiveData(receiveData, sizeof(receiveData));
    EXPECT_EQ(length, -1);
}

/*
 * Function: ConnectionsPostEventTest003
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test ConnectionsPostEvent
 */
HWTEST_F(VSyncDistributorTest, ConnectionsPostEventTest003, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = sptr<VSyncConnection>::MakeSptr(vsyncDistributor, "test");
    std::vector<sptr<VSyncConnection>> conns = {conn};
    int64_t now = 10000000;
    int64_t period = 16666666;
    int64_t generatorRefreshRate = 60;
    int64_t vsyncCount = 1;

    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPS;
    conn->highPriorityState_ = true;
    conn->highPriorityRate_ = 60;
    bool isDvsyncController = false;
    vsyncDistributor->ConnectionsPostEvent(conns, now, period, generatorRefreshRate, vsyncCount, isDvsyncController);

    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPS;
    conn->highPriorityState_ = true;
    conn->highPriorityRate_ = 60;
    isDvsyncController = true;
    vsyncDistributor->ConnectionsPostEvent(conns, now, period, generatorRefreshRate, vsyncCount, isDvsyncController);

    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPS;
    conn->highPriorityState_ = true;
    conn->highPriorityRate_ = -1;
    isDvsyncController = false;
    vsyncDistributor->ConnectionsPostEvent(conns, now, period, generatorRefreshRate, vsyncCount, isDvsyncController);

    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPS;
    conn->highPriorityState_ = true;
    conn->highPriorityRate_ = -1;
    isDvsyncController = true;
    vsyncDistributor->ConnectionsPostEvent(conns, now, period, generatorRefreshRate, vsyncCount, isDvsyncController);

    int64_t receiveData[3];
    int32_t length = conn->socketPair_->ReceiveData(receiveData, sizeof(receiveData));
    ASSERT_GT(length, 0);
}

/*
 * Function: ConnectionsPostEventTest004
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test ConnectionsPostEvent
 */
HWTEST_F(VSyncDistributorTest, ConnectionsPostEventTest004, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = sptr<VSyncConnection>::MakeSptr(vsyncDistributor, "test");
    std::vector<sptr<VSyncConnection>> conns = {conn};
    int64_t now = 10000000;
    int64_t period = 16666666;
    int64_t generatorRefreshRate = 60;
    int64_t vsyncCount = 1;

    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPS;
    conn->highPriorityState_ = false;
    conn->highPriorityRate_ = 60;
    bool isDvsyncController = false;
    vsyncDistributor->ConnectionsPostEvent(conns, now, period, generatorRefreshRate, vsyncCount, isDvsyncController);

    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPS;
    conn->highPriorityState_ = false;
    conn->highPriorityRate_ = 60;
    isDvsyncController = true;
    vsyncDistributor->ConnectionsPostEvent(conns, now, period, generatorRefreshRate, vsyncCount, isDvsyncController);

    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPS;
    conn->highPriorityState_ = false;
    conn->highPriorityRate_ = -1;
    isDvsyncController = false;
    vsyncDistributor->ConnectionsPostEvent(conns, now, period, generatorRefreshRate, vsyncCount, isDvsyncController);

    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPS;
    conn->highPriorityState_ = false;
    conn->highPriorityRate_ = -1;
    isDvsyncController = true;
    vsyncDistributor->ConnectionsPostEvent(conns, now, period, generatorRefreshRate, vsyncCount, isDvsyncController);

    int64_t receiveData[3];
    int32_t length = conn->socketPair_->ReceiveData(receiveData, sizeof(receiveData));
    ASSERT_GT(length, 0);
}

/*
* Function: PostEvent
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. close receive fd to make SendData fail 2. call PostEvent once,
*                  the counter is still 0 on the first failure, so 0 % FAIL_POST_VSYNC_LOG_INTERVAL == 0 and
*                  the log-interval if-true path (VLOGW) is taken, then the counter becomes 1
*/
HWTEST_F(VSyncDistributorTest, PostEventFailCountTest001, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    ASSERT_NE(conn->socketPair_, nullptr);
    conn->CloseReceiveFd();
    ASSERT_EQ(conn->info_.failPostVSyncCount_, 0);

    int32_t ret = conn->PostEvent(10000000, 8333333, 1);
    // peer receive fd is closed, so SendData fails and PostEvent returns a negative error code
    EXPECT_LT(ret, 0);
    // the interval check saw the initial zero counter: the log branch was taken on the first failure
    EXPECT_EQ(conn->info_.failPostVSyncCount_, 1);
}

/*
* Function: PostEvent
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. close receive fd to make SendData fail 2. call PostEvent FAIL_POST_VSYNC_LOG_INTERVAL times,
*                  the if-false path is taken for counter values below the interval and the if-true
*                  path (VLOGW) is taken again when the counter is a multiple of the interval
*/
HWTEST_F(VSyncDistributorTest, PostEventFailCountTest002, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    ASSERT_NE(conn->socketPair_, nullptr);
    conn->CloseReceiveFd();
    ASSERT_EQ(conn->info_.failPostVSyncCount_, 0);

    for (uint64_t i = 0; i < FAIL_POST_VSYNC_LOG_INTERVAL; ++i) {
        int32_t ret = conn->PostEvent(10000000, 8333333, 1);
        EXPECT_LE(ret, -1);
    }
    // after FAIL_POST_VSYNC_LOG_INTERVAL failures the counter equals the interval and is a multiple of it again
    EXPECT_EQ(conn->info_.failPostVSyncCount_, FAIL_POST_VSYNC_LOG_INTERVAL);
    EXPECT_EQ(conn->info_.failPostVSyncCount_ % FAIL_POST_VSYNC_LOG_INTERVAL, 0);
}

/*
* Function: PostEvent
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call PostEvent with a valid socketpair so the send succeeds 2. the success
*                  branch is taken and the fail counter must stay 0 (only failures increase it)
*/
HWTEST_F(VSyncDistributorTest, PostEventFailCountTest003, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    ASSERT_NE(conn->socketPair_, nullptr);
    ASSERT_EQ(conn->info_.failPostVSyncCount_, 0);

    int32_t ret = conn->PostEvent(10000000, 8333333, 1);
    // the socketpair channel is created in the constructor, so the first SendData succeeds
    EXPECT_GT(ret, 0);
    // a successful post must not touch the fail counter
    EXPECT_EQ(conn->info_.failPostVSyncCount_, 0);
}

/*
* Function: ComputeActualPeriodTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test ComputeActualPeriod
 */
HWTEST_F(VSyncDistributorTest, ComputeActualPeriodTest, Function | MediumTest| Level3)
{
    auto mode = vsyncDistributor->vsyncMode_;
    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPO;
    sptr<VSyncConnection> con = sptr<VSyncConnection>::MakeSptr(vsyncDistributor, "TestComputeActualPeriod");
    con->highPriorityState_ = false;
    con->highPriorityRate_ = -1; // -1 = disable mode
    int64_t period = 1000000; // 1000000ns == 1.0ms
    int64_t actualPeriod = 0;
    bool isDvsyncController = false;
    vsyncDistributor->ComputeActualPeriod(con, period, actualPeriod, isDvsyncController);
    ASSERT_EQ(actualPeriod, 0);

    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPS;
    con->highPriorityState_ = true;
    con->highPriorityRate_ = 2; // 2 = active mode
    vsyncDistributor->ComputeActualPeriod(con, period, actualPeriod, isDvsyncController);
    ASSERT_EQ(actualPeriod, 2000000);

    vsyncDistributor->vsyncMode_ = mode;
}

/*
* Function: DisableDVSyncControllerTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test DisableDVSyncController
 */
HWTEST_F(VSyncDistributorTest, DisableDVSyncControllerTest001, Function | MediumTest| Level3)
{
    vsyncDistributor->dvsyncControllerEnabled_ = false;
    vsyncDistributor->DisableDVSyncController();
    ASSERT_EQ(vsyncDistributor->dvsyncControllerEnabled_, false);
}

/*
 * Function: DisableDVSyncControllerTest002
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test DisableDVSyncController when dvsyncController_ is nullptr
 *                  2. verify if branch is not entered
 */
HWTEST_F(VSyncDistributorTest, DisableDVSyncControllerTest002, Function | MediumTest | Level3)
{
    vsyncDistributor->dvsyncController_ = nullptr;
    vsyncDistributor->dvsyncControllerEnabled_ = true;
    vsyncDistributor->DisableDVSyncController();
    ASSERT_EQ(vsyncDistributor->dvsyncControllerEnabled_, true);
}

/*
 * Function: DisableDVSyncControllerTest003
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test DisableDVSyncController when dvsyncController_ is not nullptr
 *                  2. verify SetEnable is called and dvsyncControllerEnabled_ is updated
 */
HWTEST_F(VSyncDistributorTest, DisableDVSyncControllerTest003, Function | MediumTest | Level3)
{
    auto originalController = vsyncDistributor->dvsyncController_;
    auto originalEnabled = vsyncDistributor->dvsyncControllerEnabled_;

    sptr<VSyncController> testController = new VSyncController(vsyncGenerator, 0);
    vsyncDistributor->dvsyncController_ = testController;

    vsyncDistributor->dvsyncControllerEnabled_ = false;
    vsyncDistributor->DisableDVSyncController();
    ASSERT_EQ(vsyncDistributor->dvsyncControllerEnabled_, false);

    vsyncDistributor->dvsyncControllerEnabled_ = true;
    vsyncDistributor->DisableDVSyncController();
    ASSERT_EQ(vsyncDistributor->dvsyncControllerEnabled_, false);

    vsyncDistributor->dvsyncController_ = originalController;
    vsyncDistributor->dvsyncControllerEnabled_ = originalEnabled;
}

/*
* Function: OnDVSyncEventTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test OnDVSyncEvent
 */
HWTEST_F(VSyncDistributorTest, OnDVSyncEventTest001, Function | MediumTest| Level3)
{
    int64_t now = 10000000;
    int64_t period = 16666666;
    uint32_t refreshRate = 60;
    VSyncMode vsyncMode = VSYNC_MODE_LTPO;
    uint32_t vsyncMaxRefreshRate = 120;
    vsyncDistributor->OnDVSyncEvent(now, period, refreshRate, vsyncMode, vsyncMaxRefreshRate);
    if (vsyncDistributor->GetDVSync()->IsInitialized()) {
        ASSERT_EQ(vsyncDistributor->vsyncMode_, VSYNC_MODE_LTPO);
    } else {
        ASSERT_EQ(vsyncDistributor->vsyncMode_, VSYNC_MODE_LTPS);
    }
}

/*
* Function: InitDVSyncTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test InitDVSync
 */
HWTEST_F(VSyncDistributorTest, InitDVSyncTest001, Function | MediumTest| Level3)
{
    vsyncDistributor->isRs_ = false;
    vsyncDistributor->InitDVSync();
    ASSERT_EQ(vsyncDistributor->isRs_, false);
}

/**
 * @tc.name: SetQosVSyncRateByConnId001
 * @tc.desc: SetQosVSyncRateByConnId Test
 * @tc.type: FUNC
 * @tc.require: issueICO7O7
 */
HWTEST_F(VSyncDistributorTest, SetQosVSyncRateByConnId001, Function | MediumTest| Level3)
{
    uint64_t connId = 1;
    int32_t rate = 30;
    auto ret = vsyncDistributor->SetQosVSyncRateByConnId(connId, rate);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/**
 * @tc.name: GetVsyncConnection001
 * @tc.desc: GetVsyncConnection Test
 * @tc.type: FUNC
 * @tc.require: issueICO7O7
 */
HWTEST_F(VSyncDistributorTest, GetVsyncConnection001, Function | MediumTest| Level3)
{
    uint64_t id = -1;
    auto ret = vsyncDistributor->GetVSyncConnection(id);
    ASSERT_EQ(ret, nullptr);
}

/**
 * @tc.name: PrintConnectionsStatus001
 * @tc.desc: PrintConnectionsStatus Test
 * @tc.type: FUNC
 * @tc.require: issueICO7O7
 */
HWTEST_F(VSyncDistributorTest, PrintConnectionsStatus001, Function | MediumTest| Level3)
{
    int sizeStart = vsyncDistributor->connections_.size();
    vsyncDistributor->PrintConnectionsStatus();
    int sizeEnd = vsyncDistributor->connections_.size();
    ASSERT_EQ(sizeStart, sizeEnd);
}

/**
 * @tc.name: SetNativeDVSyncSwitch001
 * @tc.desc: SetNativeDVSyncSwitch Test
 * @tc.type: FUNC
 * @tc.require: issueICO7O7
 */
HWTEST_F(VSyncDistributorTest, SetNativeDVSyncSwitch001, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    bool dvsyncSwitch = true;
    auto res = vsyncDistributor->SetNativeDVSyncSwitch(dvsyncSwitch, conn);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
}

/**
 * @tc.name: RegisterRequestNativeVSyncCallback001
 * @tc.desc: RegisterRequestNativeVSyncCallback Test
 * @tc.type: FUNC
 * @tc.require: issueICO7O7
 */
HWTEST_F(VSyncDistributorTest, RegisterRequestNativeVSyncCallback001, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    conn->RegisterRequestNativeVSyncCallback(RequestNativeVSyncCallbackTest);
    ASSERT_NE(conn->requestNativeVSyncCallback_, nullptr);
}

/*
* Function: DVSyncAddConnectionDVSyncDisableVSyncTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test DVSyncAddConnection 2. test DVSyncDisableVSync
 */
HWTEST_F(VSyncDistributorTest, DVSyncAddConnectionDVSyncDisableVSyncTest001, Function | MediumTest| Level3)
{
    vsyncDistributor->isRs_ = false;
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    vsyncDistributor->DVSyncAddConnection(conn);
    vsyncDistributor->DVSyncDisableVSync();
    ASSERT_EQ(vsyncDistributor->isRs_, false);
}

/*
* Function: DVSyncCheckSkipAndUpdateTsTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test DVSyncCheckSkipAndUpdateTs
 */
HWTEST_F(VSyncDistributorTest, DVSyncCheckSkipAndUpdateTsTest001, Function | MediumTest| Level3)
{
    vsyncDistributor->isRs_ = false;
    int64_t timeStamp = 10000000;
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    vsyncDistributor->DVSyncCheckSkipAndUpdateTs(conn, timeStamp);
    ASSERT_EQ(vsyncDistributor->isRs_, false);
}

/*
* Function: DVSyncNeedSkipUiTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test DVSyncNeedSkipUi
 */
HWTEST_F(VSyncDistributorTest, DVSyncNeedSkipUiTest001, Function | MediumTest| Level3)
{
    vsyncDistributor->isRs_ = false;
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    vsyncDistributor->DVSyncNeedSkipUi(conn);
    ASSERT_EQ(vsyncDistributor->isRs_, false);
}

/*
* Function: RecordEnableVsyncTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test RecordEnableVsync
 */
HWTEST_F(VSyncDistributorTest, RecordEnableVsyncTest001, Function | MediumTest| Level3)
{
    vsyncDistributor->isRs_ = false;
    vsyncDistributor->RecordEnableVsync();
    ASSERT_EQ(vsyncDistributor->isRs_, false);
}

/*
* Function: DVSyncRecordRNVTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test DVSyncRecordRNV
 */
HWTEST_F(VSyncDistributorTest, DVSyncRecordRNVTest001, Function | MediumTest| Level3)
{
    std::string fromWhom = "test";
    vsyncDistributor->isRs_ = false;
    int64_t ts = 10000000;
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    vsyncDistributor->DVSyncRecordRNV(conn, fromWhom, ts);
    ASSERT_EQ(vsyncDistributor->isRs_, false);
}

/*
* Function: DVSyncCheckPreexecuteAndUpdateTsTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test DVSyncCheckPreexecuteAndUpdateTs
 */
HWTEST_F(VSyncDistributorTest, DVSyncCheckPreexecuteAndUpdateTsTest001, Function | MediumTest| Level3)
{
    vsyncDistributor->isRs_ = false;
    int64_t timestamp = 10000000;
    int64_t period = 8333333;
    int64_t vsyncCount = 1;
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    vsyncDistributor->DVSyncCheckPreexecuteAndUpdateTs(conn, timestamp, period, vsyncCount);
    ASSERT_EQ(vsyncDistributor->isRs_, false);
}

/*
* Function: DVSyncCheckPreexecuteAndUpdateTsTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test DVSyncCheckPreexecuteAndUpdateTs
 */
HWTEST_F(VSyncDistributorTest, DVSyncCheckPreexecuteAndUpdateTsTest002, Function | MediumTest| Level3)
{
    vsyncDistributor->isRs_ = false;
    int64_t timestamp = 10000000;
    int64_t period = 8333333;
    int64_t vsyncCount = 1;
    // Mock DVSync stays uninitialized, this covers the uninitialized path.
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    vsyncDistributor->DVSyncCheckPreexecuteAndUpdateTs(conn, timestamp, period, vsyncCount);
    ASSERT_EQ(vsyncDistributor->isRs_, false);
}

/*
* Function: VSyncCheckPreexecuteAndUpdateTsTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test VSyncCheckPreexecuteAndUpdateTs
 */
HWTEST_F(VSyncDistributorTest, VSyncCheckPreexecuteAndUpdateTsTest001, Function | MediumTest| Level3)
{
    auto vsyncEnabeled = vsyncDistributor->vsyncEnabled_;
    auto controller = vsyncDistributor->controller_;
    vsyncDistributor->vsyncEnabled_ = true;
    int64_t timestamp = 10000000;
    int64_t period = 8333333;
    int64_t vsyncCount = 1;
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    ASSERT_FALSE(vsyncDistributor->VSyncCheckPreexecuteAndUpdateTs(conn, timestamp, period, vsyncCount));

    vsyncDistributor->vsyncEnabled_ = vsyncEnabeled;
    vsyncDistributor->controller_ = nullptr;
    ASSERT_FALSE(vsyncDistributor->VSyncCheckPreexecuteAndUpdateTs(conn, timestamp, period, vsyncCount));
    vsyncDistributor->vsyncEnabled_ = vsyncEnabeled;
    vsyncDistributor->controller_ = controller;
}

/*
* Function: NotifyPackageEventTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test NotifyPackageEvent
 */
HWTEST_F(VSyncDistributorTest, NotifyPackageEventTest001, Function | MediumTest| Level3)
{
    std::vector<std::string> packageList = {};
    vsyncDistributor->NotifyPackageEvent(packageList);
    ASSERT_EQ(packageList.size(), 0);
}

/*
* Function: HandleTouchEvent001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test HandleTouchEvent
 */
HWTEST_F(VSyncDistributorTest, HandleTouchEvent001, Function | MediumTest| Level3)
{
    int32_t touchStatus = 0;
    int32_t touchCnt = 0;
    vsyncDistributor->HandleTouchEvent(touchStatus, touchCnt);
    ASSERT_EQ(touchStatus, 0);
}

/*
* Function: SetVsyncRateDiscountLTPSTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetVsyncRateDiscountLTPS
 */
HWTEST_F(VSyncDistributorTest, SetVsyncRateDiscountLTPSTest001, Function | MediumTest| Level3)
{
    std::string name = "UnityChoreographer";
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, name, nullptr, 4294967296);

    vsyncDistributor->GetVsyncNameLinkerIds(1, name);
    ASSERT_EQ(vsyncDistributor->SetVsyncRateDiscountLTPS(1, name, 1), VSYNC_ERROR_INVALID_ARGUMENTS);

    ASSERT_EQ(vsyncDistributor->AddConnection(conn, 0), VSYNC_ERROR_OK);
    vsyncDistributor->GetVsyncNameLinkerIds(1, name);
    ASSERT_EQ(vsyncDistributor->SetVsyncRateDiscountLTPS(1, name, 1), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncDistributor->SetVsyncRateDiscountLTPS(1, name, 2), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
}

/*
 * Function: AddRequestVsyncTimestamp001
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test AddRequestVsyncTimestamp001
 */
HWTEST_F(VSyncDistributorTest, AddRequestVsyncTimestamp001, Function | MediumTest | Level3)
{
    vsyncConnection->requestVsyncTimestamp_.clear();
    int64_t timestamp = 1;
    vsyncConnection->AddRequestVsyncTimestamp(timestamp);
    if (vsyncConnection->isRsConn_) {
        ASSERT_EQ(vsyncConnection->requestVsyncTimestamp_.size(), 1);
    } else {
        ASSERT_EQ(vsyncConnection->requestVsyncTimestamp_.size(), 0);
    }
}

/*
 * Function: RemoveTriggeredVsyncLocked001
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test RemoveTriggeredVsyncLocked
 */
HWTEST_F(VSyncDistributorTest, RemoveTriggeredVsync001, Function | MediumTest | Level3)
{
    vsyncConnection->requestVsyncTimestamp_.clear();
    vsyncConnection->requestVsyncTimestamp_.insert(100);
    int64_t currentTime = 1000;
    vsyncConnection->RemoveTriggeredVsyncLocked(currentTime);
    ASSERT_EQ(vsyncConnection->requestVsyncTimestamp_.size(), 0);
}

/*
 * Function: NeedTriggeredVsyncLocked001
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test NeedTriggeredVsyncLocked
 */
HWTEST_F(VSyncDistributorTest, NeedTriggeredVsyncLocked001, Function | MediumTest | Level3)
{
    vsyncConnection->requestVsyncTimestamp_.clear();
    vsyncConnection->requestVsyncTimestamp_.insert(100);
    int64_t currentTime = 1000;
    ASSERT_TRUE(vsyncConnection->NeedTriggeredVsyncLocked(currentTime));

    currentTime = 10;
    ASSERT_FALSE(vsyncConnection->NeedTriggeredVsyncLocked(currentTime));
}

/*
 * Function: NeedForceUpdateRate001
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test NeedForceUpdateRate
 */
HWTEST_F(VSyncDistributorTest, NeedForceUpdateRate001, Function | MediumTest | Level3)
{
    int32_t rate = 0;
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "rs");

    rate = -1;
    conn->triggerThisTime_ = true;
    EXPECT_EQ(conn->AddRequestVsyncTimestamp(1000000000), true);
    EXPECT_EQ(vsyncDistributor->NeedForceUpdateRate(conn, rate), false);
    EXPECT_EQ(rate, -1);
    conn->requestVsyncTimestamp_.clear();

    rate = -1;
    conn->triggerThisTime_ = true;
    EXPECT_EQ(vsyncDistributor->NeedForceUpdateRate(conn, rate), false);
    EXPECT_EQ(rate, -1);
    conn->requestVsyncTimestamp_.clear();

    rate = -1;
    conn->triggerThisTime_ = false;
    EXPECT_EQ(vsyncDistributor->NeedForceUpdateRate(conn, rate), false);
    EXPECT_EQ(rate, -1);
    conn->requestVsyncTimestamp_.clear();

    rate = -1;
    conn->triggerThisTime_ = false;
    EXPECT_EQ(conn->AddRequestVsyncTimestamp(1000000000), true);
    EXPECT_EQ(vsyncDistributor->NeedForceUpdateRate(conn, rate), true);
    EXPECT_EQ(rate, 0);
    conn->requestVsyncTimestamp_.clear();
}

/*
* Function: QosGetPidByNameTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "WM_1234"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest001, Function | MediumTest| Level3)
{
    std::string name = "WM_1234";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_OK);
    ASSERT_EQ(pid, 1234);
}

/*
* Function: QosGetPidByNameTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "WM_123a"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest002, Function | MediumTest| Level3)
{
    std::string name = "WM_123a";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_OK);
    ASSERT_EQ(pid, 123);
}

/*
* Function: QosGetPidByNameTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "WM_123456789"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest003, Function | MediumTest| Level3)
{
    std::string name = "WM_12345678";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_OK);
    ASSERT_EQ(pid, 12345678);
}

/*
* Function: QosGetPidByNameTest004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "WM_a123"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest004, Function | MediumTest| Level3)
{
    std::string name = "WM_a123";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest005
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "WM_abc"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest005, Function | MediumTest| Level3)
{
    std::string name = "WM_abc";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest006
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "WM_"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest006, Function | MediumTest| Level3)
{
    std::string name = "WM_";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest007
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "NWeb_"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest007, Function | MediumTest| Level3)
{
    std::string name = "NWeb_";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest008
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "ArkWebCore_"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest008, Function | MediumTest| Level3)
{
    std::string name = "ArkWebCore_";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest009
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "_WM"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest009, Function | MediumTest| Level3)
{
    std::string name = "_WM";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest010
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "_NWeb"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest010, Function | MediumTest| Level3)
{
    std::string name = "_NWeb";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest011
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "_ArkWebCore"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest011, Function | MediumTest| Level3)
{
    std::string name = "_ArkWebCore";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest012
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "WM"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest012, Function | MediumTest| Level3)
{
    std::string name = "WM";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest013
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "NWeb"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest013, Function | MediumTest| Level3)
{
    std::string name = "NWeb";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest014
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "ArkWebCore"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest014, Function | MediumTest| Level3)
{
    std::string name = "ArkWebCore";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest015
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "WM1234"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest015, Function | MediumTest| Level3)
{
    std::string name = "WM1234";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest016
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "NWeb_1234"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest016, Function | MediumTest| Level3)
{
    std::string name = "NWeb_1234";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest017
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "ArkWebCore_1234"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest017, Function | MediumTest| Level3)
{
    std::string name = "ArkWebCore_1234";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest018
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "WM_NWeb"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest018, Function | MediumTest| Level3)
{
    std::string name = "WM_NWeb";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest019
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "WM_ArkWebCore"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest019, Function | MediumTest| Level3)
{
    std::string name = "WM_ArkWebCore";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest020
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "NWeb_WM"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest020, Function | MediumTest| Level3)
{
    std::string name = "NWeb_WM";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest021
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "ArkWebCore_WM"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest021, Function | MediumTest| Level3)
{
    std::string name = "ArkWebCore_WM";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest022
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "WM_-1"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest022, Function | MediumTest| Level3)
{
    std::string name = "WM_-1";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: QosGetPidByNameTest023
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test QosGetPidByName with name "WM_99999999999999999999999"
 */
HWTEST_F(VSyncDistributorTest, QosGetPidByNameTest023, Function | MediumTest| Level3)
{
    std::string name = "WM_99999999999999999999999";
    uint32_t pid = 0;
    ASSERT_EQ(vsyncDistributor->QosGetPidByName(name, pid), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(pid, 0);
}

/*
* Function: SetBufferInfoTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetBufferInfo, is urgent
 */
HWTEST_F(VSyncDistributorTest, SetBufferInfoTest001, Function | MediumTest| Level3)
{
    sptr<VSyncGenerator> generator = CreateVSyncGenerator();
    sptr<VSyncController> controller = new VSyncController(generator, 0);
    std::vector<bool> switchParams = { true, true, true, true };
    std::vector<uint32_t> bufferCountParams = { 3, 1, 2, 1 };
    std::unordered_map<std::string, std::string> adaptiveConfigs;
    DVSyncFeatureParam dvsyncParam = { switchParams, bufferCountParams, adaptiveConfigs };
    sptr<VSyncDistributor> distributor = new VSyncDistributor(controller, "VSyncConnection", dvsyncParam);
    distributor->InitDVSync();

    uint64_t id = 123;
    std::string name = "SetBufferInfoTest001";
    uint32_t queueSize = 5;
    int32_t bufferCount = 3;
    int64_t lastConsumeTime = 123456;
    bool isUrgent = true;
    sptr<VSyncConnection> conn = new VSyncConnection(distributor, "SetBufferInfoTest001");
    ASSERT_EQ(conn->SetUiDvsyncSwitch(true), VSYNC_ERROR_OK);
    BufferInfo bufferInfo {id, name, queueSize, bufferCount, lastConsumeTime, isUrgent};
    distributor->SetBufferInfo(bufferInfo);
    ASSERT_EQ(conn->SetUiDvsyncSwitch(false), VSYNC_ERROR_OK);
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

/*
* Function: GetLastUpdateTimeTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test GetLastUpdateTime
 */
HWTEST_F(VSyncDistributorTest, GetLastUpdateTimeTest, Function | MediumTest| Level3)
{
    ASSERT_EQ(vsyncDistributor->GetLastUpdateTime(), 0);
}

/*
* Function: NeedUpdateVSyncTimeTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test NeedUpdateVSyncTime
 */
HWTEST_F(VSyncDistributorTest, NeedUpdateVSyncTimeTest, Function | MediumTest| Level3)
{
    int32_t pid = 1234;
    ASSERT_FALSE(vsyncDistributor->NeedUpdateVSyncTime(pid));
}

/*
* Function: SetBufferInfoTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetBufferInfo, is urgent
 */
HWTEST_F(VSyncDistributorTest, SetBufferInfoTest002, Function | MediumTest| Level3)
{
    sptr<VSyncGenerator> generator = CreateVSyncGenerator();
    sptr<VSyncController> controller = new VSyncController(generator, 0);
    std::vector<bool> switchParams = { true, true, true, true };
    std::vector<uint32_t> bufferCountParams = { 3, 1, 2, 1 };
    std::unordered_map<std::string, std::string> adaptiveConfigs;
    DVSyncFeatureParam dvsyncParam = { switchParams, bufferCountParams, adaptiveConfigs };
    sptr<VSyncDistributor> distributor = new VSyncDistributor(controller, "VSyncConnection", dvsyncParam);
    distributor->InitDVSync();

    uint64_t id = 123;
    std::string name = "SetBufferInfoTest002";
    uint32_t queueSize = 5;
    int32_t bufferCount = 3;
    int64_t lastConsumeTime = 123456;
    bool isUrgent = false;
    sptr<VSyncConnection> conn = new VSyncConnection(distributor, "SetBufferInfoTest002");
    ASSERT_EQ(conn->SetUiDvsyncSwitch(true), VSYNC_ERROR_OK);
    distributor->AddConnection(conn);
    BufferInfo bufferInfo {id, name, queueSize, bufferCount, lastConsumeTime, isUrgent};
    distributor->SetBufferInfo(bufferInfo);
    ASSERT_EQ(conn->SetUiDvsyncSwitch(false), VSYNC_ERROR_OK);
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

/*
* Function: SetBufferInfoTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetBufferInfo, is not urgent
 */
HWTEST_F(VSyncDistributorTest, SetBufferInfoTest003, Function | MediumTest| Level3)
{
    sptr<VSyncGenerator> generator = CreateVSyncGenerator();
    sptr<VSyncController> controller = new VSyncController(generator, 0);
    std::vector<bool> switchParams = { true, true, true, true };
    std::vector<uint32_t> bufferCountParams = { 3, 1, 2, 1 };
    std::unordered_map<std::string, std::string> adaptiveConfigs;
    DVSyncFeatureParam dvsyncParam = { switchParams, bufferCountParams, adaptiveConfigs };
    sptr<VSyncDistributor> distributor = new VSyncDistributor(controller, "VSyncConnection", dvsyncParam);
    distributor->InitDVSync();

    uint64_t id = 123;
    std::string name = "SetBufferInfoTest003";
    uint32_t queueSize = 5;
    int32_t bufferCount = 3;
    int64_t lastConsumeTime = 123456;
    bool isUrgent = false;
    sptr<VSyncConnection> conn = new VSyncConnection(distributor, "SetBufferInfoTest003");
    distributor->AddConnection(conn);
    distributor->RequestNextVSync(conn);
    BufferInfo bufferInfo {id, name, queueSize, bufferCount, lastConsumeTime, isUrgent};
    distributor->SetBufferInfo(bufferInfo);
    ASSERT_EQ(conn->SetUiDvsyncSwitch(false), VSYNC_ERROR_OK);
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

/*
* Function: SetBufferInfoTest004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetBufferInfo, is not urgent
 */
HWTEST_F(VSyncDistributorTest, SetBufferInfoTest004, Function | MediumTest| Level3)
{
    sptr<VSyncGenerator> generator = CreateVSyncGenerator();
    sptr<VSyncController> controller = new VSyncController(generator, 0);
    std::vector<bool> switchParams = { true, true, true, true };
    std::vector<uint32_t> bufferCountParams = { 3, 1, 2, 1 };
    std::unordered_map<std::string, std::string> adaptiveConfigs;
    DVSyncFeatureParam dvsyncParam = { switchParams, bufferCountParams, adaptiveConfigs };
    sptr<VSyncDistributor> distributor = new VSyncDistributor(controller, "VSyncConnection", dvsyncParam);
    distributor->InitDVSync();

    uint64_t id = 123;
    std::string name = "SetBufferInfoTest004";
    uint32_t queueSize = 5;
    int32_t bufferCount = 3;
    int64_t lastConsumeTime = 123456;
    bool isUrgent = false;
    sptr<VSyncConnection> conn = new VSyncConnection(distributor, "SetBufferInfoTest004");
    ASSERT_EQ(conn->SetUiDvsyncSwitch(true), VSYNC_ERROR_OK);
    distributor->AddConnection(conn);
    distributor->RequestNextVSync(conn);
    BufferInfo bufferInfo {id, name, queueSize, bufferCount, lastConsumeTime, isUrgent};
    distributor->SetBufferInfo(bufferInfo);
    ASSERT_EQ(conn->SetUiDvsyncSwitch(false), VSYNC_ERROR_OK);
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

/*
* Function: ForceRsDVsyncTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test ForceRsDVsync
 */
HWTEST_F(VSyncDistributorTest, ForceRsDVsyncTest001, Function | MediumTest| Level3)
{
    std::string sceneId = "APP_SWIPER_FLING";
    vsyncDistributor->ForceRsDVsync(sceneId);
    ASSERT_EQ(sceneId, "APP_SWIPER_FLING");
}

/*
* Function: SetThermalFrameRateLimitTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. set thermal frame rate limit and verify thermalRateLimit_ updated
*/
HWTEST_F(VSyncDistributorTest, SetThermalFrameRateLimitTest001, Function | MediumTest| Level3)
{
    constexpr uint32_t THERMAL_LIMIT_30 = 30;
    vsyncDistributor->SetThermalFrameRateLimit(THERMAL_LIMIT_30);
    EXPECT_EQ(vsyncDistributor->thermalRateLimit_, THERMAL_LIMIT_30);
    EXPECT_EQ(vsyncDistributor->lastThermalTrigTime_, 0);
}

/*
* Function: SetThermalFrameRateLimitTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. clear thermal limit and verify thermalRateLimit_ reset to 0
*/
HWTEST_F(VSyncDistributorTest, SetThermalFrameRateLimitTest002, Function | MediumTest| Level3)
{
    constexpr uint32_t THERMAL_LIMIT_30 = 30;
    vsyncDistributor->SetThermalFrameRateLimit(THERMAL_LIMIT_30);
    EXPECT_EQ(vsyncDistributor->thermalRateLimit_, THERMAL_LIMIT_30);

    vsyncDistributor->SetThermalFrameRateLimit(0);
    EXPECT_EQ(vsyncDistributor->thermalRateLimit_, 0u);
    EXPECT_EQ(vsyncDistributor->lastThermalTrigTime_, 0);
}

/*
* Function: SetThermalFrameRateLimitTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. re-set same limit keeps lastThermalTrigTime_ (no throttle reset hole)
*/
HWTEST_F(VSyncDistributorTest, SetThermalFrameRateLimitTest003, Function | MediumTest| Level3)
{
    constexpr uint32_t THERMAL_LIMIT_30 = 30;
    constexpr int64_t NOW_TIME_NS = 1000000000;
    vsyncDistributor->SetThermalFrameRateLimit(THERMAL_LIMIT_30);
    // simulate a trigger that updates lastThermalTrigTime_
    vsyncDistributor->lastThermalTrigTime_ = NOW_TIME_NS;
    EXPECT_EQ(vsyncDistributor->lastThermalTrigTime_, NOW_TIME_NS);

    // re-set same limit should keep throttle baseline to avoid pass-through hole
    vsyncDistributor->SetThermalFrameRateLimit(THERMAL_LIMIT_30);
    EXPECT_EQ(vsyncDistributor->lastThermalTrigTime_, NOW_TIME_NS);
    vsyncDistributor->SetThermalFrameRateLimit(0);
    vsyncDistributor->lastThermalTrigTime_ = 0; // clean residue for shared distributor fixture
}

/*
* Function: OnVSyncTriggerThermalLimitTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. first trigger passes when thermal limit 30fps set (lastThermalTrigTime_ == 0)
*/
HWTEST_F(VSyncDistributorTest, OnVSyncTriggerThermalLimitTest001, Function | MediumTest| Level3)
{
    constexpr uint32_t THERMAL_LIMIT_30 = 30;
    constexpr int64_t NOW_TIME_NS = 1000000000; // 1s
    vsyncDistributor->SetThermalFrameRateLimit(THERMAL_LIMIT_30);
    vsyncDistributor->lastThermalTrigTime_ = 0; // distributor is shared in fixture, reset throttle baseline

    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "rs"); // must be "rs" to set isRsConn_
    ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_OK);
    VSyncMode vsyncMode = vsyncDistributor->vsyncMode_;
    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPS;

    int64_t countBefore = vsyncDistributor->GetVsyncCount();
    EXPECT_EQ(conn->AddRequestVsyncTimestamp(NOW_TIME_NS), true);
    // first trigger: lastThermalTrigTime_ == 0, should pass
    vsyncDistributor->OnVSyncTrigger(NOW_TIME_NS, 8333333, 120, VSYNC_MODE_LTPS, 360);
    int64_t countAfter = vsyncDistributor->GetVsyncCount();
    EXPECT_EQ(countAfter, countBefore + 1);

    conn->requestVsyncTimestamp_.clear();
    ASSERT_EQ(vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
    vsyncDistributor->vsyncMode_ = vsyncMode;
    vsyncDistributor->SetThermalFrameRateLimit(0);
}

/*
* Function: OnVSyncTriggerThermalLimitTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. trigger within min interval (~33.3ms for 30fps) is dropped
*/
HWTEST_F(VSyncDistributorTest, OnVSyncTriggerThermalLimitTest002, Function | MediumTest| Level3)
{
    constexpr uint32_t THERMAL_LIMIT_30 = 30;
    constexpr int64_t NOW_TIME_NS = 2000000000;     // 2s
    constexpr int64_t SHORT_DELTA = 10000000;  // 10ms < 33.3ms(30fps interval)
    vsyncDistributor->SetThermalFrameRateLimit(THERMAL_LIMIT_30);

    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "rs"); // must be "rs" to set isRsConn_
    ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_OK);
    VSyncMode vsyncMode = vsyncDistributor->vsyncMode_;
    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPS;

    // first trigger passes
    EXPECT_EQ(conn->AddRequestVsyncTimestamp(NOW_TIME_NS), true);
    vsyncDistributor->OnVSyncTrigger(NOW_TIME_NS, 8333333, 120, VSYNC_MODE_LTPS, 360);
    int64_t countAfterFirst = vsyncDistributor->GetVsyncCount();

    // second trigger within min interval, should be dropped
    conn->requestVsyncTimestamp_.clear();
    EXPECT_EQ(conn->AddRequestVsyncTimestamp(NOW_TIME_NS + SHORT_DELTA), true);
    vsyncDistributor->OnVSyncTrigger(NOW_TIME_NS + SHORT_DELTA, 8333333, 120, VSYNC_MODE_LTPS, 360);
    int64_t countAfterSecond = vsyncDistributor->GetVsyncCount();
    EXPECT_EQ(countAfterSecond, countAfterFirst); // not increased

    conn->requestVsyncTimestamp_.clear();
    ASSERT_EQ(vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
    vsyncDistributor->vsyncMode_ = vsyncMode;
    vsyncDistributor->SetThermalFrameRateLimit(0);
}

/*
* Function: OnVSyncTriggerThermalLimitTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. trigger after min interval (~33.3ms for 30fps) passes
*/
HWTEST_F(VSyncDistributorTest, OnVSyncTriggerThermalLimitTest003, Function | MediumTest| Level3)
{
    constexpr uint32_t THERMAL_LIMIT_30 = 30;
    constexpr int64_t NOW_TIME_NS = 3000000000;      // 3s
    constexpr int64_t ENOUGH_DELTA = 40000000;  // 40ms > 33.3ms(30fps interval)
    vsyncDistributor->SetThermalFrameRateLimit(THERMAL_LIMIT_30);

    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "rs"); // must be "rs" to set isRsConn_
    ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_OK);
    VSyncMode vsyncMode = vsyncDistributor->vsyncMode_;
    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPS;

    // first trigger passes
    EXPECT_EQ(conn->AddRequestVsyncTimestamp(NOW_TIME_NS), true);
    vsyncDistributor->OnVSyncTrigger(NOW_TIME_NS, 8333333, 120, VSYNC_MODE_LTPS, 360);
    int64_t countAfterFirst = vsyncDistributor->GetVsyncCount();

    // second trigger after min interval, should pass
    conn->requestVsyncTimestamp_.clear();
    EXPECT_EQ(conn->AddRequestVsyncTimestamp(NOW_TIME_NS + ENOUGH_DELTA), true);
    vsyncDistributor->OnVSyncTrigger(NOW_TIME_NS + ENOUGH_DELTA, 8333333, 120, VSYNC_MODE_LTPS, 360);
    int64_t countAfterSecond = vsyncDistributor->GetVsyncCount();
    EXPECT_EQ(countAfterSecond, countAfterFirst + 1);

    conn->requestVsyncTimestamp_.clear();
    ASSERT_EQ(vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
    vsyncDistributor->vsyncMode_ = vsyncMode;
    vsyncDistributor->SetThermalFrameRateLimit(0);
}

/*
* Function: OnVSyncTriggerThermalLimitTest004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. no thermal limit (0) means all triggers pass
*/
HWTEST_F(VSyncDistributorTest, OnVSyncTriggerThermalLimitTest004, Function | MediumTest| Level3)
{
    constexpr int64_t NOW_TIME_NS = 4000000000;     // 4s
    constexpr int64_t SHORT_DELTA = 1000000;   // 1ms, very short interval
    vsyncDistributor->SetThermalFrameRateLimit(0); // no limit

    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "rs"); // must be "rs" to set isRsConn_
    ASSERT_EQ(vsyncDistributor->AddConnection(conn, 1), VSYNC_ERROR_OK);
    VSyncMode vsyncMode = vsyncDistributor->vsyncMode_;
    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPS;

    int64_t countBefore = vsyncDistributor->GetVsyncCount();

    EXPECT_EQ(conn->AddRequestVsyncTimestamp(NOW_TIME_NS), true);
    vsyncDistributor->OnVSyncTrigger(NOW_TIME_NS, 8333333, 120, VSYNC_MODE_LTPS, 360);

    conn->requestVsyncTimestamp_.clear();
    EXPECT_EQ(conn->AddRequestVsyncTimestamp(NOW_TIME_NS + SHORT_DELTA), true);
    vsyncDistributor->OnVSyncTrigger(NOW_TIME_NS + SHORT_DELTA, 8333333, 120, VSYNC_MODE_LTPS, 360);

    int64_t countAfter = vsyncDistributor->GetVsyncCount();
    EXPECT_EQ(countAfter, countBefore + 2); // both passed

    conn->requestVsyncTimestamp_.clear();
    ASSERT_EQ(vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
    vsyncDistributor->vsyncMode_ = vsyncMode;
}

/*
* Function: PostEventEagainRetryTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. fill the socket send buffer without reading the peer side, so SendData returns
*                  ERRNO_EAGAIN and PostEvent enters the retry block, which removes the earliest record
*                  and resends successfully 2. the success path does not touch failPostVSyncCount_
*/
HWTEST_F(VSyncDistributorTest, PostEventEagainRetryTest001, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    ASSERT_NE(conn->socketPair_, nullptr);
    ASSERT_EQ(conn->info_.failPostVSyncCount_, 0);

    // fill the send buffer until SendData reports ERRNO_EAGAIN; the peer never reads
    int64_t data[3] = { 10000000, 8333333, 1 };
    int32_t ret = 0;
    constexpr int32_t FILL_LIMIT = 100000; // far exceeds the channel size, guards against an infinite loop
    for (int32_t i = 0; i < FILL_LIMIT; i++) {
        ret = conn->socketPair_->SendData(data, sizeof(data));
        if (ret < 0) {
            break;
        }
    }
    // the buffer is full: only ERRNO_EAGAIN is expected, another error means the test premise is wrong
    ASSERT_EQ(ret, ERRNO_EAGAIN);

    // PostEvent: the first SendData hits EAGAIN, the retry block frees one record and the resend succeeds
    ret = conn->PostEvent(10000000, 8333333, 1);
    EXPECT_GT(ret, 0);
    // the success path never touches the failure counter
    EXPECT_EQ(conn->info_.failPostVSyncCount_, 0);
}

/*
* Function: TriggerRsFastConsumeRequestTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test TriggerRsFastConsumeRequest with a null entry in connections_
*/
HWTEST_F(VSyncDistributorTest, TriggerRsFastConsumeRequestTest001, Function | MediumTest| Level3)
{
    vsyncDistributor->connections_.clear();
    // a null entry covers the null-continue branch in the loop
    vsyncDistributor->connections_.push_back(nullptr);
    int64_t before = vsyncDistributor->lastNotifyTime_;
    vsyncDistributor->TriggerRsFastConsumeRequest();
    ASSERT_NE(vsyncDistributor->lastNotifyTime_, before); // lastNotifyTime_ refreshed to Now()
    vsyncDistributor->connections_.clear();
}

/*
* Function: TriggerRsFastConsumeRequestTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test TriggerRsFastConsumeRequest resets negative rate_ to 0
*/
HWTEST_F(VSyncDistributorTest, TriggerRsFastConsumeRequestTest002, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn), VSYNC_ERROR_OK);
    conn->rate_ = -1; // negative, should be reset to 0
    conn->triggerThisTime_ = false;
    vsyncDistributor->TriggerRsFastConsumeRequest();
    ASSERT_EQ(conn->rate_, 0);
    ASSERT_EQ(conn->triggerThisTime_, true);
    ASSERT_EQ(vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
}

/*
* Function: TriggerRsFastConsumeRequestTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test TriggerRsFastConsumeRequest keeps non-negative rate_ unchanged
*/
HWTEST_F(VSyncDistributorTest, TriggerRsFastConsumeRequestTest003, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    ASSERT_EQ(vsyncDistributor->AddConnection(conn), VSYNC_ERROR_OK);
    conn->rate_ = 2; // non-negative, should stay unchanged
    conn->triggerThisTime_ = false;
    vsyncDistributor->TriggerRsFastConsumeRequest();
    ASSERT_EQ(conn->rate_, 2);
    ASSERT_EQ(conn->triggerThisTime_, true);
    ASSERT_EQ(vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
}


/*
 * Function: SetVSyncRate_DeadConnection
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetVSyncRate returns API_FAILED when connection is dead
 */
HWTEST_F(VSyncDistributorTest, SetVSyncRate_DeadConnection, Function | MediumTest | Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    conn->isDead_ = true;
    ASSERT_EQ(conn->SetVSyncRate(1), VSYNC_ERROR_API_FAILED);
}

/*
 * Function: Destroy_NullDistributor
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test Destroy returns OK when distributor is null
 */
HWTEST_F(VSyncDistributorTest, Destroy_NullDistributor, Function | MediumTest | Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(nullptr, "test");
    ASSERT_EQ(conn->Destroy(), VSYNC_ERROR_OK);
}

/*
 * Function: CheckIsReadyByTime_NonRsAlwaysTrue
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test CheckIsReadyByTime returns true for non-RS connection
 */
HWTEST_F(VSyncDistributorTest, CheckIsReadyByTime_NonRsAlwaysTrue, Function | MediumTest | Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    ASSERT_EQ(conn->CheckIsReadyByTime(0), true);
}

/*
 * Function: AddRequestVsyncTimestamp_Invalid
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test AddRequestVsyncTimestamp returns false for non-RS, non-positive timestamp and full queue
 */
HWTEST_F(VSyncDistributorTest, AddRequestVsyncTimestamp_Invalid, Function | MediumTest | Level3)
{
    sptr<VSyncConnection> nonRs = new VSyncConnection(vsyncDistributor, "test");
    ASSERT_EQ(nonRs->AddRequestVsyncTimestamp(100), false);

    sptr<VSyncConnection> rs = new VSyncConnection(vsyncDistributor, "rs");
    ASSERT_EQ(rs->AddRequestVsyncTimestamp(0), false);
    ASSERT_EQ(rs->AddRequestVsyncTimestamp(-1), false);

    for (uint32_t i = 0; i < 30; i++) {
        ASSERT_EQ(rs->AddRequestVsyncTimestamp(static_cast<int64_t>(i + 1)), true);
    }
    ASSERT_EQ(rs->AddRequestVsyncTimestamp(31), false);
}

/*
 * Function: RemoveTriggeredVsyncLocked_Multiple
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test RemoveTriggeredVsyncLocked removes multiple triggered timestamps
 */
HWTEST_F(VSyncDistributorTest, RemoveTriggeredVsyncLocked_Multiple, Function | MediumTest | Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "rs");
    conn->AddRequestVsyncTimestamp(10);
    conn->AddRequestVsyncTimestamp(20);
    conn->AddRequestVsyncTimestamp(30);
    conn->RemoveTriggeredVsyncLocked(25);
    ASSERT_EQ(conn->requestVsyncTimestamp_.size(), 1u);
    ASSERT_EQ(*(conn->requestVsyncTimestamp_.begin()), 30);
}

/*
 * Function: SetUiDvsyncSwitch_DeadConnection
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetUiDvsyncSwitch returns API_FAILED when connection is dead
 */
HWTEST_F(VSyncDistributorTest, SetUiDvsyncSwitch_DeadConnection, Function | MediumTest | Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "test");
    conn->isDead_ = true;
    ASSERT_EQ(conn->SetUiDvsyncSwitch(true), VSYNC_ERROR_API_FAILED);
}

/*
 * Function: SetVsyncRateDiscountLTPS_SetsHighPriority
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetVsyncRateDiscountLTPS updates high priority rate and triggers EnableVSync
 */
HWTEST_F(VSyncDistributorTest, SetVsyncRateDiscountLTPS_SetsHighPriority, Function | MediumTest | Level3)
{
    constexpr uint32_t pid = 1234;
    sptr<VSyncConnection> conn =
        new VSyncConnection(vsyncDistributor, "WM_1234", nullptr, static_cast<uint64_t>(pid) << 32, 0);
    ASSERT_EQ(vsyncDistributor->AddConnection(conn, 0), VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncDistributor->SetVsyncRateDiscountLTPS(pid, "WM_1234", 2), VSYNC_ERROR_OK);
    ASSERT_EQ(conn->highPriorityRate_, 2);
    ASSERT_EQ(conn->highPriorityState_, true);
    ASSERT_EQ(vsyncDistributor->RemoveConnection(conn), VSYNC_ERROR_OK);
}

/*
 * Function: OnDVSyncEvent_NotInitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test OnDVSyncEvent returns immediately when DVSync is not initialized
 */
HWTEST_F(VSyncDistributorTest, OnDVSyncEvent_NotInitialized, Function | MediumTest | Level3)
{
    vsyncDistributor->OnDVSyncEvent(1000000, 8333333, 120, VSYNC_MODE_LTPO, 360);
    SUCCEED();
}

/*
 * Function: CheckThermalLimitAndUpdate_EnforcesLimit
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test CheckThermalLimitAndUpdate blocks rapid consecutive triggers
 */
HWTEST_F(VSyncDistributorTest, CheckThermalLimitAndUpdate_EnforcesLimit, Function | MediumTest | Level3)
{
    vsyncDistributor->SetThermalFrameRateLimit(10);
    int64_t period = 8333333;
    int64_t now = 1000000000;
    ASSERT_EQ(vsyncDistributor->CheckThermalLimitAndUpdate(now, period), true);
    ASSERT_EQ(vsyncDistributor->CheckThermalLimitAndUpdate(now + 1, period), false);
    vsyncDistributor->SetThermalFrameRateLimit(0);
}

/*
 * Function: SetBufferInfo_NotInitialized
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetBufferInfo returns immediately when DVSync is not initialized
 */
HWTEST_F(VSyncDistributorTest, SetBufferInfo_NotInitialized, Function | MediumTest | Level3)
{
    BufferInfo info = {};
    vsyncDistributor->SetBufferInfo(info);
    SUCCEED();
}

/*
 * Function: SetBufferInfo_Urgent
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetBufferInfo returns early when bufferInfo.isUrgent is true
 */
HWTEST_F(VSyncDistributorTest, SetBufferInfo_Urgent, Function | MediumTest | Level3)
{
    BufferInfo info = {};
    info.isUrgent = true;
    vsyncDistributor->SetBufferInfo(info);
    SUCCEED();
}

/*
 * Function: ComputeActualPeriod_LTPSHighPriority
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test ComputeActualPeriod in LTPS mode with high priority state
 */
HWTEST_F(VSyncDistributorTest, ComputeActualPeriod_LTPSHighPriority, Function | MediumTest | Level3)
{
    sptr<VSyncConnection> con = new VSyncConnection(vsyncDistributor, "TestComputeActualPeriod");
    con->highPriorityState_ = true;
    con->highPriorityRate_ = 2;
    int64_t period = 8333333;
    int64_t actualPeriod = 0;
    bool isDvsyncController = false;
    VSyncMode savedMode = vsyncDistributor->vsyncMode_;
    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPS;
    vsyncDistributor->ComputeActualPeriod(con, period, actualPeriod, isDvsyncController);
    ASSERT_EQ(actualPeriod, period * 2);
    vsyncDistributor->vsyncMode_ = savedMode;
}

HWTEST_F(VSyncDistributorTest, CheckThermalLimitAndUpdate_EdgeBranches, Function | MediumTest| Level3)
{
    vsyncDistributor->lastThermalTrigTime_ = 0; // shared fixture: start from a known baseline
    vsyncDistributor->SetThermalFrameRateLimit(10);
    // period <= 0 short-circuits the thermal body and always passes without touching the baseline.
    ASSERT_EQ(vsyncDistributor->CheckThermalLimitAndUpdate(1000000000, 0), true);
    ASSERT_EQ(vsyncDistributor->lastThermalTrigTime_, 0);
    // First trigger records the baseline; a later trigger beyond the interval is not throttled.
    int64_t period = 8333333;
    ASSERT_EQ(vsyncDistributor->CheckThermalLimitAndUpdate(1000000000, period), true);
    ASSERT_EQ(vsyncDistributor->CheckThermalLimitAndUpdate(2000000000, period), true);
    vsyncDistributor->SetThermalFrameRateLimit(0);
    vsyncDistributor->lastThermalTrigTime_ = 0; // shared fixture: reset throttle baseline
}

HWTEST_F(VSyncDistributorTest, CollectConns_LTPOAndLTPS, Function | MediumTest| Level3)
{
    auto savedConns = vsyncDistributor->connections_;
    vsyncDistributor->connections_.clear();
    auto savedMode = vsyncDistributor->vsyncMode_;

    bool waitForVSync = false;
    int64_t timestamp = 0;
    std::vector<sptr<VSyncConnection>> conns;

    vsyncDistributor->event_.timestamp = 12345;
    vsyncDistributor->CollectConns(waitForVSync, timestamp, conns, true);
    ASSERT_EQ(timestamp, 12345);
    ASSERT_EQ(vsyncDistributor->event_.timestamp, 0);

    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPO;
    vsyncDistributor->CollectConns(waitForVSync, timestamp, conns, false);
    vsyncDistributor->vsyncMode_ = VSYNC_MODE_LTPS;
    vsyncDistributor->CollectConns(waitForVSync, timestamp, conns, false);
    ASSERT_TRUE(conns.empty());

    vsyncDistributor->connections_ = savedConns;
    vsyncDistributor->vsyncMode_ = savedMode;
}

HWTEST_F(VSyncDistributorTest, ConnectionGetScreenId, Function | MediumTest| Level3)
{
    uint64_t screenId = 0;
    ASSERT_EQ(vsyncConnection->GetScreenId(screenId), VSYNC_ERROR_OK);
    ASSERT_EQ(screenId, vsyncDistributor->GetScreenId());

    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "NoDistributor");
    conn->distributor_ = nullptr;
    uint64_t nullScreenId = 0;
    ASSERT_EQ(conn->GetScreenId(nullScreenId), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(nullScreenId, INVALID_SCREEN_ID);
}

HWTEST_F(VSyncDistributorTest, ConnectionIsRsConn, Function | MediumTest| Level3)
{
    // The constructor derives isRsConn_ from the connection name: only "rs" marks an RS connection.
    sptr<VSyncConnection> normalConn = new VSyncConnection(vsyncDistributor, "NotRsConn");
    ASSERT_FALSE(normalConn->isRsConn_);
    sptr<VSyncConnection> rsConn = new VSyncConnection(vsyncDistributor, "rs");
    ASSERT_TRUE(rsConn->isRsConn_);
}

HWTEST_F(VSyncDistributorTest, ConnectionMigrateToScreen, Function | MediumTest| Level3)
{
    // No agent attached: migration must fail early. The success path (agent present) is covered
    // in vsync_manager_agent_test, which can instantiate a real agent. A freshly created
    // connection has a null agent_ by default, so no SetAgent call is needed here.
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "Migrate");
    ASSERT_EQ(conn->MigrateToScreen(1), VSYNC_ERROR_API_FAILED);
}

HWTEST_F(VSyncDistributorTest, ConnectionSetNativeDVSyncSwitch, Function | MediumTest| Level3)
{
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "NativeDVSync");

    // Delegates to the distributor and returns OK.
    ASSERT_EQ(conn->SetNativeDVSyncSwitch(true), VSYNC_ERROR_OK);

    // Dead connection short-circuits.
    conn->isDead_ = true;
    ASSERT_EQ(conn->SetNativeDVSyncSwitch(true), VSYNC_ERROR_API_FAILED);
    conn->isDead_ = false;

    // Null distributor short-circuits.
    conn->distributor_ = nullptr;
    ASSERT_EQ(conn->SetNativeDVSyncSwitch(true), VSYNC_ERROR_NULLPTR);
}

HWTEST_F(VSyncDistributorTest, GetConnectionsByBindType_NullAndMatching, Function | MediumTest| Level3)
{
    auto savedConns = vsyncDistributor->connections_;
    vsyncDistributor->connections_.clear();
    vsyncDistributor->connections_.push_back(nullptr);

    sptr<VSyncConnection> fixed = new VSyncConnection(vsyncDistributor, "fixedConn");
    fixed->SetConnectionBindType(ConnectionBindType::FIXED_SCREEN);
    sptr<VSyncConnection> floating = new VSyncConnection(vsyncDistributor, "floatingConn");
    floating->SetConnectionBindType(ConnectionBindType::MAIN_SCREEN);
    vsyncDistributor->connections_.push_back(fixed);
    vsyncDistributor->connections_.push_back(floating);

    auto fixedConns = vsyncDistributor->GetConnectionsByBindType(ConnectionBindType::FIXED_SCREEN);
    ASSERT_EQ(fixedConns.size(), 1u);
    ASSERT_EQ(fixedConns[0], fixed);
    auto floatingConns = vsyncDistributor->GetConnectionsByBindType(ConnectionBindType::MAIN_SCREEN);
    ASSERT_EQ(floatingConns.size(), 1u);
    ASSERT_EQ(floatingConns[0], floating);

    vsyncDistributor->connections_ = savedConns;
}

HWTEST_F(VSyncDistributorTest, NullDVSyncCtorBranch, Function | MediumTest| Level3)
{
    sptr<VSyncDistributor> distributor = new VSyncDistributor(vsyncController, "NullDVSync", 0, nullptr);
    ASSERT_NE(distributor, nullptr);
    ASSERT_EQ(distributor->GetDVSync(), nullptr);
}

HWTEST_F(VSyncDistributorTest, RegisterDeathRecipient_WithToken, Function | MediumTest| Level3)
{
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    sptr<VSyncConnection> conn = new VSyncConnection(vsyncDistributor, "DeathRecipient", token->AsObject());
    ASSERT_FALSE(conn->deathRecipientRegistered_);
    conn->RegisterDeathRecipient();
    ASSERT_TRUE(conn->deathRecipientRegistered_);
    // Second call is a no-op because the recipient is already registered.
    conn->RegisterDeathRecipient();
    ASSERT_TRUE(conn->deathRecipientRegistered_);
}
} // namespace
} // namespace Rosen
} // namespace OHOS