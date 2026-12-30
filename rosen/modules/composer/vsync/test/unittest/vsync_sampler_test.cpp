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
#include "vsync_sampler.h"
#include "vsync_generator.h"
#include "vsync_agent_registry.h"

#include "event_handler.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
namespace {
constexpr int32_t SAMPLER_NUMBER = 6;
constexpr int64_t PERIOD_CHECK_THRESHOLD = 1000000;
constexpr int64_t PERIOD_FOR_120 = 8333333;

static int64_t SystemTime()
{
    timespec t = {};
    clock_gettime(CLOCK_MONOTONIC, &t);
    return int64_t(t.tv_sec) * 1000000000LL + t.tv_nsec; // 1000000000ns == 1s
}
}
class VSyncSamplerTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    static void Reset();

    static inline sptr<VSyncSampler> vsyncSampler = nullptr;
    static constexpr const int32_t WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS = 5;
};

void VSyncSamplerTest::SetUpTestCase()
{
    vsyncSampler = CreateVSyncSampler();
}

void VSyncSamplerTest::TearDownTestCase()
{
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
}

void VSyncSamplerTest::Reset()
{
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->period_ = 0;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->phase_ = 0;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->referenceTime_ = 0;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->error_ = 0;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->firstSampleIndex_ = 0;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->numSamples_ = 0;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->modeUpdated_ = false;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->hardwareVSyncStatus_ = true;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->frameCount_ = 0;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->diffSum_ = 0;
}

namespace {
/*
* Function: GetHardwarePeriodTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call GetHardwarePeriod
 */
HWTEST_F(VSyncSamplerTest, GetHardwarePeriodTest, Function | MediumTest| Level3)
{
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->GetHardwarePeriod(), 0);
}

/*
* Function: AddSample001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call AddSample
 */
HWTEST_F(VSyncSamplerTest, AddSample001, Function | MediumTest| Level3)
{
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->AddSample(0), true);
    Reset();
}

/*
* Function: AddSample002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call AddSample
 */
HWTEST_F(VSyncSamplerTest, AddSample002, Function | MediumTest| Level3)
{
    bool ret = true;
    for (int i = 0; i < SAMPLER_NUMBER; i++) {
        ret = VSyncSamplerTest::vsyncSampler->AddSample(i);
    }
    ASSERT_EQ(ret, false);
    Reset();
}

/*
* Function: AddSample003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call AddSample
 */
HWTEST_F(VSyncSamplerTest, AddSample003, Function | MediumTest| Level3)
{
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->isAdaptive_ = true;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->lastAdaptiveTime_ = SystemTime();
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->hardwareVSyncStatus_ = true;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->numSamples_ = 0;
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->AddSample(18000000), true);
    Reset();
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->isAdaptive_ = false;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->lastAdaptiveTime_ = 0;
}

/*
* Function: AddSampleForAS
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call AddSample
 */
HWTEST_F(VSyncSamplerTest, AddSampleForAS, Function | MediumTest| Level3)
{
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->isAdaptive_ = true;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->lastAdaptiveTime_ = SystemTime();
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->hardwareVSyncStatus_ = true;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->numSamples_ = 0;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->frameCount_ = 0;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->diffSum_ = 0;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->period_ = PERIOD_FOR_120;

    auto generator = CreateVSyncGenerator();
    static_cast<impl::VSyncGenerator*>(generator.GetRefPtr())->pulse_ = 2700000;
    static_cast<impl::VSyncGenerator*>(generator.GetRefPtr())->period_ = PERIOD_FOR_120;
    for (int i = 0; i < 8; i++) {
        VSyncSamplerTest::vsyncSampler->AddSample(18000000 + PERIOD_FOR_120 * i);
    }
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->frameCount_, 8);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->diffSum_, 0);

    for (int i = 8; i < 15; i++) {
        VSyncSamplerTest::vsyncSampler->AddSample(18000000 + PERIOD_FOR_120 * i);
    }
    ASSERT_EQ(static_cast<impl::VSyncGenerator*>(generator.GetRefPtr())->referenceTime_,
        18000000 + PERIOD_FOR_120 * 14);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->frameCount_, 0);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->diffSum_, 0);

    VSyncSamplerTest::vsyncSampler->AddSample(18000000 + PERIOD_FOR_120 * 15 + 2700000);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->frameCount_, 1);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->diffSum_, 2700000);

    for (int i = 1; i < 360; i++) {
        VSyncSamplerTest::vsyncSampler->AddSample(18000000 + PERIOD_FOR_120 * (15 + i) + 2700000);
    }
    ASSERT_EQ(static_cast<impl::VSyncGenerator*>(generator.GetRefPtr())->referenceTime_,
        20700000 + PERIOD_FOR_120 * 374);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->frameCount_, 0);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->diffSum_, 0);

    static_cast<impl::VSyncGenerator*>(generator.GetRefPtr())->pulse_ = 0;
    VSyncSamplerTest::vsyncSampler->AddSample(18000000 + PERIOD_FOR_120 * 375 + 5400000);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->frameCount_, 1);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->diffSum_, 0);

    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->isAdaptive_ = false;
    VSyncSamplerTest::vsyncSampler->AddSample(18000000 + PERIOD_FOR_120 * 376 + 8100000);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->frameCount_, 1);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->diffSum_, 0);

    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->hardwareVSyncStatus_ = false;
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->AddSample(18000000 + PERIOD_FOR_120 * 377 + 8100000), true);
    Reset();
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->lastAdaptiveTime_ = 0;
}

/*
* Function: StartSample001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call StartSample
 */
HWTEST_F(VSyncSamplerTest, StartSample001, Function | MediumTest| Level3)
{
    bool ret = true;
    for (int i = 0; i < SAMPLER_NUMBER; i++) {
        ret = VSyncSamplerTest::vsyncSampler->AddSample(i);
    }
    ASSERT_EQ(ret, false);
    
    VSyncSamplerTest::vsyncSampler->StartSample(true);
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->AddSample(6), true);
    Reset();
}

/*
* Function: GetPeriod001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call GetPeriod
 */
HWTEST_F(VSyncSamplerTest, GetPeriod001, Function | MediumTest| Level3)
{
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->GetPeriod(), 0);
}

/*
* Function: GetPeriod002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call GetPeriod
 */
HWTEST_F(VSyncSamplerTest, GetPeriod002, Function | MediumTest| Level3)
{
    bool ret = true;
    for (int i = 0; i < SAMPLER_NUMBER; i++) {
        ret = VSyncSamplerTest::vsyncSampler->AddSample(i);
    }
    ASSERT_EQ(ret, false);
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->GetPeriod(), 1);
    Reset();
}

/*
* Function: GetPhase001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call GetPhase
 */
HWTEST_F(VSyncSamplerTest, GetPhase001, Function | MediumTest| Level3)
{
    VSyncSamplerTest::vsyncSampler->AddSample(0);
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->GetPhase(), 0);
    Reset();
}

/*
* Function: GetPhase002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call GetPhase
 */
HWTEST_F(VSyncSamplerTest, GetPhase002, Function | MediumTest| Level3)
{
    bool ret = true;
    for (int i = 0; i < SAMPLER_NUMBER; i++) {
        ret = VSyncSamplerTest::vsyncSampler->AddSample(i);
    }
    ASSERT_EQ(ret, false);
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->GetPhase(), 0);
    Reset();
}

/*
* Function: GetRefrenceTime001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call GetRefrenceTime
 */
HWTEST_F(VSyncSamplerTest, GetRefrenceTime001, Function | MediumTest| Level3)
{
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->GetRefrenceTime(), 0);
}

/*
* Function: GetRefrenceTime002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call GetRefrenceTime
 */
HWTEST_F(VSyncSamplerTest, GetRefrenceTime002, Function | MediumTest| Level3)
{
    bool ret = true;
    for (int i = 1; i < SAMPLER_NUMBER + 1; i++) {
        ret = VSyncSamplerTest::vsyncSampler->AddSample(i);
    }
    ASSERT_EQ(ret, false);
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->GetRefrenceTime(), 1);
}

/*
* Function: GetHardwarePeriod001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call GetHardwarePeriod
 */
HWTEST_F(VSyncSamplerTest, GetHardwarePeriod001, Function | MediumTest| Level3)
{
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->GetHardwarePeriod(), 1);
}

/*
* Function: GetHardwarePeriod002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call GetHardwarePeriod
 */
HWTEST_F(VSyncSamplerTest, GetHardwarePeriod002, Function | MediumTest| Level3)
{
    VSyncSamplerTest::vsyncSampler->SetPendingPeriod(1);
    bool ret = true;
    for (int i = 1; i < SAMPLER_NUMBER + 1; i++) {
        ret = VSyncSamplerTest::vsyncSampler->AddSample(i);
    }
    ASSERT_EQ(ret, false);
    VSyncSamplerTest::vsyncSampler->SetPendingPeriod(1);
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->GetHardwarePeriod(), 1);
    Reset();
}

/*
* Function: GetHardwarePeriod003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call GetHardwarePeriod
 */
HWTEST_F(VSyncSamplerTest, GetHardwarePeriod003, Function | MediumTest| Level3)
{
    VSyncSamplerTest::vsyncSampler->SetPendingPeriod(16666667); // 16666667ns
    bool ret = true;
    for (int i = 1; i <= 50; i++) { // add 50 samples
        ret = VSyncSamplerTest::vsyncSampler->AddSample(i * 16666667); // 16666667ns
    }
    ASSERT_EQ(ret, false);
    VSyncSamplerTest::vsyncSampler->SetPendingPeriod(8333333); // 8333333ns
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->GetHardwarePeriod(), 16666667); // 16666667ns
    VSyncSamplerTest::vsyncSampler->StartSample(true);
    VSyncSamplerTest::vsyncSampler->SetPendingPeriod(8333333); // 8333333ns
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->GetHardwarePeriod(), 8333333); // 8333333ns
    VSyncSamplerTest::vsyncSampler->SetPendingPeriod(0);
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->GetHardwarePeriod(), 8333333); // 8333333ns
    VSyncSamplerTest::vsyncSampler->SetPendingPeriod(-1);
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->GetHardwarePeriod(), 8333333); // 8333333ns
    Reset();
}

/*
* Function: AddPresentFenceTime001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call AddPresentFenceTime
 */
HWTEST_F(VSyncSamplerTest, AddPresentFenceTime001, Function | MediumTest| Level3)
{
    VSyncSamplerTest::vsyncSampler->SetVsyncEnabledScreenId(0);
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->AddPresentFenceTime(0, 6), true);
    Reset();
}

/*
* Function: AddPresentFenceTime002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call AddPresentFenceTime
 */
HWTEST_F(VSyncSamplerTest, AddPresentFenceTime002, Function | MediumTest| Level3)
{
    bool ret = true;
    for (int i = 1; i < SAMPLER_NUMBER + 1; i++) {
        ret = VSyncSamplerTest::vsyncSampler->AddSample(i);
    }
    ASSERT_EQ(ret, false);
    VSyncSamplerTest::vsyncSampler->SetVsyncEnabledScreenId(0);
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->AddPresentFenceTime(0, SAMPLER_NUMBER + 1), false);
    Reset();
}

/*
 * Function: AddPresentFenceTime003
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. preSetup: set vsyncEnabledScreenId 0
 *                  2. operation: test AddPresentFenceTime with screenId 0
 *                  3. result: AddPresentFenceTime function return true
 */
HWTEST_F(VSyncSamplerTest, AddPresentFenceTime003, Function | MediumTest| Level3)
{
    VSyncSamplerTest::vsyncSampler->SetVsyncEnabledScreenId(0);
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->AddPresentFenceTime(0, 0), true); // screenId 0
    Reset();
}

/*
 * Function: AddPresentFenceTime004
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. preSetup: set vsyncEnabledScreenId 0
 *                  2. operation: test AddPresentFenceTime with screenId 1
 *                  3. result: AddPresentFenceTime function return false
 */
HWTEST_F(VSyncSamplerTest, AddPresentFenceTime004, Function | MediumTest| Level3)
{
    VSyncSamplerTest::vsyncSampler->SetVsyncEnabledScreenId(0);
    ASSERT_EQ(VSyncSamplerTest::vsyncSampler->AddPresentFenceTime(1, 0), false); // screenId 1
    Reset();
}

/*
 * Function: AddPresentFenceTime005
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. preSetup: set vsyncEnabledScreenId 0
 *                  2. operation: test AddPresentFenceTime with screenId 1
 *                  3. result: AddPresentFenceTime function return false
 */
HWTEST_F(VSyncSamplerTest, AddPresentFenceTime005, Function | MediumTest| Level3)
{
    VSyncSamplerTest::vsyncSampler->SetVsyncEnabledScreenId(0);
    VSyncSamplerTest::vsyncSampler->AddPresentFenceTime(0, 0);
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->isAdaptive_ = true;
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->lastAdaptiveTime_ = INT64_MIN;
    auto generator = CreateVSyncGenerator();
    static_cast<impl::VSyncGenerator*>(generator.GetRefPtr())->period_ = 16000000;
    auto timeStamp = static_cast<impl::VSyncGenerator*>(generator.GetRefPtr())->period_ + 2 * PERIOD_CHECK_THRESHOLD;
    VSyncSamplerTest::vsyncSampler->AddPresentFenceTime(0, timeStamp);
    ASSERT_NE(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->lastAdaptiveTime_, INT64_MIN);

    VSyncSamplerTest::vsyncSampler->AddPresentFenceTime(0, 0);
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->lastAdaptiveTime_ = INT64_MIN;
    timeStamp = static_cast<impl::VSyncGenerator*>(generator.GetRefPtr())->period_ * 3;
    VSyncSamplerTest::vsyncSampler->AddPresentFenceTime(0, timeStamp);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->lastAdaptiveTime_, INT64_MIN);

    VSyncSamplerTest::vsyncSampler->AddPresentFenceTime(0, 0);
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->isAdaptive_ = false;
    timeStamp = static_cast<impl::VSyncGenerator*>(generator.GetRefPtr())->period_ + 2 * PERIOD_CHECK_THRESHOLD;
    VSyncSamplerTest::vsyncSampler->AddPresentFenceTime(0, timeStamp);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->lastAdaptiveTime_, INT64_MIN);

    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->lastAdaptiveTime_ = 0;
    Reset();
}

/*
* Function: DumpTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call Dump
 */
HWTEST_F(VSyncSamplerTest, DumpTest, Function | MediumTest| Level3)
{
    for (int i = 1; i <= 10; i++) { // add 10 samples
        VSyncSamplerTest::vsyncSampler->AddSample(i * 16666667); // 16666667ns
    }
    std::string result = "";
    VSyncSamplerTest::vsyncSampler->Dump(result);
    ASSERT_NE(result.find("VSyncSampler"), std::string::npos);
}

/*
* Function: RegSetScreenVsyncEnabledCallbackTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call RegSetScreenVsyncEnabledCallback
 */
HWTEST_F(VSyncSamplerTest, RegSetScreenVsyncEnabledCallbackTest, Function | MediumTest| Level3)
{
    bool result = false;
    VSyncSampler::SetScreenVsyncEnabledCallback cb = [&result](uint64_t screenId, bool enabled) {
        result = enabled;
    };
    VSyncSamplerTest::vsyncSampler->RegSetScreenVsyncEnabledCallback(cb);
    VSyncSamplerTest::vsyncSampler->SetScreenVsyncEnabledInRSMainThread(0, true);
    ASSERT_EQ(result, true);
    VSyncSamplerTest::vsyncSampler->SetScreenVsyncEnabledInRSMainThread(0, false);
    ASSERT_EQ(result, false);
    VSyncSamplerTest::vsyncSampler->RegSetScreenVsyncEnabledCallback(nullptr);
}

/*
* Function: AddNegativeSamplesTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test add negative samples
 */
HWTEST_F(VSyncSamplerTest, AddNegativeSamplesTest, Function | MediumTest| Level3)
{
    VSyncSamplerTest::vsyncSampler->StartSample(true);
    bool ret = true;
    for (int i = 1; i < SAMPLER_NUMBER + 1; i++) { // add 10 samples
        ret = VSyncSamplerTest::vsyncSampler->AddSample(i * -16666667); // 16666667ns
    }
    ASSERT_EQ(ret, true);
}

/*
* Function: AddSamplesVarianceOversizeTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test samples variance oversize
 */
HWTEST_F(VSyncSamplerTest, AddSamplesVarianceOversizeTest, Function | MediumTest| Level3)
{
    VSyncSamplerTest::vsyncSampler->StartSample(true);
    int64_t floatingScope = 1000000; // 1000000ms
    bool ret = true;
    for (int i = 1; i <= 50; i++) { // add 50 samples
        floatingScope *= -1;
        ret = VSyncSamplerTest::vsyncSampler->AddSample(i * 16666667 + floatingScope); // 16666667ns
    }
    ASSERT_EQ(ret, true);
}

/*
* Function: RecordDisplayVSyncStatusTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test RecordDisplayVSyncStatus
 */
HWTEST_F(VSyncSamplerTest, RecordDisplayVSyncStatusTest, Function | MediumTest| Level3)
{
    vsyncSampler->RecordDisplayVSyncStatus(true);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->displayVSyncStatus_, true);
    vsyncSampler->RecordDisplayVSyncStatus(false);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->displayVSyncStatus_, false);
}

/*
* Function: RollbackHardwareVSyncStatusTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test RollbackHardwareVSyncStatus
 */
HWTEST_F(VSyncSamplerTest, RollbackHardwareVSyncStatusTest, Function | MediumTest| Level3)
{
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->hardwareVSyncStatus_ = false;
    vsyncSampler->RecordDisplayVSyncStatus(true);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->displayVSyncStatus_, true);
    vsyncSampler->RollbackHardwareVSyncStatus();
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->hardwareVSyncStatus_, true);
    vsyncSampler->RecordDisplayVSyncStatus(false);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->displayVSyncStatus_, false);
    vsyncSampler->RollbackHardwareVSyncStatus();
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->hardwareVSyncStatus_, false);
}

/*
* Function: SetAdaptive
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetAdaptive
 */
HWTEST_F(VSyncSamplerTest, SetAdaptive, Function | MediumTest| Level3)
{
    static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->isAdaptive_ = false;
    vsyncSampler->SetAdaptive(false);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->isAdaptive_, false);
    vsyncSampler->SetAdaptive(true);
    ASSERT_EQ(static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr())->isAdaptive_, true);
}

/*
 * Function: RegSetScreenVsyncEnabledCallbackForRenderService
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test RegSetScreenVsyncEnabledCallbackForRenderService
 */
HWTEST_F(VSyncSamplerTest, RegSetScreenVsyncEnabledCallbackForRenderService, Function | MediumTest| Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->updateVsyncEnabledScreenIdCallback_ = [](bool vsyncEnabledScreenId)->bool{
        return false;};
    sampler->RegSetScreenVsyncEnabledCallbackForRenderService(true, nullptr);
    ASSERT_NE(sampler->updateVsyncEnabledScreenIdCallback_, nullptr);
    sampler->updateVsyncEnabledScreenIdCallback_ = nullptr;
}

/*
 * Function: RegSetScreenVsyncEnabledCallbackForRenderService
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test RegSetScreenVsyncEnabledCallbackForRenderService when
                       updateVsyncEnabledScreenIdCallback_ is nullptr
 *                  2. test RegSetScreenVsyncEnabledCallbackForRenderService when
                       updateVsyncEnabledScreenIdCallback_ return true
 *                  3. test RegSetScreenVsyncEnabledCallbackForRenderService when
                       handler is nullptr
 */
HWTEST_F(VSyncSamplerTest, RegSetScreenVsyncEnabledCallbackForRenderService002, Function | MediumTest| Level3)
{
    uint64_t vsyncEnabledScreenId = 0;
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->updateVsyncEnabledScreenIdCallback_ = nullptr;
    sampler->RegSetScreenVsyncEnabledCallbackForRenderService(vsyncEnabledScreenId, nullptr);
    sampler->updateVsyncEnabledScreenIdCallback_ = [](bool vsyncEnabledScreenId)->bool{
        return true;};
    sampler->RegSetScreenVsyncEnabledCallbackForRenderService(vsyncEnabledScreenId, nullptr);
    std::shared_ptr<OHOS::AppExecFwk::EventRunner> runner = AppExecFwk::EventRunner::Create(false);
    std::shared_ptr<OHOS::AppExecFwk::EventHandler> handler = std::make_shared<AppExecFwk::EventHandler>(runner);
    sampler->RegSetScreenVsyncEnabledCallbackForRenderService(vsyncEnabledScreenId + 1, handler);
    ASSERT_NE(sampler->vsyncEnabledScreenId_, vsyncEnabledScreenId);
    sampler->updateVsyncEnabledScreenIdCallback_ = nullptr;
}

/*
 * Function: ProcessVSyncScreenIdWhilePowerStatusChanged
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test ProcessVSyncScreenIdWhilePowerStatusChanged
 */
HWTEST_F(VSyncSamplerTest, ProcessVSyncScreenIdWhilePowerStatusChanged, Function | MediumTest| Level3)
{
    VSyncSamplerTest::vsyncSampler->ProcessVSyncScreenIdWhilePowerStatusChanged(100,
        ScreenPowerStatus::POWER_STATUS_ON, nullptr, false);
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    ASSERT_EQ(sampler->judgeVSyncEnabledScreenWhilePowerStatusChangedCallback_, nullptr);
}

/*
 * Function: ProcessVSyncScreenIdWhilePowerStatusChanged
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test ProcessVSyncScreenIdWhilePowerStatusChanged002
 */
HWTEST_F(VSyncSamplerTest, ProcessVSyncScreenIdWhilePowerStatusChanged002, Function | MediumTest| Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->ProcessVSyncScreenIdWhilePowerStatusChanged(100, ScreenPowerStatus::POWER_STATUS_OFF, nullptr, false);
    sampler->ProcessVSyncScreenIdWhilePowerStatusChanged(100, ScreenPowerStatus::POWER_STATUS_SUSPEND, nullptr, false);

    ASSERT_EQ(sampler->judgeVSyncEnabledScreenWhilePowerStatusChangedCallback_, nullptr);
    sampler->vsyncEnabledScreenId_ = 0;
    sampler->RegJudgeVSyncEnabledScreenWhilePowerStatusChangedCallback([](uint64_t screenId,
        ScreenPowerStatus status, uint64_t enabledScreenId)->uint64_t{return 0;});
    sampler->ProcessVSyncScreenIdWhilePowerStatusChanged(100, ScreenPowerStatus::POWER_STATUS_ON, nullptr, true);
    sampler->vsyncEnabledScreenId_ = 1;
    sampler->ProcessVSyncScreenIdWhilePowerStatusChanged(100, ScreenPowerStatus::POWER_STATUS_ON, nullptr, true);
    ASSERT_NE(sampler->judgeVSyncEnabledScreenWhilePowerStatusChangedCallback_, nullptr);
}

/*
 * Function: JudgeVSyncEnabledScreenWhileHotPlug
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test JudgeVSyncEnabledScreenWhileHotPlug
 */
HWTEST_F(VSyncSamplerTest, JudgeVSyncEnabledScreenWhileHotPlug, Function | MediumTest| Level3)
{
    uint64_t id = 100;
    VSyncSamplerTest::vsyncSampler->SetVsyncEnabledScreenId(id);
    VSyncSamplerTest::vsyncSampler->RegUpdateFoldScreenConnectStatusLockedCallback([](uint64_t screenId,
        bool connected){return;});
    uint64_t enableId = VSyncSamplerTest::vsyncSampler->JudgeVSyncEnabledScreenWhileHotPlug(id + 1, true);
    ASSERT_EQ(enableId, id);
}

/*
 * Function: JudgeVSyncEnabledScreenWhileHotPlug
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test JudgeVSyncEnabledScreenWhileHotPlug002
 */
HWTEST_F(VSyncSamplerTest, JudgeVSyncEnabledScreenWhileHotPlug002, Function | MediumTest| Level3)
{
    uint64_t id = 100;
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->SetVsyncEnabledScreenId(id);
    sampler->updateFoldScreenConnectStatusLockedCallback_ = nullptr;
    uint64_t enableId = sampler->JudgeVSyncEnabledScreenWhileHotPlug(id + 1, true);
    ASSERT_EQ(enableId, INVALID_SCREEN_ID);
    sampler->vsyncEnabledScreenId_ = -1;
    sampler->RegUpdateFoldScreenConnectStatusLockedCallback([](uint64_t screenId, bool connected) {return;});
    enableId = sampler->JudgeVSyncEnabledScreenWhileHotPlug(id, true);
    ASSERT_EQ(enableId, id);
    sampler->vsyncEnabledScreenId_ = id + 1;
    enableId = sampler->JudgeVSyncEnabledScreenWhileHotPlug(id, false);
    ASSERT_EQ(enableId, sampler->vsyncEnabledScreenId_);
    sampler->vsyncEnabledScreenId_ = id;
    sampler->RegGetScreenVsyncEnableByIdCallback([](uint64_t vsyncEnabledScreenId)->uint64_t{return 0;});
    enableId = sampler->JudgeVSyncEnabledScreenWhileHotPlug(id, false);
    ASSERT_EQ(enableId, 0);
}

/*
 * Function: RegUpdateVsyncEnabledScreenIdCallback
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test RegUpdateVsyncEnabledScreenIdCallback
 */
HWTEST_F(VSyncSamplerTest, RegUpdateVsyncEnabledScreenIdCallback, Function | MediumTest| Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->RegUpdateVsyncEnabledScreenIdCallback([](uint64_t screenId)->bool{return true;});
    ASSERT_NE(sampler->updateVsyncEnabledScreenIdCallback_, nullptr);
    sampler->updateVsyncEnabledScreenIdCallback_ = nullptr;
}

/*
 * Function: RegJudgeVSyncEnabledScreenWhilePowerStatusChangedCallback
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test RegJudgeVSyncEnabledScreenWhilePowerStatusChangedCallback
 */
HWTEST_F(VSyncSamplerTest, RegJudgeVSyncEnabledScreenWhilePowerStatusChangedCallback, Function | MediumTest| Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->RegJudgeVSyncEnabledScreenWhilePowerStatusChangedCallback([](uint64_t screenId,
        ScreenPowerStatus status, uint64_t enabledScreenId)->uint64_t{return 0;});
    ASSERT_NE(sampler->judgeVSyncEnabledScreenWhilePowerStatusChangedCallback_, nullptr);
    sampler->judgeVSyncEnabledScreenWhilePowerStatusChangedCallback_ = nullptr;
}

/*
 * Function: RegUpdateFoldScreenConnectStatusLockedCallback
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test RegUpdateFoldScreenConnectStatusLockedCallback
 */
HWTEST_F(VSyncSamplerTest, RegUpdateFoldScreenConnectStatusLockedCallback, Function | MediumTest| Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->RegUpdateFoldScreenConnectStatusLockedCallback([](uint64_t screenId,
        bool connected){return;});
    ASSERT_NE(sampler->updateFoldScreenConnectStatusLockedCallback_, nullptr);
    sampler->updateFoldScreenConnectStatusLockedCallback_ = nullptr;
}

/*
 * Function: RegSetScreenVsyncEnableByIdCallback
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test RegSetScreenVsyncEnableByIdCallback
 */
HWTEST_F(VSyncSamplerTest, RegSetScreenVsyncEnableByIdCallback, Function | MediumTest| Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->RegSetScreenVsyncEnableByIdCallback([](uint64_t vsyncEnabledScreenId,
        uint64_t screenId, bool enabled){return;});
    ASSERT_NE(sampler->setScreenVsyncEnableByIdCallback_, nullptr);
    sampler->setScreenVsyncEnableByIdCallback_ = nullptr;
}

/*
 * Function: RegGetScreenVsyncEnableByIdCallback
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. test RegGetScreenVsyncEnableByIdCallback
 */
HWTEST_F(VSyncSamplerTest, RegGetScreenVsyncEnableByIdCallback, Function | MediumTest| Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->RegGetScreenVsyncEnableByIdCallback([](uint64_t vsyncEnabledScreenId)->uint64_t{return 0;});
    ASSERT_NE(sampler->getScreenVsyncEnableByIdCallback_, nullptr);
    sampler->getScreenVsyncEnableByIdCallback_ = nullptr;
}

/*
* Function: SetMultiTeCalibrationAllowedTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetMultiTeCalibrationAllowed with allowed=false
*/
HWTEST_F(VSyncSamplerTest, SetMultiTeCalibrationAllowedTest001, Function | MediumTest| Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->fastConsumeEnded_ = true;
    vsyncSampler->SetMultiTeCalibrationAllowed(false);
    ASSERT_EQ(sampler->fastConsumeEnded_, false);
    // restore default so following tests are not affected
    sampler->fastConsumeEnded_ = true;
}

/*
* Function: SetMultiTeCalibrationAllowedTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetMultiTeCalibrationAllowed with allowed=true, newReferenceTime greater
*/
HWTEST_F(VSyncSamplerTest, SetMultiTeCalibrationAllowedTest002, Function | MediumTest| Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->fastConsumeEnded_ = false;
    sampler->presentFenceTimeOffset_ = 0;
    constexpr uint32_t lastIdx =
        (0u + impl::VSyncSampler::NUM_PRESENT - 1u) % impl::VSyncSampler::NUM_PRESENT;
    sampler->presentFenceTime_[lastIdx] = 5000; // 5000 > referenceTime_
    sampler->referenceTime_ = 1000;
    vsyncSampler->SetMultiTeCalibrationAllowed(true);
    ASSERT_EQ(sampler->fastConsumeEnded_, true);
    ASSERT_EQ(sampler->referenceTime_, 5000); // updated to the larger value
    sampler->fastConsumeEnded_ = true;
    Reset();
}

/*
* Function: SetMultiTeCalibrationAllowedTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test SetMultiTeCalibrationAllowed with allowed=true, newReferenceTime not greater
*/
HWTEST_F(VSyncSamplerTest, SetMultiTeCalibrationAllowedTest003, Function | MediumTest| Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->fastConsumeEnded_ = false;
    sampler->presentFenceTimeOffset_ = 0;
    constexpr uint32_t lastIdx =
        (0u + impl::VSyncSampler::NUM_PRESENT - 1u) % impl::VSyncSampler::NUM_PRESENT;
    sampler->presentFenceTime_[lastIdx] = 200; // 200 < referenceTime_
    sampler->referenceTime_ = 9000;
    vsyncSampler->SetMultiTeCalibrationAllowed(true);
    ASSERT_EQ(sampler->fastConsumeEnded_, true);
    ASSERT_EQ(sampler->referenceTime_, 9000); // not updated
    sampler->fastConsumeEnded_ = true;
    Reset();
}

/*
* Function: AddPresentFenceTimeFastConsumeEndedTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test AddPresentFenceTime returns false when fastConsumeEnded_ is false
*/
HWTEST_F(VSyncSamplerTest, AddPresentFenceTimeFastConsumeEndedTest, Function | MediumTest| Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->fastConsumeEnded_ = false;
    vsyncSampler->SetVsyncEnabledScreenId(0);
    // fastConsumeEnded_ is false, AddPresentFenceTime must return false regardless of modeUpdated_/error_
    ASSERT_EQ(vsyncSampler->AddPresentFenceTime(0, 1000), false);
    // restore default
    sampler->fastConsumeEnded_ = true;
    Reset();
}

/*
* Function: AddPresentFenceTimeFastConsumeEndedTrueTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test AddPresentFenceTime skips the fastConsumeEnded_ early return when true
*/
HWTEST_F(VSyncSamplerTest, AddPresentFenceTimeFastConsumeEndedTrueTest, Function | MediumTest| Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    Reset();
    sampler->fastConsumeEnded_ = true; // explicitly true -> the if (!fastConsumeEnded_) branch is NOT taken
    sampler->modeUpdated_ = false; // !modeUpdated_ -> return true
    vsyncSampler->SetVsyncEnabledScreenId(0);
    ASSERT_EQ(vsyncSampler->AddPresentFenceTime(0, 1000), true); // reaches the final return
    sampler->fastConsumeEnded_ = true;
    Reset();
}

/*
* Function: UpdateModeForASLockedFastConsumeEndedTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test UpdateModeForASLocked returns early when fastConsumeEnded_ is false
*/
HWTEST_F(VSyncSamplerTest, UpdateModeForASLockedFastConsumeEndedTest, Function | MediumTest| Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    Reset();
    sampler->isAdaptive_ = true;
    sampler->period_ = PERIOD_FOR_120;
    sampler->numSamples_ = 2; // > 1 to pass the numSamples_ check
    sampler->frameCount_ = 0;
    sampler->diffSum_ = 0;
    sampler->samples_[0] = 1000;
    sampler->samples_[1] = 1000 + PERIOD_FOR_120; // diff == period_ -> asTriggered false
    sampler->fastConsumeEnded_ = false; // fastConsumeEnded_ false -> return early
    auto generator = CreateVSyncGenerator();
    static_cast<impl::VSyncGenerator*>(generator.GetRefPtr())->pulse_ = 2700000; // > 0
    sampler->UpdateModeForASLocked();
    // frameCount_ still incremented before the fastConsumeEnded_ check
    ASSERT_EQ(sampler->frameCount_, 1);
    // diffSum_ computed before the check (== 0 because diff == period_)
    ASSERT_EQ(sampler->diffSum_, 0);
    // not reset by the normal/AS UpdateMode branch (early returned)
    ASSERT_EQ(sampler->isAdaptive_, true);
    sampler->fastConsumeEnded_ = true;
    static_cast<impl::VSyncGenerator*>(generator.GetRefPtr())->pulse_ = 0;
    Reset();
}

/*
* Function: UpdateModeForASLockedAsTriggeredTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test UpdateModeForASLocked returns early when asTriggered is true
*/
HWTEST_F(VSyncSamplerTest, UpdateModeForASLockedAsTriggeredTest, Function | MediumTest| Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    Reset();
    sampler->isAdaptive_ = true;
    sampler->period_ = PERIOD_FOR_120;
    sampler->numSamples_ = 2;
    sampler->frameCount_ = 0;
    sampler->diffSum_ = 0;
    // diff far from period_ -> |diff - period_| % period_ > pulse * ADAPTIVE_DIFF_RATIO
    sampler->samples_[0] = 0;
    sampler->samples_[1] = PERIOD_FOR_120 / 2; // diff = period_/2, |diff-period_|%period_ = period_/2
    sampler->fastConsumeEnded_ = true; // pass the fastConsumeEnded_ check
    auto generator = CreateVSyncGenerator();
    // pulse small enough that asTriggered is true: pulse * 0.6 < period_/2
    static_cast<impl::VSyncGenerator*>(generator.GetRefPtr())->pulse_ = 1000000; // 1000000 * 0.6 = 600000 < 4166666
    sampler->UpdateModeForASLocked();
    // frameCount_ incremented before asTriggered check
    ASSERT_EQ(sampler->frameCount_, 1);
    // not reset by the normal/AS UpdateMode branch (early returned by asTriggered)
    ASSERT_EQ(sampler->isAdaptive_, true);
    static_cast<impl::VSyncGenerator*>(generator.GetRefPtr())->pulse_ = 0;
    Reset();
}

/*
 * Function: SetAndGetCalibrationStateTest
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. call SetCalibrationState then GetCalibrationState returns the same state
 */
HWTEST_F(VSyncSamplerTest, SetAndGetCalibrationStateTest, Function | MediumTest| Level3)
{
    int64_t period = PERIOD_FOR_120;
    int64_t phase = 1000;
    int64_t referenceTime = 123456789;
    VSyncSamplerTest::vsyncSampler->SetCalibrationState(period, phase, referenceTime);

    int64_t outPeriod = 0;
    int64_t outPhase = 0;
    int64_t outReferenceTime = 0;
    VSyncSamplerTest::vsyncSampler->GetCalibrationState(outPeriod, outPhase, outReferenceTime);
    EXPECT_EQ(outPeriod, period);
    EXPECT_EQ(outPhase, phase);
    EXPECT_EQ(outReferenceTime, referenceTime);
    Reset();
}

/*
 * Function: GetCalibrationStateDefaultTest
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. GetCalibrationState returns zero state after Reset
 */
HWTEST_F(VSyncSamplerTest, GetCalibrationStateDefaultTest, Function | MediumTest| Level3)
{
    Reset();
    int64_t period = -1;
    int64_t phase = -1;
    int64_t referenceTime = -1;
    VSyncSamplerTest::vsyncSampler->GetCalibrationState(period, phase, referenceTime);
    EXPECT_EQ(period, 0);
    EXPECT_EQ(phase, 0);
    EXPECT_EQ(referenceTime, 0);
}
/*
 * Function: AddSample_AdaptiveHardwareOff
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test AddSample returns true in adaptive mode when hardware VSync is off
 */
HWTEST_F(VSyncSamplerTest, AddSample_AdaptiveHardwareOff, Function | MediumTest | Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->isAdaptive_ = true;
    sampler->hardwareVSyncStatus_ = false;
    sampler->numSamples_ = 0;
    ASSERT_EQ(vsyncSampler->AddSample(1000000), true);
    Reset();
    sampler->isAdaptive_ = false;
}

/*
 * Function: UpdateModeForASLocked_NoPulse
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test UpdateModeForASLocked takes no-pulse branch
 */
HWTEST_F(VSyncSamplerTest, UpdateModeForASLocked_NoPulse, Function | MediumTest | Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    auto generator = static_cast<impl::VSyncGenerator*>(sampler->generator_.GetRefPtr());
    int64_t savedPulse = generator->pulse_;
    sampler->isAdaptive_ = true;
    sampler->period_ = PERIOD_FOR_120;
    sampler->firstSampleIndex_ = 0;
    sampler->samples_[0] = 0;
    sampler->samples_[1] = PERIOD_FOR_120;
    sampler->numSamples_ = 2;
    sampler->frameCount_ = 1;
    generator->pulse_ = 0;
    sampler->UpdateModeForASLocked();
    generator->pulse_ = savedPulse;
    sampler->isAdaptive_ = false;
    Reset();
}

/*
 * Function: UpdateReferenceTimeLocked_FrameRateChanging
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test UpdateReferenceTimeLocked in frame-rate-changing branch
 */
HWTEST_F(VSyncSamplerTest, UpdateReferenceTimeLocked_FrameRateChanging, Function | MediumTest | Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    auto generator = static_cast<impl::VSyncGenerator*>(sampler->generator_.GetRefPtr());
    generator->SetFrameRateChangingStatus(true);
    sampler->firstSampleIndex_ = 0;
    sampler->samples_[0] = 0;
    sampler->samples_[1] = PERIOD_FOR_120;
    sampler->numSamples_ = 2;
    sampler->UpdateReferenceTimeLocked();
    generator->SetFrameRateChangingStatus(false);
    Reset();
}

/*
 * Function: UpdateErrorLocked_NoErrorSamples
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test UpdateErrorLocked sets error to 0 when no valid present fence samples
 */
HWTEST_F(VSyncSamplerTest, UpdateErrorLocked_NoErrorSamples, Function | MediumTest | Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->modeUpdated_ = true;
    sampler->period_ = 10000000;
    for (uint32_t i = 0; i < impl::VSyncSampler::NUM_PRESENT; i++) {
        sampler->presentFenceTime_[i] = -1;
    }
    sampler->UpdateErrorLocked();
    ASSERT_EQ(sampler->error_, 0);
    Reset();
}

/*
 * Function: AddPresentFenceTime_AdaptiveSample
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test AddPresentFenceTime detects adaptive sample and updates lastAdaptiveTime_
 */
HWTEST_F(VSyncSamplerTest, AddPresentFenceTime_AdaptiveSample, Function | MediumTest | Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    auto generator = static_cast<impl::VSyncGenerator*>(sampler->generator_.GetRefPtr());
    int64_t savedPulse = generator->pulse_;
    sampler->isAdaptive_ = true;
    sampler->vsyncEnabledScreenId_ = 0;
    sampler->period_ = PERIOD_FOR_120;
    sampler->presentFenceTimeOffset_ = 0;
    sampler->presentFenceTime_[impl::VSyncSampler::NUM_PRESENT - 1] = 0;
    generator->pulse_ = 2700000;
    vsyncSampler->AddPresentFenceTime(0, PERIOD_FOR_120);
    ASSERT_GT(sampler->lastAdaptiveTime_, 0);
    generator->pulse_ = savedPulse;
    sampler->isAdaptive_ = false;
    Reset();
}

/*
 * Function: CheckIfFirstRefreshAfterIdle
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test CheckIfFirstRefreshAfterIdleLocked triggers StartRefresh after idle
 */
HWTEST_F(VSyncSamplerTest, CheckIfFirstRefreshAfterIdle, Function | MediumTest | Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    auto generator = static_cast<impl::VSyncGenerator*>(sampler->generator_.GetRefPtr());
    int64_t now = SystemTime();
    sampler->presentFenceTimeOffset_ = 1;
    sampler->presentFenceTime_[1] = now;
    sampler->presentFenceTime_[0] = now - 1000000000; // 1s > 900ms idle threshold
    generator->startRefresh_ = false;
    sampler->CheckIfFirstRefreshAfterIdleLocked();
    ASSERT_EQ(generator->startRefresh_, true);
    generator->startRefresh_ = false;
    Reset();
}

/*
 * Function: RegSetScreenVsyncCallbackForRenderService_ReturnsFalse
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test callback is not registered when updateVsyncEnabledScreenIdCallback_ returns false
 */
HWTEST_F(VSyncSamplerTest, RegSetScreenVsyncCallbackForRenderService_ReturnsFalse, Function | MediumTest | Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->updateVsyncEnabledScreenIdCallback_ = [](uint64_t) { return false; };
    sampler->setScreenVsyncEnabledCallback_ = nullptr;
    vsyncSampler->RegSetScreenVsyncEnabledCallbackForRenderService(0, nullptr);
    ASSERT_EQ(sampler->setScreenVsyncEnabledCallback_, nullptr);
}

/*
 * Function: StartSample_Disabled
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test StartSample returns API_FAILED when sampler is disabled
 */
HWTEST_F(VSyncSamplerTest, StartSample_Disabled, Function | MediumTest | Level3)
{
    vsyncSampler->SetVsyncSamplerEnabled(false);
    ASSERT_EQ(vsyncSampler->StartSample(true), VSYNC_ERROR_API_FAILED);
    vsyncSampler->SetVsyncSamplerEnabled(true);
    Reset();
}

/*
 * Function: UpdateModeLocked_PeriodZero
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test UpdateModeLocked returns early when computed period is zero
 */
HWTEST_F(VSyncSamplerTest, UpdateModeLocked_PeriodZero, Function | MediumTest | Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->hardwareVSyncStatus_ = true;
    sampler->isAdaptive_ = false;
    sampler->modeUpdated_ = false;
    sampler->firstSampleIndex_ = 0;
    sampler->numSamples_ = 6;
    for (uint32_t i = 0; i < sampler->numSamples_; i++) {
        sampler->samples_[i] = 1000000; // all identical -> diffs are zero
    }
    sampler->UpdateModeLocked();
    ASSERT_EQ(sampler->GetPeriod(), 0);
    Reset();
}

/*
 * Function: AddSample_MaxSamplesWrap
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test AddSample wraps samples and resets count in adaptive mode
 */
HWTEST_F(VSyncSamplerTest, AddSample_MaxSamplesWrap, Function | MediumTest | Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    sampler->hardwareVSyncStatus_ = true;
    sampler->isAdaptive_ = false;
    sampler->numSamples_ = 0;
    for (uint32_t i = 0; i < impl::VSyncSampler::MAX_SAMPLES + 1; i++) {
        vsyncSampler->AddSample(static_cast<int64_t>(1000000 + i * 1000000));
    }
    ASSERT_EQ(sampler->numSamples_, impl::VSyncSampler::MAX_SAMPLES - 1);

    sampler->isAdaptive_ = true;
    sampler->numSamples_ = 0;
    for (uint32_t i = 0; i < impl::VSyncSampler::MAX_SAMPLES + 1; i++) {
        vsyncSampler->AddSample(static_cast<int64_t>(2000000 + i * 1000000));
    }
    ASSERT_EQ(sampler->numSamples_, 0u);

    sampler->isAdaptive_ = false;
    Reset();
}

HWTEST_F(VSyncSamplerTest, CreateVSyncSampler_MultiScreenBranches, Function | MediumTest| Level3)
{
    auto& registry = VsyncAgentRegistry::GetInstance();
    const bool savedEnabled = registry.IsMultiScreenVsyncEnabled();
    const sptr<IVSyncManagerAgent> savedAgent = registry.GetAgent();

    registry.SetMultiScreenVsyncEnabled(false);
    ASSERT_NE(CreateVSyncSampler(), nullptr);

    registry.SetMultiScreenVsyncEnabled(true);
    registry.SetAgent(nullptr);
    ASSERT_EQ(CreateVSyncSampler(), nullptr);

    registry.SetAgent(savedAgent);
    registry.SetMultiScreenVsyncEnabled(savedEnabled);
}

HWTEST_F(VSyncSamplerTest, RegSetScreenVsyncEnabledCallbackForRenderService_TaskBody,
    Function | MediumTest| Level3)
{
    auto sampler = static_cast<impl::VSyncSampler*>(vsyncSampler.GetRefPtr());
    auto callCount = std::make_shared<int32_t>(0);
    sampler->updateVsyncEnabledScreenIdCallback_ = [](uint64_t) { return true; };
    sampler->setScreenVsyncEnableByIdCallback_ = [callCount](uint64_t, uint64_t, bool) {
        (*callCount)++;
    };
    auto runner = AppExecFwk::EventRunner::Create(true);
    auto handler = std::make_shared<AppExecFwk::EventHandler>(runner);
    sampler->RegSetScreenVsyncEnabledCallbackForRenderService(1, handler);
    ASSERT_NE(sampler->setScreenVsyncEnabledCallback_, nullptr);
    sampler->setScreenVsyncEnabledCallback_(2, true);
    // Drain the task queue so the posted task has run before asserting.
    handler->PostSyncTask([]() {});
    ASSERT_EQ(*callCount, 1);

    sampler->setScreenVsyncEnableByIdCallback_ = nullptr;
    sampler->updateVsyncEnabledScreenIdCallback_ = nullptr;
    sampler->setScreenVsyncEnabledCallback_ = nullptr;
    runner->Stop();
}

HWTEST_F(VSyncSamplerTest, SetCalibrationState_NullGeneratorBranch, Function | MediumTest| Level3)
{
    sptr<impl::VSyncSampler> sampler = new impl::VSyncSampler(nullptr);
    ASSERT_EQ(sampler->GetGenerator(), nullptr);
    sampler->SetCalibrationState(8333333, 100, 200);
    int64_t period = 0;
    int64_t phase = 0;
    int64_t referenceTime = 0;
    sampler->GetCalibrationState(period, phase, referenceTime);
    ASSERT_EQ(period, 8333333);
    ASSERT_EQ(phase, 100);
    ASSERT_EQ(referenceTime, 200);
}
} // namespace
} // namespace Rosen
} // namespace OHOS