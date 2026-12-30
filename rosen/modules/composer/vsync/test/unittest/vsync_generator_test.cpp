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

#include "vsync_generator.h"
#include "vsync_controller.h"
#include "vsync_distributor.h"
#include "vsync_receiver.h"
#include "vsync_iconnection_token.h"
#include "ffrt_inner.h"
#include <event_handler.h>
#include "dvsync.h"

#include <gtest/gtest.h>

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
static int64_t SystemTime()
{
    timespec t = {};
    clock_gettime(CLOCK_MONOTONIC, &t);
    return int64_t(t.tv_sec) * 1000000000LL + t.tv_nsec; // 1000000000ns == 1s
}

class VSyncGeneratorTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    static inline void OnVSync(int64_t now, void* data) {}

    static inline sptr<VSyncGenerator> vsyncGenerator_;
    static constexpr const int32_t WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS = 5;
    static inline sptr<VSyncController> appController;
    static inline sptr<VSyncController> rsController;
    static inline sptr<VSyncDistributor> appDistributor;
    static inline sptr<VSyncDistributor> rsDistributor;
    static inline std::shared_ptr<VSyncReceiver> receiver;
    static inline std::shared_ptr<AppExecFwk::EventRunner> runner_ = nullptr;
    static inline std::shared_ptr<AppExecFwk::EventHandler> handler_ = nullptr;
};

void VSyncGeneratorTest::SetUpTestCase()
{
    vsyncGenerator_ = CreateVSyncGenerator();
    appController = new VSyncController(vsyncGenerator_, 0);
    rsController = new VSyncController(vsyncGenerator_, 0);
    appDistributor = new VSyncDistributor(appController, "app");
    rsDistributor = new VSyncDistributor(rsController, "rs");
    vsyncGenerator_->SetRSDistributor(rsDistributor);
    vsyncGenerator_->SetAppDistributor(appDistributor);
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    sptr<VSyncConnection> conn = new VSyncConnection(rsDistributor, "generator_test", token->AsObject());
    rsDistributor->AddConnection(conn);
    runner_ = AppExecFwk::EventRunner::Create(false);
    handler_ = std::make_shared<AppExecFwk::EventHandler>(runner_);
    receiver = std::make_shared<VSyncReceiver>(conn, token->AsObject(), handler_, "generator_test");
    receiver->Init();
}

void VSyncGeneratorTest::TearDownTestCase()
{
    sleep(WAIT_SYSTEM_ABILITY_REPORT_DATA_SECONDS);
    vsyncGenerator_ = nullptr;
    DestroyVSyncGenerator();
    receiver->looper_->RemoveFileDescriptorListener(receiver->fd_);
    receiver->looper_ = nullptr;
    receiver->fd_ = -1;
}

class VSyncGeneratorTestCallback : public VSyncGenerator::Callback {
public:
    void OnVSyncEvent(int64_t now, int64_t period,
        uint32_t refreshRate, VSyncMode vsyncMode, uint32_t vsyncMaxRefreshRate) override;
    void OnPhaseOffsetChanged(int64_t phaseOffset) override;
    void OnConnsRefreshRateChanged(const std::vector<std::pair<uint64_t, uint32_t>> &refreshRates) override;
    int64_t GetPhaseOffset() override;
};

void VSyncGeneratorTestCallback::OnVSyncEvent(int64_t now, int64_t period,
    uint32_t refreshRate, VSyncMode vsyncMode, uint32_t vsyncMaxRefreshRate)
{
}

void VSyncGeneratorTestCallback::OnPhaseOffsetChanged(int64_t phaseOffset)
{
}

void VSyncGeneratorTestCallback::OnConnsRefreshRateChanged(
    const std::vector<std::pair<uint64_t, uint32_t>> &refreshRates)
{
}

int64_t VSyncGeneratorTestCallback::GetPhaseOffset()
{
    return 0;
}

namespace {
std::pair<sptr<impl::VSyncGenerator>, bool> CreateStoppedLtpoGenerator()
{
    sptr<impl::VSyncGenerator> generatorImpl = new impl::VSyncGenerator();
    if (generatorImpl->isUseFfrt_) {
        return { generatorImpl, false };
    }
    {
        std::unique_lock<std::mutex> locker(generatorImpl->mutex_);
        generatorImpl->vsyncThreadRunning_ = false;
    }
    if (generatorImpl->thread_.joinable()) {
        generatorImpl->con_.notify_all();
        generatorImpl->thread_.join();
    }
    auto modeRet = generatorImpl->SetVSyncMode(VSYNC_MODE_LTPO);
    auto rateRet = generatorImpl->SetVSyncMaxRefreshRate(120);
    return { generatorImpl, modeRet == VSYNC_ERROR_OK && rateRet == VSYNC_ERROR_OK };
}

// Build a fresh VSyncGenerator with its vsync thread stopped, so private state can be
// manipulated and private methods called directly without racing with the thread loop.
sptr<impl::VSyncGenerator> CreateStoppedGeneratorForTest()
{
    sptr<impl::VSyncGenerator> gen = new impl::VSyncGenerator(true);
    {
        std::unique_lock<std::mutex> locker(gen->mutex_);
        gen->vsyncThreadRunning_ = false;
    }
    if (gen->ffrtThread_->joinable()) {
        gen->con_.notify_all();
        gen->ffrtThread_->join();
    }
    return gen;
}

/*
* Function: ThreadTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test thread
 */
HWTEST_F(VSyncGeneratorTest, ThreadTest001, Function | MediumTest| Level0)
{
    sptr<impl::VSyncGenerator> generatorImpl = new impl::VSyncGenerator(true);
    ASSERT_TRUE(generatorImpl->isUseFfrt_);
    {
        std::unique_lock<std::mutex> locker(generatorImpl->mutex_);
        generatorImpl->vsyncThreadRunning_ = false;
    }
    if (generatorImpl->ffrtThread_->joinable()) {
        generatorImpl->con_.notify_all();
        generatorImpl->ffrtThread_->join();
    }
    ASSERT_FALSE(generatorImpl->ffrtThread_->joinable());
    generatorImpl = nullptr;
}

/*
* Function: ThreadTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test thread
 */
HWTEST_F(VSyncGeneratorTest, ThreadTest002, Function | MediumTest| Level0)
{
    sptr<impl::VSyncGenerator> generatorImpl = new impl::VSyncGenerator();
    ASSERT_FALSE(generatorImpl->isUseFfrt_);
    {
        std::unique_lock<std::mutex> locker(generatorImpl->mutex_);
        generatorImpl->vsyncThreadRunning_ = false;
    }
    if (generatorImpl->thread_.joinable()) {
        generatorImpl->con_.notify_all();
        generatorImpl->thread_.join();
    }
    ASSERT_FALSE(generatorImpl->thread_.joinable());
    generatorImpl = nullptr;
}

/*
* Function: CheckSampleIsAdaptiveTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test CheckSampleIsAdaptive
 */
HWTEST_F(VSyncGeneratorTest, CheckSampleIsAdaptiveTest001, Function | MediumTest| Level0)
{
    int64_t period = 16666666; // 16666666ns
    int64_t referenceTime = SystemTime();
    vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    vsyncGenerator_->UpdateMode(period, 0, referenceTime);
    // 20000000ns
    ASSERT_EQ(vsyncGenerator_->CheckSampleIsAdaptive(20000000), true);
    // 16500000ns
    ASSERT_EQ(vsyncGenerator_->CheckSampleIsAdaptive(16500000), false);
}

/*
* Function: CheckAndUpdateReferenceTimeTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test CheckAndUpdateReferenceTime
 */
HWTEST_F(VSyncGeneratorTest, CheckAndUpdateReferenceTimeTest001, Function | MediumTest| Level0)
{
    ASSERT_EQ(vsyncGenerator_->CheckAndUpdateReferenceTime(-1, -1), VSYNC_ERROR_INVALID_ARGUMENTS);
    // 2000000000ns
    ASSERT_EQ(vsyncGenerator_->CheckAndUpdateReferenceTime(-1, 2000000000), VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(vsyncGenerator_->CheckAndUpdateReferenceTime(8333333, -1), VSYNC_ERROR_INVALID_ARGUMENTS); // 8333333ns
    // 8333333ns, 2000000000ns
    ASSERT_EQ(vsyncGenerator_->CheckAndUpdateReferenceTime(8333333, 2000000000), VSYNC_ERROR_API_FAILED);
}

/*
* Function: CheckAndUpdateReferenceTimeTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test CheckAndUpdateReferenceTime
 */
HWTEST_F(VSyncGeneratorTest, CheckAndUpdateReferenceTimeTest002, Function | MediumTest| Level0)
{
    VsyncError ret = vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    vsyncGenerator_->SetPendingMode(16666667, 1000000000); // 16666667ns, 1000000000ns
    ret = vsyncGenerator_->UpdateMode(8333333, 0, 1000000000); // 8333333ns, 1000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    int64_t refreshRate = 120; // 120hz
    int64_t rsVsyncCount = 0;
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    usleep(100000); // 100000us
    ret = vsyncGenerator_->CheckAndUpdateReferenceTime(8333333, 2000000000); // 8333333ns, 2000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: CheckAndUpdateReferenceTimeTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test CheckAndUpdateReferenceTime
 */
HWTEST_F(VSyncGeneratorTest, CheckAndUpdateReferenceTimeTest003, Function | MediumTest| Level0)
{
    VsyncError ret = vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    vsyncGenerator_->SetPendingMode(8333333, 1000000000); // 8333333ns, 1000000000ns
    ret = vsyncGenerator_->UpdateMode(8333333, 0, 1000000000); // 8333333ns, 1000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    int64_t refreshRate = 60; // 60hz
    int64_t rsVsyncCount = 0;
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    VSyncReceiver::FrameCallback fcb = {
        .userData_ = this,
        .callback_ = OnVSync,
    };
    ret = receiver->RequestNextVSync(fcb);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    usleep(100000); // 100000us
    ret = vsyncGenerator_->CheckAndUpdateReferenceTime(8333333, 2000000000); // 8333333ns, 2000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: CheckAndUpdateReferenceTimeTest004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test CheckAndUpdateReferenceTime
 */
HWTEST_F(VSyncGeneratorTest, CheckAndUpdateReferenceTimeTest004, Function | MediumTest| Level0)
{
    VsyncError ret = vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    vsyncGenerator_->SetPendingMode(16666667, 1000000000); // 16666667ns, 1000000000ns
    int64_t refreshRate = 120; // 120hz
    int64_t rsVsyncCount = 0;
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    VSyncReceiver::FrameCallback fcb = {
        .userData_ = this,
        .callback_ = OnVSync,
    };
    ret = receiver->RequestNextVSync(fcb);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    usleep(100000); // 100000us
    ret = vsyncGenerator_->UpdateMode(8333333, 0, 1000000000); // 8333333ns, 1000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = vsyncGenerator_->CheckAndUpdateReferenceTime(8333333, 2000000000); // 8333333ns, 2000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: CheckAndUpdateReferenceTimeTest005
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test CheckAndUpdateReferenceTime and set pendingPeriod_ 8.3ms
 */
HWTEST_F(VSyncGeneratorTest, CheckAndUpdateReferenceTimeTest005, Function | MediumTest| Level0)
{
    VsyncError ret = vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    vsyncGenerator_->SetPendingMode(8333333, 1000000000); // 8333333ns, 1000000000ns
    int64_t refreshRate = 120; // 120hz
    int64_t rsVsyncCount = 0;
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    VSyncReceiver::FrameCallback fcb = {
        .userData_ = this,
        .callback_ = OnVSync,
    };
    ret = receiver->RequestNextVSync(fcb);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    usleep(100000); // 100000us
    ret = vsyncGenerator_->UpdateMode(8333333, 0, 1000000000); // 8333333ns, 1000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = vsyncGenerator_->CheckAndUpdateReferenceTime(8333333, 2000000000); // 8333333ns, 2000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: CheckAndUpdateReferenceTimeTest006
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test CheckAndUpdateReferenceTime and set pendingPeriod_ 11.1ms
 */
HWTEST_F(VSyncGeneratorTest, CheckAndUpdateReferenceTimeTest006, Function | MediumTest| Level0)
{
    VsyncError ret = vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    vsyncGenerator_->SetPendingMode(11111111, 1000000000); // 11111111ns, 1000000000ns
    int64_t refreshRate = 90; // 90hz
    int64_t rsVsyncCount = 0;
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    VSyncReceiver::FrameCallback fcb = {
        .userData_ = this,
        .callback_ = OnVSync,
    };
    ret = receiver->RequestNextVSync(fcb);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    usleep(100000); // 100000us
    ret = vsyncGenerator_->UpdateMode(11111111, 0, 1000000000); // 11111111ns, 1000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = vsyncGenerator_->CheckAndUpdateReferenceTime(11111111, 2000000000); // 11111111ns, 2000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: CheckAndUpdateReferenceTimeTest007
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test CheckAndUpdateReferenceTime and set pendingPeriod_ 16.6ms
 */
HWTEST_F(VSyncGeneratorTest, CheckAndUpdateReferenceTimeTest007, Function | MediumTest| Level0)
{
    VsyncError ret = vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    vsyncGenerator_->SetPendingMode(16666667, 1000000000); // 16666667ns, 1000000000ns
    int64_t refreshRate = 60; // 60hz
    int64_t rsVsyncCount = 0;
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    VSyncReceiver::FrameCallback fcb = {
        .userData_ = this,
        .callback_ = OnVSync,
    };
    ret = receiver->RequestNextVSync(fcb);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    usleep(100000); // 100000us
    ret = vsyncGenerator_->UpdateMode(16666667, 0, 1000000000); // 16666667ns, 1000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = vsyncGenerator_->CheckAndUpdateReferenceTime(16666667, 2000000000); // 16666667ns, 2000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: CheckAndUpdateReferenceTimeTest008
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test CheckAndUpdateReferenceTime and set pendingPeriod_ 33.3ms
 */
HWTEST_F(VSyncGeneratorTest, CheckAndUpdateReferenceTimeTest008, Function | MediumTest| Level0)
{
    VsyncError ret = vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    vsyncGenerator_->SetPendingMode(33333333, 1000000000); // 33333333ns, 1000000000ns
    int64_t refreshRate = 30; // 30hz
    int64_t rsVsyncCount = 0;
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    VSyncReceiver::FrameCallback fcb = {
        .userData_ = this,
        .callback_ = OnVSync,
    };
    ret = receiver->RequestNextVSync(fcb);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    usleep(100000); // 100000us
    ret = vsyncGenerator_->UpdateMode(33333333, 0, 1000000000); // 33333333ns, 1000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = vsyncGenerator_->CheckAndUpdateReferenceTime(33333333, 2000000000); // 33333333ns, 2000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: CheckAndUpdateReferenceTimeTest009
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test CheckAndUpdateReferenceTime and StartRefresh
 */
HWTEST_F(VSyncGeneratorTest, CheckAndUpdateReferenceTimeTest009, Function | MediumTest| Level0)
{
    VsyncError ret = vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    vsyncGenerator_->SetPendingMode(33333333, 1000000000); // 33333333ns, 1000000000ns
    int64_t refreshRate = 30; // 30hz
    int64_t rsVsyncCount = 0;
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    VSyncReceiver::FrameCallback fcb = {
        .userData_ = this,
        .callback_ = OnVSync,
    };
    ret = receiver->RequestNextVSync(fcb);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    usleep(100000); // 100000us
    ret = vsyncGenerator_->UpdateMode(33333333, 0, 1000000000); // 33333333ns, 1000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = vsyncGenerator_->StartRefresh();
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = vsyncGenerator_->CheckAndUpdateReferenceTime(33333333, 2000000000); // 33333333ns, 2000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: CheckAndUpdateReferenceTimeTest010
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test CheckAndUpdateReferenceTime and SetVSyncPhaseByPulseNum
 */
HWTEST_F(VSyncGeneratorTest, CheckAndUpdateReferenceTimeTest010, Function | MediumTest| Level0)
{
    VsyncError ret = vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    vsyncGenerator_->SetPendingMode(33333333, 1000000000); // 33333333ns, 1000000000ns
    int64_t refreshRate = 30; // 30hz
    int64_t rsVsyncCount = 0;
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    VSyncReceiver::FrameCallback fcb = {
        .userData_ = this,
        .callback_ = OnVSync,
    };
    ret = receiver->RequestNextVSync(fcb);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    usleep(100000); // 100000us
    ret = vsyncGenerator_->UpdateMode(33333333, 0, 1000000000); // 33333333ns, 1000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = vsyncGenerator_->SetReferenceTimeOffset(1);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = vsyncGenerator_->SetVSyncPhaseByPulseNum(1);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = vsyncGenerator_->CheckAndUpdateReferenceTime(33333333, 2000000000); // 33333333ns, 2000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: CheckAndUpdateReferenceTimeTest011
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test CheckAndUpdateReferenceTime and StartRefresh, SetVSyncPhaseByPulseNum
 */
HWTEST_F(VSyncGeneratorTest, CheckAndUpdateReferenceTimeTest011, Function | MediumTest| Level0)
{
    VsyncError ret = vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    vsyncGenerator_->SetPendingMode(33333333, 1000000000); // 33333333ns, 1000000000ns
    int64_t refreshRate = 30; // 30hz
    int64_t rsVsyncCount = 0;
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    VSyncReceiver::FrameCallback fcb = {
        .userData_ = this,
        .callback_ = OnVSync,
    };
    ret = receiver->RequestNextVSync(fcb);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    usleep(100000); // 100000us
    ret = vsyncGenerator_->UpdateMode(33333333, 0, 1000000000); // 33333333ns, 1000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = vsyncGenerator_->SetReferenceTimeOffset(1);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = vsyncGenerator_->SetVSyncPhaseByPulseNum(1);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = vsyncGenerator_->StartRefresh();
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = vsyncGenerator_->CheckAndUpdateReferenceTime(33333333, 2000000000); // 33333333ns, 2000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: CheckAndUpdateReferenceTimeTest012
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test CheckAndUpdateReferenceTime when periodPulseNum is zero
 */
HWTEST_F(VSyncGeneratorTest, CheckAndUpdateReferenceTimeTest012, Function | MediumTest| Level0)
{
    auto [generatorImpl, initOk] = CreateStoppedLtpoGenerator();
    ASSERT_TRUE(initOk);
    generatorImpl->pendingPeriod_ = 7000000; // 7000000ns, 144hz
    generatorImpl->pendingReferenceTime_ = 1000000000;
    generatorImpl->pulse_ = 1000000; // 1000000ns
    generatorImpl->vsyncOffset_ = 1;

    ASSERT_EQ(generatorImpl->CheckAndUpdateReferenceTime(7000000, 2000000000), VSYNC_ERROR_OK);
    ASSERT_EQ(generatorImpl->vsyncOffset_, 0);
    ASSERT_EQ(generatorImpl->pendingPeriod_, 0);
    ASSERT_EQ(generatorImpl->targetPeriod_, 0);
    ASSERT_EQ(generatorImpl->period_, 16000000); // 120Hz 不接受 7ms，周期保持默认 16ms
}

/*
* Function: CheckAndUpdateReferenceTimeTest013
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test CheckAndUpdateReferenceTime when current period refresh rate is zero
 */
HWTEST_F(VSyncGeneratorTest, CheckAndUpdateReferenceTimeTest013, Function | MediumTest| Level0)
{
    auto [generatorImpl, initOk] = CreateStoppedLtpoGenerator();
    ASSERT_TRUE(initOk);
    generatorImpl->period_ = 20000000; // 20000000ns, unsupported refresh rate section
    generatorImpl->pendingPeriod_ = 8333333; // 8333333ns, 120hz
    generatorImpl->pendingReferenceTime_ = 1000000000;
    generatorImpl->pulse_ = 1000000; // 1000000ns

    ASSERT_EQ(generatorImpl->CheckAndUpdateReferenceTime(8333333, 2000000000), VSYNC_ERROR_OK);
    ASSERT_EQ(generatorImpl->period_, 8333333);
    ASSERT_EQ(generatorImpl->pendingPeriod_, 0);
}

/*
* Function: CheckAndUpdateReferenceTimeTest014
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test CheckAndUpdateReferenceTime when period refresh rate is unchanged
 */
HWTEST_F(VSyncGeneratorTest, CheckAndUpdateReferenceTimeTest014, Function | MediumTest| Level0)
{
    auto [generatorImpl, initOk] = CreateStoppedLtpoGenerator();
    ASSERT_TRUE(initOk);
    generatorImpl->period_ = 8333333; // 8333333ns, 120hz
    generatorImpl->pendingPeriod_ = 8333333; // 8333333ns, 120hz
    generatorImpl->pendingReferenceTime_ = 1000000000;
    generatorImpl->pulse_ = 1000000; // 1000000ns

    ASSERT_EQ(generatorImpl->CheckAndUpdateReferenceTime(8333333, 2000000000), VSYNC_ERROR_OK);
    ASSERT_EQ(generatorImpl->period_, 8333333);
    ASSERT_EQ(generatorImpl->pendingPeriod_, 0);
}

/*
* Function: PeriodCheckLockedTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test PeriodCheckLocked
 */
HWTEST_F(VSyncGeneratorTest, PeriodCheckLockedTest, Function | MediumTest| Level0)
{
    VsyncError ret = vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    for (int i = 0; i < 20; i++) { // test 20 times
        int64_t testPeriod = i < 2 ? 8333333 : 16666667; // 2, 8333333ns, 16666667ns
        vsyncGenerator_->SetPendingMode(testPeriod, 1000000000); // 1000000000ns
        int64_t refreshRate = 120; // 120hz
        int64_t rsVsyncCount = 0;
        std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
        VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
        ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
            listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
        ASSERT_EQ(ret, VSYNC_ERROR_OK);
        VSyncReceiver::FrameCallback fcb = {
            .userData_ = this,
            .callback_ = OnVSync,
        };
        ret = receiver->RequestNextVSync(fcb);
        ASSERT_EQ(ret, VSYNC_ERROR_OK);
        usleep(100000); // 100000us
        ret = vsyncGenerator_->UpdateMode(8333333, 0, 1000000000); // 8333333ns, 1000000000ns
        ASSERT_EQ(ret, VSYNC_ERROR_OK);
        ret = vsyncGenerator_->CheckAndUpdateReferenceTime(testPeriod, 2000000000); // 2000000000ns
        ASSERT_EQ(ret, VSYNC_ERROR_OK);
    }
}

/*
* Function: NowLessThanReferenceTimeTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test now is less than referenceTime
 */
HWTEST_F(VSyncGeneratorTest, NowLessThanReferenceTimeTest, Function | MediumTest| Level0)
{
    VsyncError ret = vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPS);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    VSyncReceiver::FrameCallback fcb = {
        .userData_ = this,
        .callback_ = OnVSync,
    };
    ret = receiver->RequestNextVSync(fcb);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    usleep(100000); // 100000us
    ASSERT_EQ(vsyncGenerator_->GetVSyncMode(), VSYNC_MODE_LTPS);
    int64_t refreshRate = 120; // 120hz
    int64_t rsVsyncCount = 0;
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_NOT_SUPPORT);
    ret = vsyncGenerator_->UpdateMode(8333333, 0, 1000000000000000); // 8333333ns, 1000000000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = receiver->RequestNextVSync(fcb);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    usleep(100000); // 100000us
}

/*
* Function: ChangeGeneratorRefreshRateModelTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test ChangeGeneratorRefreshRateModel for LTPO
 */
HWTEST_F(VSyncGeneratorTest, ChangeGeneratorRefreshRateModelTest001, Function | MediumTest| Level0)
{
    VsyncError ret = vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    VSyncReceiver::FrameCallback fcb = {
        .userData_ = this,
        .callback_ = OnVSync,
    };
    ret = receiver->RequestNextVSync(fcb);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    int64_t refreshRate = 120; // 120hz
    int64_t rsVsyncCount = 0;
    std::vector<std::pair<uint64_t, uint32_t>> refreshRates = {};
    refreshRates.push_back({0, 60});
    refreshRates.push_back({1, 120});
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {{
        .cb = appController,
        .refreshRates = refreshRates,
    }};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {
        .cb = rsController,
        .phaseByPulseNum = 3,
    };
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = vsyncGenerator_->UpdateMode(8333333, 0, 1000000000000); // 8333333ns, 1000000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    usleep(100000); // 100000us
    ASSERT_EQ(vsyncGenerator_->GetVSyncMode(), VSYNC_MODE_LTPO);
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: ChangeGeneratorRefreshRateModelTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test ChangeGeneratorRefreshRateModel for LTPS
 */
HWTEST_F(VSyncGeneratorTest, ChangeGeneratorRefreshRateModelTest002, Function | MediumTest| Level0)
{
    VsyncError ret = vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPS);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    VSyncReceiver::FrameCallback fcb = {
        .userData_ = this,
        .callback_ = OnVSync,
    };
    ret = receiver->RequestNextVSync(fcb);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    usleep(100000); // 100000us
    ASSERT_EQ(vsyncGenerator_->GetVSyncMode(), VSYNC_MODE_LTPS);
    int64_t refreshRate = 120; // 120hz
    std::vector<std::pair<uint64_t, uint32_t>> refreshRates = {};
    refreshRates.push_back({0, 60});
    refreshRates.push_back({1, 120});
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {{
        .cb = appController,
        .refreshRates = refreshRates,
    }};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {
        .cb = rsController,
        .phaseByPulseNum = 3,
    };
    int64_t rsVsyncCount = 0;
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_NOT_SUPPORT);
    ret = vsyncGenerator_->UpdateMode(8333333, 0, 1000000000000); // 8333333ns, 1000000000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
 * Function: ChangeVSyncTETest
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. Test ChangeVSyncTE for LTPO 144hz
 */
HWTEST_F(VSyncGeneratorTest, ChangeVSyncTETest, Function | MediumTest | Level0)
{
    // Test ChangeVSyncTE for LTPO 144hz config error, skip and not support
    VsyncError ret = vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    int64_t refreshRate = 144; // 144hz
    int64_t rsVsyncCount = 0;
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_NOT_SUPPORT);
    // Test ChangeVSyncTE for LTPO 144hz config ok, other to 144hz, change TE
    ret = vsyncGenerator_->SetVSyncMaxTE144(432);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncGenerator_->GetVSyncMaxRefreshRate(), 432);
    ASSERT_EQ(vsyncGenerator_->GetVSyncPulse(), 2314814);
    // Test ChangeVSyncTE for LTPO 144hz config ok, 144hz to other, change TE back
    refreshRate = 120; // 120hz
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ASSERT_EQ(vsyncGenerator_->GetVSyncMaxRefreshRate(), 360);
    ASSERT_EQ(vsyncGenerator_->GetVSyncPulse(), 2777777);
    // Test ChangeVSyncTE for LTPO 144hz config ok, 120hz to 60hz, skip
    refreshRate = 60; // 60hz
    listenerPhaseOffset = {
        .cb = rsController,
        .phaseByPulseNum = 3,
    };
    ret = vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: SetVSyncModeTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test SetVSyncMode and GetVSyncMode
 */
HWTEST_F(VSyncGeneratorTest, SetVSyncModeTest, Function | MediumTest| Level0)
{
    VsyncError ret = vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPS);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    VSyncReceiver::FrameCallback fcb = {
        .userData_ = this,
        .callback_ = OnVSync,
    };
    ret = receiver->RequestNextVSync(fcb);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    usleep(100000); // 100000us
    ASSERT_EQ(vsyncGenerator_->GetVSyncMode(), VSYNC_MODE_LTPS);
    ret = vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: SetVSyncMaxRefreshRateTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test SetVSyncMaxRefreshRateTest and GetVSyncMaxRefreshRateTest
 */
HWTEST_F(VSyncGeneratorTest, SetVSyncMaxRefreshRateTest, Function | MediumTest| Level0)
{
    // set invalid value 30 smaller than VSYNC_MAX_REFRESHRATE_RANGE_MIN
    VsyncError ret = vsyncGenerator_->SetVSyncMaxRefreshRate(30);
    ASSERT_EQ(ret, VSYNC_ERROR_INVALID_ARGUMENTS);

    // set invalid value 600 greater than VSYNC_MAX_REFRESHRATE_RANGE_MAX
    ret = vsyncGenerator_->SetVSyncMaxRefreshRate(600);
    ASSERT_EQ(ret, VSYNC_ERROR_INVALID_ARGUMENTS);

    // set valid value
    ret = vsyncGenerator_->SetVSyncMaxRefreshRate(240);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    uint32_t vsyncMaxRefreshRate = vsyncGenerator_->GetVSyncMaxRefreshRate();
    ASSERT_EQ(vsyncMaxRefreshRate, 240);
}

/*
 * Function: SetVSyncMaxTETest
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: 1. Test SetVSyncMaxTETest and SetVSyncMaxTE144Test
 */
HWTEST_F(VSyncGeneratorTest, SetVSyncMaxTETest, Function | MediumTest | Level0)
{
    // set invalid value 30 smaller than VSYNC_MAX_REFRESHRATE_RANGE_MIN
    VsyncError ret = vsyncGenerator_->SetVSyncMaxTE(30);
    ASSERT_EQ(ret, VSYNC_ERROR_INVALID_ARGUMENTS);
    ret = vsyncGenerator_->SetVSyncMaxTE144(30);
    ASSERT_EQ(ret, VSYNC_ERROR_INVALID_ARGUMENTS);

    // set invalid value 600 greater than VSYNC_MAX_REFRESHRATE_RANGE_MAX
    ret = vsyncGenerator_->SetVSyncMaxTE(600);
    ASSERT_EQ(ret, VSYNC_ERROR_INVALID_ARGUMENTS);
    ret = vsyncGenerator_->SetVSyncMaxTE144(600);
    ASSERT_EQ(ret, VSYNC_ERROR_INVALID_ARGUMENTS);

    // set valid value
    ret = vsyncGenerator_->SetVSyncMaxTE(360);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = vsyncGenerator_->SetVSyncMaxTE144(360);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: SetHighPriorityVSyncRateTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test SetHighPriorityVSyncRate
 */
HWTEST_F(VSyncGeneratorTest, SetHighPriorityVSyncRateTest, Function | MediumTest| Level0)
{
    sptr<VSyncConnection> conn = new VSyncConnection(rsDistributor, "SetHighPriorityVSyncRateTest");
    rsDistributor->AddConnection(conn);
    VsyncError ret = rsDistributor->SetHighPriorityVSyncRate(2, conn); // rate is 2
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    VSyncReceiver::FrameCallback fcb = {
        .userData_ = this,
        .callback_ = OnVSync,
    };
    for (int i = 0; i < 10; i++) {
        ret = receiver->RequestNextVSync(fcb);
        ASSERT_EQ(ret, VSYNC_ERROR_OK);
        usleep(10000); // 10000us
    }
    usleep(100000); // 100000us
}

/*
* Function: UpdateMode001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call UpdateMode
 */
HWTEST_F(VSyncGeneratorTest, UpdateMode001, Function | MediumTest| Level0)
{
    ASSERT_EQ(VSyncGeneratorTest::vsyncGenerator_->UpdateMode(2, 0, 0), VSYNC_ERROR_OK);
}

/*
* Function: UpdateMode002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call UpdateMode
 */
HWTEST_F(VSyncGeneratorTest, UpdateMode002, Function | MediumTest| Level0)
{
    ASSERT_EQ(VSyncGeneratorTest::vsyncGenerator_->UpdateMode(2, 0, -1), VSYNC_ERROR_INVALID_ARGUMENTS);
}

/*
* Function: UpdateMode003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call UpdateMode
 */
HWTEST_F(VSyncGeneratorTest, UpdateMode003, Function | MediumTest| Level0)
{
    VSyncGeneratorTest::vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    ASSERT_EQ(VSyncGeneratorTest::vsyncGenerator_->UpdateMode(0, 0, 0), VSYNC_ERROR_OK);
    // 25000000 is period, refreshRate is 40hz，for JudgeRefreshRateLocked test
    ASSERT_EQ(VSyncGeneratorTest::vsyncGenerator_->UpdateMode(25000000, 0, 0), VSYNC_ERROR_OK);
}

/*
* Function: UpdateMode004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call UpdateMode
 */
HWTEST_F(VSyncGeneratorTest, UpdateMode004, Function | MediumTest| Level0)
{
    sptr<impl::VSyncGenerator> generatorImpl = new impl::VSyncGenerator();
    generatorImpl->dvsyncPeriodRecord_ = 1;
    ASSERT_EQ(generatorImpl->UpdateMode(0, 0, 0), VSYNC_ERROR_API_FAILED);
}

/*
* Function: AddListener001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call AddListener
 */
HWTEST_F(VSyncGeneratorTest, AddListener001, Function | MediumTest| Level0)
{
    sptr<VSyncGeneratorTestCallback> callback1 = new VSyncGeneratorTestCallback;
    ASSERT_EQ(VSyncGeneratorTest::vsyncGenerator_->AddListener(callback1), VSYNC_ERROR_OK);
}

/*
* Function: AddListener002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call AddListener
 */
HWTEST_F(VSyncGeneratorTest, AddListener002, Function | MediumTest| Level0)
{
    ASSERT_EQ(VSyncGeneratorTest::vsyncGenerator_->AddListener(nullptr), VSYNC_ERROR_INVALID_ARGUMENTS);
}

/*
* Function: AddListener003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call AddListener
 */
HWTEST_F(VSyncGeneratorTest, AddListener003, Function | MediumTest| Level0)
{
    VSyncGeneratorTest::vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    VSyncGeneratorTest::vsyncGenerator_->UpdateMode(2, 0, 0);
    sptr<VSyncGeneratorTestCallback> callback = new VSyncGeneratorTestCallback;
    ASSERT_EQ(VSyncGeneratorTest::vsyncGenerator_->AddListener(callback), VSYNC_ERROR_OK);
}

/*
* Function: AddListener004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call AddListener
 */
HWTEST_F(VSyncGeneratorTest, AddListener004, Function | MediumTest| Level0)
{
    auto generatorImpl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    generatorImpl->listeners_.clear();
    sptr<VSyncGeneratorTestCallback> callback = new VSyncGeneratorTestCallback;
    ASSERT_EQ(VSyncGeneratorTest::vsyncGenerator_->AddListener(callback), VSYNC_ERROR_OK);
    ASSERT_EQ(generatorImpl->listeners_.size(), 1);
    ASSERT_EQ(VSyncGeneratorTest::vsyncGenerator_->AddListener(callback), VSYNC_ERROR_OK);
    ASSERT_EQ(generatorImpl->listeners_.size(), 1);
}

/*
* Function: AddListener005
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call AddListener
 */
HWTEST_F(VSyncGeneratorTest, AddListener005, Function | MediumTest| Level0)
{
    sptr<impl::VSyncGenerator> generatorImpl = new impl::VSyncGenerator(true);
    ASSERT_TRUE(generatorImpl->isUseFfrt_);
    ASSERT_NE(generatorImpl->ffrtThread_, nullptr);
    sptr<VSyncGeneratorTestCallback> callback = new VSyncGeneratorTestCallback;
    ASSERT_EQ(generatorImpl->AddListener(callback, false, false, 0), VSYNC_ERROR_OK);
    ASSERT_EQ(generatorImpl->listeners_.size(), 1);
    generatorImpl = nullptr;
}

/*
* Function: AddListenerForAS
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call AddListener
 */
HWTEST_F(VSyncGeneratorTest, AddListenerForAS, Function | MediumTest| Level0)
{
    sptr<impl::VSyncGenerator> generatorImpl = new impl::VSyncGenerator(true);
    generatorImpl->period_ = 8300000;
    sptr<VSyncGeneratorTestCallback> callback = new VSyncGeneratorTestCallback;
    int64_t now = SystemTime();
    int64_t lastVsyncTime = now - 2700000;
    ASSERT_EQ(generatorImpl->AddListener(callback, true, true, lastVsyncTime), VSYNC_ERROR_OK);
    ASSERT_EQ(generatorImpl->listeners_.size(), 1);
    ASSERT_EQ(generatorImpl->listeners_[0].isRS_, true);
    ASSERT_EQ(generatorImpl->listeners_[0].lastTime_, now - 2700000);
    generatorImpl = nullptr;
}

/*
* Function: RemoveListener001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call RemoveListener
 */
HWTEST_F(VSyncGeneratorTest, RemoveListener001, Function | MediumTest| Level0)
{
    sptr<VSyncGeneratorTestCallback> callback2 = new VSyncGeneratorTestCallback;
    VSyncGeneratorTest::vsyncGenerator_->AddListener(callback2);
    ASSERT_EQ(VSyncGeneratorTest::vsyncGenerator_->RemoveListener(callback2), VSYNC_ERROR_OK);
}

/*
* Function: RemoveListener002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call RemoveListener
 */
HWTEST_F(VSyncGeneratorTest, RemoveListener002, Function | MediumTest| Level0)
{
    ASSERT_EQ(VSyncGeneratorTest::vsyncGenerator_->RemoveListener(nullptr), VSYNC_ERROR_INVALID_ARGUMENTS);
}

/*
* Function: RemoveListener003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call RemoveListener
 */
HWTEST_F(VSyncGeneratorTest, RemoveListener003, Function | MediumTest| Level0)
{
    sptr<VSyncGeneratorTestCallback> callback3 = new VSyncGeneratorTestCallback;
    VSyncGeneratorTest::vsyncGenerator_->AddListener(callback3);
    sptr<VSyncGeneratorTestCallback> callback4 = new VSyncGeneratorTestCallback;
    ASSERT_EQ(VSyncGeneratorTest::vsyncGenerator_->RemoveListener(callback4), VSYNC_ERROR_OK);
}

/*
* Function: ChangePhaseOffset001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call ChangePhaseOffset
 */
HWTEST_F(VSyncGeneratorTest, ChangePhaseOffset001, Function | MediumTest| Level0)
{
    sptr<VSyncGeneratorTestCallback> callback5 = new VSyncGeneratorTestCallback;
    VSyncGeneratorTest::vsyncGenerator_->AddListener(callback5);
    ASSERT_EQ(VSyncGeneratorTest::vsyncGenerator_->ChangePhaseOffset(callback5, 1), VSYNC_ERROR_OK);
}

/*
* Function: ChangePhaseOffset002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call ChangePhaseOffset
 */
HWTEST_F(VSyncGeneratorTest, ChangePhaseOffset002, Function | MediumTest| Level0)
{
    ASSERT_EQ(VSyncGeneratorTest::vsyncGenerator_->ChangePhaseOffset(nullptr, 1), VSYNC_ERROR_INVALID_ARGUMENTS);
}

/*
* Function: ChangePhaseOffset003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. call ChangePhaseOffset
 */
HWTEST_F(VSyncGeneratorTest, ChangePhaseOffset003, Function | MediumTest| Level0)
{
    sptr<VSyncGeneratorTestCallback> callback6 = new VSyncGeneratorTestCallback;
    VSyncGeneratorTest::vsyncGenerator_->AddListener(callback6);
    sptr<VSyncGeneratorTestCallback> callback7 = new VSyncGeneratorTestCallback;
    ASSERT_EQ(VSyncGeneratorTest::vsyncGenerator_->ChangePhaseOffset(callback7, 1), VSYNC_ERROR_INVALID_OPERATING);
}

/*
* Function: expectNextVsyncTimeTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test expectNextVsyncTime 0
 */
HWTEST_F(VSyncGeneratorTest, expectNextVsyncTimeTest001, Function | MediumTest| Level0)
{
    int64_t period = 8333333; // 8333333ns
    int64_t referenceTime = SystemTime();
    vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    vsyncGenerator_->UpdateMode(period, 0, referenceTime);
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    int64_t refreshRate = 120; // 120hz
    int64_t rsVsyncCount = 0;
    auto ret = VSyncGeneratorTest::vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0); // expectNextVsyncTime 0
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: expectNextVsyncTimeTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test expectNextVsyncTime -1
 */
HWTEST_F(VSyncGeneratorTest, expectNextVsyncTimeTest002, Function | MediumTest| Level0)
{
    int64_t period = 8333333; // 8333333ns
    int64_t referenceTime = SystemTime();
    vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    vsyncGenerator_->UpdateMode(period, 0, referenceTime);
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    int64_t refreshRate = 120; // 120hz
    int64_t rsVsyncCount = 0;
    auto ret = VSyncGeneratorTest::vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, -1); // expectNextVsyncTime -1
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: expectNextVsyncTimeTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test expectNextVsyncTime earlier than referenceTime.
 */
HWTEST_F(VSyncGeneratorTest, expectNextVsyncTimeTest003, Function | MediumTest| Level0)
{
    int64_t period = 8333333; // 8333333ns
    int64_t referenceTime = SystemTime();
    vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    VsyncError ret = vsyncGenerator_->UpdateMode(period, 0, referenceTime);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    int64_t refreshRate = 120; // 120hz
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    int64_t rsVsyncCount = 0;
    ret = VSyncGeneratorTest::vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 0);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    VSyncReceiver::FrameCallback fcb = {
        .userData_ = this,
        .callback_ = OnVSync,
    };
    ret = receiver->RequestNextVSync(fcb);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    usleep(100000); // 100000us
    ret = vsyncGenerator_->UpdateMode(period, 0, referenceTime);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
    ret = VSyncGeneratorTest::vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, 10000000); // 10ms == 10000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_INVALID_ARGUMENTS);
}

/*
* Function: expectNextVsyncTimeTest004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test expectNextVsyncTime current system time.
 */
HWTEST_F(VSyncGeneratorTest, expectNextVsyncTimeTest004, Function | MediumTest| Level0)
{
    int64_t period = 8333333; // 8333333ns
    int64_t referenceTime = SystemTime();
    vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    vsyncGenerator_->UpdateMode(period, 0, referenceTime);
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    int64_t refreshRate = 120; // 120hz
    int64_t now = SystemTime();
    int64_t rsVsyncCount = 0;
    auto ret = VSyncGeneratorTest::vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, now);
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: expectNextVsyncTimeTest005
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test expectNextVsyncTime current system time plus 5ms.
 */
HWTEST_F(VSyncGeneratorTest, expectNextVsyncTimeTest005, Function | MediumTest| Level0)
{
    int64_t period = 8333333; // 8333333ns
    int64_t referenceTime = SystemTime();
    vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    vsyncGenerator_->UpdateMode(period, 0, referenceTime);
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    int64_t refreshRate = 120; // 120hz
    int64_t now = SystemTime();
    int64_t rsVsyncCount = 0;
    auto ret = VSyncGeneratorTest::vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, now + 5000000); // 5ms == 5000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: expectNextVsyncTimeTest006
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test expectNextVsyncTime current system time plus 5.5ms.
 */
HWTEST_F(VSyncGeneratorTest, expectNextVsyncTimeTest006, Function | MediumTest| Level0)
{
    int64_t period = 8333333; // 8333333ns
    int64_t referenceTime = SystemTime();
    vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    vsyncGenerator_->UpdateMode(period, 0, referenceTime);
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    int64_t refreshRate = 120; // 120hz
    int64_t now = SystemTime();
    int64_t rsVsyncCount = 0;
    auto ret = VSyncGeneratorTest::vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, now + 5500000); // 5.5ms == 5500000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: expectNextVsyncTimeTest007
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test expectNextVsyncTime current system time plus 90ms.
 */
HWTEST_F(VSyncGeneratorTest, expectNextVsyncTimeTest007, Function | MediumTest| Level0)
{
    int64_t period = 8333333; // 8333333ns
    int64_t referenceTime = SystemTime();
    vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    vsyncGenerator_->UpdateMode(period, 0, referenceTime);
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    int64_t refreshRate = 120; // 120hz
    int64_t now = SystemTime();
    int64_t rsVsyncCount = 0;
    auto ret = VSyncGeneratorTest::vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, now + 90000000); // 90ms == 90000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_OK);
}

/*
* Function: expectNextVsyncTimeTest008
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test expectNextVsyncTime current system time plus 110ms.
 */
HWTEST_F(VSyncGeneratorTest, expectNextVsyncTimeTest008, Function | MediumTest| Level0)
{
    int64_t period = 8333333; // 8333333ns
    int64_t referenceTime = SystemTime();
    vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    vsyncGenerator_->UpdateMode(period, 0, referenceTime);
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {};
    VSyncGenerator::ListenerPhaseOffsetData listenerPhaseOffset = {};
    int64_t refreshRate = 120; // 120hz
    int64_t now = SystemTime();
    int64_t rsVsyncCount = 0;
    auto ret = VSyncGeneratorTest::vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRefreshRates, listenerPhaseOffset, refreshRate, rsVsyncCount, now + 110000000); // 110ms == 110000000ns
    ASSERT_EQ(ret, VSYNC_ERROR_INVALID_ARGUMENTS);
}

/*
* Function: SetCurrentRefreshRateTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test SetCurrentRefreshRate
 */
HWTEST_F(VSyncGeneratorTest, SetCurrentRefreshRateTest001, Function | MediumTest| Level0)
{
    uint32_t currRefreshRate = 60;
    uint32_t lastRefreshRate = 30;
    int64_t delayTime = VSyncGeneratorTest::vsyncGenerator_->SetCurrentRefreshRate(currRefreshRate, lastRefreshRate);
    ASSERT_EQ(delayTime, 0);
}

/*
* Function: SetCurrentRefreshRateTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test SetCurrentRefreshRate
 */
HWTEST_F(VSyncGeneratorTest, SetCurrentRefreshRateTest002, Function | MediumTest| Level0)
{
    uint32_t currRefreshRate = 60;
    uint32_t lastRefreshRate = 30;
    // No DVSync injected, covers the nullptr guard path.
    int64_t delayTime = VSyncGeneratorTest::vsyncGenerator_->SetCurrentRefreshRate(currRefreshRate, lastRefreshRate);
    ASSERT_EQ(delayTime, 0);
}

/*
* Function: SetCurrentRefreshRateTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test SetCurrentRefreshRate keeps isLtpoNeedChange_ unset under mock DVSync (delay stays 0)
*/
HWTEST_F(VSyncGeneratorTest, SetCurrentRefreshRateTest003, Function | MediumTest| Level0)
{
    auto vsyncGeneratorImpl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    // save original state of VSyncGenerator
    bool origIsLtpoNeedChange = vsyncGeneratorImpl->isLtpoNeedChange_;

    // inject mock DVSync (never initialized), covers the "injected but not initialized" guard path
    vsyncGeneratorImpl->SetDVSync(sptr<DVSync>::MakeSptr(DVSyncFeatureParam{}));
    vsyncGeneratorImpl->isLtpoNeedChange_ = false;
    uint32_t currRefreshRate = 60; // 60hz
    uint32_t lastRefreshRate = 30; // 30hz
    // Mock DVSync is never initialized, delayTime stays 0 and the flag must not be set
    int64_t delayTime = VSyncGeneratorTest::vsyncGenerator_->SetCurrentRefreshRate(currRefreshRate, lastRefreshRate);
    ASSERT_EQ(delayTime, 0);
    ASSERT_EQ(vsyncGeneratorImpl->isLtpoNeedChange_, false);

    // restore original state
    vsyncGeneratorImpl->SetDVSync(nullptr);
    vsyncGeneratorImpl->isLtpoNeedChange_ = origIsLtpoNeedChange;
}

/*
* Function: SetCurrentRefreshRateTest004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test SetCurrentRefreshRate under mock DVSync, isLtpoNeedChange_ unset (zero rate)
*/
HWTEST_F(VSyncGeneratorTest, SetCurrentRefreshRateTest004, Function | MediumTest| Level0)
{
    auto vsyncGeneratorImpl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    bool origIsLtpoNeedChange = vsyncGeneratorImpl->isLtpoNeedChange_;

    // inject mock DVSync (never initialized), covers the "injected but not initialized" guard path
    vsyncGeneratorImpl->SetDVSync(sptr<DVSync>::MakeSptr(DVSyncFeatureParam{}));
    vsyncGeneratorImpl->isLtpoNeedChange_ = false;
    uint32_t currRefreshRate = 0; // zero refresh rate, isLtpoNeedChange_ should not be set
    uint32_t lastRefreshRate = 30; // 30hz
    // Mock DVSync is never initialized, delayTime stays 0 and the flag must not be set
    int64_t delayTime = VSyncGeneratorTest::vsyncGenerator_->SetCurrentRefreshRate(currRefreshRate, lastRefreshRate);
    ASSERT_EQ(delayTime, 0);
    ASSERT_EQ(vsyncGeneratorImpl->isLtpoNeedChange_, false);

    vsyncGeneratorImpl->SetDVSync(nullptr);
    vsyncGeneratorImpl->isLtpoNeedChange_ = origIsLtpoNeedChange;
}

/*
* Function: DVSyncRateChangedTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test DVSyncRateChanged
 */
HWTEST_F(VSyncGeneratorTest, DVSyncRateChangedTest001, Function | MediumTest| Level0)
{
    uint32_t currRefreshRate = 60;
    bool frameRateChanged = false;
    bool isNeedDvsyncDelay = false;
    bool needChangeDssRefreshRate = false;
    isNeedDvsyncDelay = VSyncGeneratorTest::vsyncGenerator_->DVSyncRateChanged(currRefreshRate,
        frameRateChanged, needChangeDssRefreshRate);
    ASSERT_EQ(frameRateChanged, false);
    ASSERT_EQ(isNeedDvsyncDelay, false);
}

/*
* Function: DVSyncRateChangedTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test DVSyncRateChanged
 */
HWTEST_F(VSyncGeneratorTest, DVSyncRateChangedTest002, Function | MediumTest| Level0)
{
    uint32_t currRefreshRate = 60;
    bool frameRateChanged = false;
    bool isNeedDvsyncDelay = false;
    bool needChangeDssRefreshRate = false;
    // inject mock DVSync (never initialized), covers the "injected but not initialized" guard path
    VSyncGeneratorTest::vsyncGenerator_->SetDVSync(sptr<DVSync>::MakeSptr(DVSyncFeatureParam{}));
    isNeedDvsyncDelay = VSyncGeneratorTest::vsyncGenerator_->DVSyncRateChanged(currRefreshRate,
        frameRateChanged, needChangeDssRefreshRate);
    ASSERT_EQ(frameRateChanged, false);
    ASSERT_EQ(isNeedDvsyncDelay, false);
    VSyncGeneratorTest::vsyncGenerator_->SetDVSync(nullptr);
}

/*
* Function: ComputeDVSyncListenerTimeStampTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test ComputeDVSyncListenerTimeStamp
 */
HWTEST_F(VSyncGeneratorTest, ComputeDVSyncListenerTimeStampTest, Function | MediumTest| Level0)
{
    int64_t now = 0;
    int64_t nextVSyncTime = 0;
    impl::VSyncGenerator::Listener listener;
    sptr<impl::VSyncGenerator> generatorImpl = new impl::VSyncGenerator();
    // fresh generator has no DVSync injected, this covers the uninitialized path.
    generatorImpl->ComputeDVSyncListenerTimeStamp(listener, now, nextVSyncTime);
    ASSERT_EQ(now, 0);
    ASSERT_EQ(nextVSyncTime, 0);
}

/*
* Function: AddDVSyncListenerTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test AddDVSyncListener
 */
HWTEST_F(VSyncGeneratorTest, AddDVSyncListenerTest001, Function | MediumTest| Level0)
{
    sptr<VSyncGenerator::Callback> cb = nullptr;
    int64_t phase = 0;
    VsyncError error = VSyncGeneratorTest::vsyncGenerator_->AddDVSyncListener(phase, cb);
    ASSERT_EQ(error, VSYNC_ERROR_INVALID_ARGUMENTS);
}

/*
* Function: ComputeDVSyncListenerNextVSyncTimeStampTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test ComputeDVSyncListenerNextVSyncTimeStamp
 */
HWTEST_F(VSyncGeneratorTest, ComputeDVSyncListenerNextVSyncTimeStampTest001, Function | MediumTest| Level0)
{
    impl::VSyncGenerator::Listener listener;
    listener.lastTime_ = SystemTime();
    listener.phase_ = 0;
    listener.callback_ = nullptr;

    auto vsyncGeneratorImpl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    auto ret = vsyncGeneratorImpl->ComputeDVSyncListenerNextVSyncTimeStamp(listener, 0, 0, 0);
    ASSERT_EQ(ret, INT64_MAX);
}

/*
* Function: ComputeDVSyncListenerNextVSyncTimeStampTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test ComputeDVSyncListenerNextVSyncTimeStamp
 */
HWTEST_F(VSyncGeneratorTest, ComputeDVSyncListenerNextVSyncTimeStampTest002, Function | MediumTest| Level0)
{
    impl::VSyncGenerator::Listener listener;
    listener.lastTime_ = SystemTime();
    listener.phase_ = 0;
    listener.callback_ = nullptr;
    int64_t period = 8333333; // 8333333ns (period of 120Hz)
    int64_t now = period * 5 + listener.lastTime_;
    int64_t referenceTime = period + listener.lastTime_;
    auto vsyncGeneratorImpl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    vsyncGeneratorImpl->phaseRecord_ = 0;
    vsyncGeneratorImpl->wakeupDelay_ = 0;

    auto ret = vsyncGeneratorImpl->ComputeDVSyncListenerNextVSyncTimeStamp(listener, now, referenceTime, period);
    ASSERT_EQ(ret, 6 * period + listener.lastTime_);
}

/*
* Function: ComputeDVSyncListenerNextVSyncTimeStampTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test ComputeDVSyncListenerNextVSyncTimeStamp
 */
HWTEST_F(VSyncGeneratorTest, ComputeDVSyncListenerNextVSyncTimeStampTest003, Function | MediumTest| Level0)
{
    impl::VSyncGenerator::Listener listener;
    listener.lastTime_ = SystemTime();
    listener.phase_ = 0;
    listener.callback_ = nullptr;
    int64_t period = 8333333; // 8333333ns (period of 120Hz)
    int64_t now = listener.lastTime_;
    int64_t referenceTime = period + listener.lastTime_;
    auto vsyncGeneratorImpl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    vsyncGeneratorImpl->phaseRecord_ = 0;
    vsyncGeneratorImpl->wakeupDelay_ = 0;
    vsyncGeneratorImpl->vsyncMode_ = VSYNC_MODE_LTPO;
    vsyncGeneratorImpl->refreshRateIsChanged_ = true;

    auto ret = vsyncGeneratorImpl->ComputeDVSyncListenerNextVSyncTimeStamp(listener, now, referenceTime, period);
    ASSERT_EQ(ret, referenceTime);
}

/*
* Function: ComputeDVSyncListenerNextVSyncTimeStampTest004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test ComputeDVSyncListenerNextVSyncTimeStamp
 */
HWTEST_F(VSyncGeneratorTest, ComputeDVSyncListenerNextVSyncTimeStampTest004, Function | MediumTest| Level0)
{
    impl::VSyncGenerator::Listener listener;
    listener.lastTime_ = SystemTime();
    listener.phase_ = 0;
    listener.callback_ = nullptr;
    int64_t period = 8333333; // 8333333ns (period of 120Hz)
    int64_t now = listener.lastTime_;
    int64_t referenceTime = period + listener.lastTime_;
    auto vsyncGeneratorImpl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    vsyncGeneratorImpl->phaseRecord_ = 0;
    vsyncGeneratorImpl->wakeupDelay_ = 0;
    vsyncGeneratorImpl->vsyncMode_ = VSYNC_MODE_LTPS;

    auto ret = vsyncGeneratorImpl->ComputeDVSyncListenerNextVSyncTimeStamp(listener, now, referenceTime, period);
    ASSERT_EQ(ret, referenceTime);
}

/*
* Function: RemoveDVSyncListenerTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test RemoveDVSyncListener
 */
HWTEST_F(VSyncGeneratorTest, RemoveDVSyncListenerTest001, Function | MediumTest| Level0)
{
    sptr<VSyncGenerator::Callback> cb = nullptr;
    VsyncError error = VSyncGeneratorTest::vsyncGenerator_->RemoveDVSyncListener(cb);
    ASSERT_EQ(error, VSYNC_ERROR_INVALID_ARGUMENTS);
}

/*
* Function: RemoveDVSyncListenerTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. Test RemoveDVSyncListener with unmatched and matched callback
 */
HWTEST_F(VSyncGeneratorTest, RemoveDVSyncListenerTest002, Function | MediumTest| Level0)
{
    auto [generatorImpl, initOk] = CreateStoppedLtpoGenerator();
    ASSERT_TRUE(initOk);
    sptr<VSyncGenerator::Callback> unmatchedCb = new VSyncGeneratorTestCallback();
    ASSERT_EQ(generatorImpl->RemoveDVSyncListener(unmatchedCb), VSYNC_ERROR_INVALID_OPERATING);
    sptr<VSyncGenerator::Callback> cb = new VSyncGeneratorTestCallback();
    ASSERT_EQ(generatorImpl->AddDVSyncListener(0, cb), VSYNC_ERROR_OK);
    ASSERT_EQ(generatorImpl->RemoveDVSyncListener(cb), VSYNC_ERROR_OK);
    ASSERT_EQ(generatorImpl->RemoveDVSyncListener(cb), VSYNC_ERROR_INVALID_OPERATING);
}

/*
* Function: IsUiDvsyncOnTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test IsUiDvsyncOnTest001
 */
HWTEST_F(VSyncGeneratorTest, IsUiDvsyncOnTest001, Function | MediumTest| Level0)
{
    auto vsyncGeneratorImpl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    auto rsVSyncDistributor = vsyncGeneratorImpl->rsVSyncDistributor_;
    vsyncGeneratorImpl->rsVSyncDistributor_ = nullptr;
    bool ret = vsyncGeneratorImpl->IsUiDvsyncOn();
    vsyncGeneratorImpl->rsVSyncDistributor_ = rsVSyncDistributor;
    ASSERT_EQ(ret, false);
}

/*
 * @tc.name: GetVsyncRefreshRate
 * @tc.desc: Test For GetVsyncRefreshRate001
 * @tc.type: FUNC
 * @tc.require: issueICAANX
 */
HWTEST_F(VSyncGeneratorTest, GetVsyncRefreshRate001, Function | MediumTest| Level0)
{
    auto vsyncGeneratorImpl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    vsyncGeneratorImpl->period_ = 0;
    uint32_t refreshRate = vsyncGeneratorImpl->GetVsyncRefreshRate();
    ASSERT_EQ(refreshRate, UINT32_MAX);
}

/*
 * @tc.name: GetVsyncRefreshRate
 * @tc.desc: Test For GetVsyncRefreshRate002
 * @tc.type: FUNC
 * @tc.require: issueICAANX
 */
HWTEST_F(VSyncGeneratorTest, GetVsyncRefreshRate002, Function | MediumTest| Level0)
{
    auto vsyncGeneratorImpl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    vsyncGeneratorImpl->period_ = 20000000; // 20000000ns
    uint32_t refreshRate = vsyncGeneratorImpl->GetVsyncRefreshRate();
    ASSERT_EQ(refreshRate, 50);
}

/*
 * @tc.name: WaitForTimeoutConNotifyLockedForListener
 * @tc.desc: Test For WaitForTimeoutConNotifyLockedForListener
 * @tc.type: FUNC
 * @tc.require: issueICAANX
 */
HWTEST_F(VSyncGeneratorTest, WaitForTimeoutConNotifyLockedForListener001, Function | MediumTest| Level0)
{
    auto vsyncGeneratorImpl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    int64_t time = 8333333; // 8333333ns
    vsyncGeneratorImpl->nextTimeStamp_ = time;
    vsyncGeneratorImpl->WaitForTimeoutConNotifyLockedForListener();
    ASSERT_EQ(vsyncGeneratorImpl->nextTimeStamp_, time);
}

/*
 * @tc.name: IsNeedAdaptiveAfterUpdateMode001
 * @tc.desc: Test For IsNeedAdaptiveAfterUpdateMode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(VSyncGeneratorTest, IsNeedAdaptiveAfterUpdateMode001, Function | MediumTest| Level0)
{
    auto vsyncGeneratorImpl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    vsyncGeneratorImpl->period_ = 8333333; // 8333333ns
    vsyncGeneratorImpl->updateModeTimeForAS_ = SystemTime();
    usleep(8300);
    ASSERT_EQ(vsyncGeneratorImpl->IsNeedAdaptiveAfterUpdateMode(), false);

    usleep(8400);
    ASSERT_EQ(vsyncGeneratorImpl->IsNeedAdaptiveAfterUpdateMode(), true);
}

/*
 * @tc.name: NeedPreexecuteAndUpdateTs001
 * @tc.desc: Test For NeedPreexecuteAndUpdateTs
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(VSyncGeneratorTest, NeedPreexecuteAndUpdateTs001, Function | MediumTest| Level0)
{
    auto vsyncGeneratorImpl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    vsyncGeneratorImpl->period_ = 10000000;
    int64_t period = 0;
    int64_t timestamp = 0;
    int64_t lastVsyncTime = SystemTime();
    int64_t offset = 0;
    usleep(10000);
    ASSERT_EQ(vsyncGeneratorImpl->NeedPreexecuteAndUpdateTs(timestamp, period, lastVsyncTime), true);

    lastVsyncTime = SystemTime();
    usleep(9100);
    ASSERT_EQ(vsyncGeneratorImpl->NeedPreexecuteAndUpdateTs(timestamp, period, lastVsyncTime), false);
}

/**
 * @tc.name: NeedPreexecuteAndUpdateTs002
 * @tc.desc: Test NeedPreexecuteAndUpdateTs when period_ is zero
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(VSyncGeneratorTest, NeedPreexecuteAndUpdateTs002, Function | MediumTest| Level3)
{
    auto vsyncGeneratorImpl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    vsyncGeneratorImpl->period_ = 0;
    int64_t period = 0;
    int64_t timestamp = 0;
    int64_t lastVsyncTime = SystemTime();
    ASSERT_EQ(vsyncGeneratorImpl->NeedPreexecuteAndUpdateTs(timestamp, period, lastVsyncTime), false);
}

/*
 * @tc.name: ChangeListenerRefreshRatesInternal001
 * @tc.desc: Test ChangeListenerRefreshRatesInternal with RS and APP refresh rates
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(VSyncGeneratorTest, ChangeListenerRefreshRatesInternal001, Function | MediumTest | Level0)
{
    auto impl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    impl->listenersRecord_.clear();
    impl->changingRefreshRates_.clear();
    sptr<VSyncGeneratorTestCallback> appCallback = new VSyncGeneratorTestCallback();
    sptr<VSyncGeneratorTestCallback> rsCallback = new VSyncGeneratorTestCallback();
    impl->listenersRecord_ = {
        {0, nullptr, 0, true},
        {0, appCallback, 0, false},
        {0, rsCallback, 0, true}
    };
    impl->changingRefreshRates_ = {
        {nullptr, {}},
        {appCallback, {{1, 0}, {2, 30}}},
        {rsCallback, {{0, 60}}}
    };
    ASSERT_TRUE(impl->ChangeListenerRefreshRatesInternal());
    ASSERT_TRUE(impl->changingRefreshRates_.empty());
}
 
/*
 * @tc.name: ChangeListenerRefreshRatesInternal002
 * @tc.desc: Test ChangeListenerRefreshRatesInternal when listener is not found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(VSyncGeneratorTest, ChangeListenerRefreshRatesInternal002, Function | MediumTest | Level0)
{
    auto impl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    impl->listenersRecord_.clear();
    impl->changingRefreshRates_.clear();
    sptr<VSyncGeneratorTestCallback> callback = new VSyncGeneratorTestCallback();
    impl->changingRefreshRates_ = {
        {callback, {{1, 30}}}
    };
    ASSERT_FALSE(impl->ChangeListenerRefreshRatesInternal());
}
 
/*
 * @tc.name: ChangeListenerRefreshRatesInternal003
 * @tc.desc: Test ChangeListenerRefreshRatesInternal when RS refresh rate is zero
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(VSyncGeneratorTest, ChangeListenerRefreshRatesInternal003, Function | MediumTest | Level0)
{
    auto impl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    impl->listenersRecord_.clear();
    impl->changingRefreshRates_.clear();
    sptr<VSyncGeneratorTestCallback> appCallback = new VSyncGeneratorTestCallback();
    sptr<VSyncGeneratorTestCallback> rsCallback = new VSyncGeneratorTestCallback();
    impl->listenersRecord_ = {
        {0, appCallback, 0, false},
        {0, rsCallback, 0, true}
    };
    impl->changingRefreshRates_ = {
        {appCallback, {{1, 0}}},
        {rsCallback, {{0, 0}}}
    };
    ASSERT_TRUE(impl->ChangeListenerRefreshRatesInternal());
    ASSERT_TRUE(impl->changingRefreshRates_.empty());
}
 
/*
 * @tc.name: UpdateChangeRefreshRatesLocked001
 * @tc.desc: Test UpdateChangeRefreshRatesLocked with null callback and new listener
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(VSyncGeneratorTest, UpdateChangeRefreshRatesLocked001, Function | MediumTest | Level0)
{
    auto vsyncGeneratorImpl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    vsyncGeneratorImpl->changingRefreshRates_.clear();
    sptr<VSyncGenerator::Callback> callback = new VSyncGeneratorTestCallback();
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {
        { nullptr, {{1, 30}} },
        { callback, {{2, 60}} }
    };
    vsyncGeneratorImpl->UpdateChangeRefreshRatesLocked(listenerRefreshRates);
    ASSERT_EQ(vsyncGeneratorImpl->changingRefreshRates_.size(), 1);
    EXPECT_EQ(vsyncGeneratorImpl->changingRefreshRates_[0].cb, callback);
    ASSERT_EQ(vsyncGeneratorImpl->changingRefreshRates_[0].refreshRates.size(), 1);
    EXPECT_EQ(vsyncGeneratorImpl->changingRefreshRates_[0].refreshRates[0].first, 2);
    EXPECT_EQ(vsyncGeneratorImpl->changingRefreshRates_[0].refreshRates[0].second, 60);
}
 
/*
 * @tc.name: UpdateChangeRefreshRatesLocked002
 * @tc.desc: Test UpdateChangeRefreshRatesLocked with existing listener and new linker id
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(VSyncGeneratorTest, UpdateChangeRefreshRatesLocked002, Function | MediumTest | Level0)
{
    auto vsyncGeneratorImpl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    vsyncGeneratorImpl->changingRefreshRates_.clear();
    sptr<VSyncGenerator::Callback> callback = new VSyncGeneratorTestCallback();
    vsyncGeneratorImpl->changingRefreshRates_.push_back({ callback, {{1, 30}} });
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {
        { callback, {{2, 60}} }
    };
    vsyncGeneratorImpl->UpdateChangeRefreshRatesLocked(listenerRefreshRates);
    ASSERT_EQ(vsyncGeneratorImpl->changingRefreshRates_.size(), 1);
    ASSERT_EQ(vsyncGeneratorImpl->changingRefreshRates_[0].refreshRates.size(), 2);
    EXPECT_EQ(vsyncGeneratorImpl->changingRefreshRates_[0].refreshRates[0].first, 1);
    EXPECT_EQ(vsyncGeneratorImpl->changingRefreshRates_[0].refreshRates[0].second, 30);
    EXPECT_EQ(vsyncGeneratorImpl->changingRefreshRates_[0].refreshRates[1].first, 2);
    EXPECT_EQ(vsyncGeneratorImpl->changingRefreshRates_[0].refreshRates[1].second, 60);
}
 
/*
 * @tc.name: UpdateChangeRefreshRatesLocked003
 * @tc.desc: Test UpdateChangeRefreshRatesLocked with different callback
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(VSyncGeneratorTest, UpdateChangeRefreshRatesLocked003, Function | MediumTest | Level0)
{
    auto vsyncGeneratorImpl = static_cast<impl::VSyncGenerator*>(VSyncGeneratorTest::vsyncGenerator_.GetRefPtr());
    vsyncGeneratorImpl->changingRefreshRates_.clear();
 
    sptr<VSyncGenerator::Callback> callback1 = new VSyncGeneratorTestCallback();
    sptr<VSyncGenerator::Callback> callback2 = new VSyncGeneratorTestCallback();
 
    vsyncGeneratorImpl->changingRefreshRates_.push_back({ callback1, {{1, 30}} });
    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRefreshRates = {
        { callback2, {{2, 60}} }
    };
 
    vsyncGeneratorImpl->UpdateChangeRefreshRatesLocked(listenerRefreshRates);
 
    ASSERT_EQ(vsyncGeneratorImpl->changingRefreshRates_.size(), 2);
    EXPECT_EQ(vsyncGeneratorImpl->changingRefreshRates_[1].cb, callback2);
}

/*
* Function: GetRsListenerLockedTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test GetRsListenerLocked returns nullptr when no listeners exist
*/
HWTEST_F(VSyncGeneratorTest, GetRsListenerLockedTest001, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->listeners_.clear();
    ASSERT_EQ(gen->GetRsListenerLocked(), nullptr);
    gen = nullptr;
}

/*
* Function: GetRsListenerLockedTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test GetRsListenerLocked skips RS listener whose callback is null
*/
HWTEST_F(VSyncGeneratorTest, GetRsListenerLockedTest002, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->listeners_.clear();
    impl::VSyncGenerator::Listener rsListener{0, nullptr, 0, true};
    gen->listeners_.push_back(rsListener);
    ASSERT_EQ(gen->GetRsListenerLocked(), nullptr);
    gen = nullptr;
}

/*
* Function: GetRsListenerLockedTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test GetRsListenerLocked returns the RS listener with non-null callback
*/
HWTEST_F(VSyncGeneratorTest, GetRsListenerLockedTest003, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->listeners_.clear();
    sptr<VSyncGeneratorTestCallback> callback = new VSyncGeneratorTestCallback;
    impl::VSyncGenerator::Listener rsListener{0, callback, 0, true};
    gen->listeners_.push_back(rsListener);
    const auto *ret = gen->GetRsListenerLocked();
    ASSERT_NE(ret, nullptr);
    ASSERT_EQ(ret->callback_.GetRefPtr(), sptr<VSyncGenerator::Callback>(callback).GetRefPtr());
    gen = nullptr;
}

/*
* Function: GetRsListenerLockedTest004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test GetRsListenerLocked returns nullptr when only non-RS listeners exist
*/
HWTEST_F(VSyncGeneratorTest, GetRsListenerLockedTest004, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->listeners_.clear();
    sptr<VSyncGeneratorTestCallback> callback = new VSyncGeneratorTestCallback;
    impl::VSyncGenerator::Listener appListener{0, callback, 0, false}; // isRS_ = false
    gen->listeners_.push_back(appListener);
    ASSERT_EQ(gen->GetRsListenerLocked(), nullptr);
    gen = nullptr;
}

/*
* Function: ApplyMultiTeRsOneShotAdvanceLockedCanApplyTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. ApplyMultiTeRsOneShotAdvanceLocked returns false when vsyncMode_ is not LTPO
*/
HWTEST_F(VSyncGeneratorTest, ApplyMultiTeRsOneShotAdvanceLockedCanApplyTest001, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPS; // not LTPO
    gen->pendingVsyncMode_ = VSYNC_MODE_INVALID;
    gen->pulse_ = 2777777;
    gen->dvsyncPeriodRecord_ = 0;
    gen->modeUpdate_ = true;
    ASSERT_EQ(gen->ApplyMultiTeRsOneShotAdvanceLocked(240), false);
    gen->modeUpdate_ = false;
    gen = nullptr;
}

/*
* Function: ApplyMultiTeRsOneShotAdvanceLockedCanApplyTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. ApplyMultiTeRsOneShotAdvanceLocked returns false when pendingVsyncMode_ is LTPS
*/
HWTEST_F(VSyncGeneratorTest, ApplyMultiTeRsOneShotAdvanceLockedCanApplyTest002, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPO;
    gen->pendingVsyncMode_ = VSYNC_MODE_LTPS; // == LTPS
    gen->pulse_ = 2777777;
    gen->dvsyncPeriodRecord_ = 0;
    gen->modeUpdate_ = true;
    ASSERT_EQ(gen->ApplyMultiTeRsOneShotAdvanceLocked(240), false);
    gen->modeUpdate_ = false;
    gen = nullptr;
}

/*
* Function: ApplyMultiTeRsOneShotAdvanceLockedCanApplyTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. ApplyMultiTeRsOneShotAdvanceLocked returns false when pulse_ is 0
*/
HWTEST_F(VSyncGeneratorTest, ApplyMultiTeRsOneShotAdvanceLockedCanApplyTest003, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPO;
    gen->pendingVsyncMode_ = VSYNC_MODE_INVALID;
    gen->pulse_ = 0; // not > 0
    gen->dvsyncPeriodRecord_ = 0;
    gen->modeUpdate_ = true;
    ASSERT_EQ(gen->ApplyMultiTeRsOneShotAdvanceLocked(240), false);
    gen->modeUpdate_ = false;
    gen = nullptr;
}

/*
* Function: ApplyMultiTeRsOneShotAdvanceLockedCanApplyTest004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. ApplyMultiTeRsOneShotAdvanceLocked returns false when dvsyncPeriodRecord_ is non-zero
*/
HWTEST_F(VSyncGeneratorTest, ApplyMultiTeRsOneShotAdvanceLockedCanApplyTest004, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPO;
    gen->pendingVsyncMode_ = VSYNC_MODE_INVALID;
    gen->pulse_ = 2777777;
    gen->dvsyncPeriodRecord_ = 1; // != 0
    gen->modeUpdate_ = true;
    ASSERT_EQ(gen->ApplyMultiTeRsOneShotAdvanceLocked(240), false);
    gen->modeUpdate_ = false;
    gen = nullptr;
}

/*
* Function: ApplyMultiTeRsOneShotAdvanceLockedCanApplyTest005
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. ApplyMultiTeRsOneShotAdvanceLocked returns false when modeUpdate_ is false
*/
HWTEST_F(VSyncGeneratorTest, ApplyMultiTeRsOneShotAdvanceLockedCanApplyTest005, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPO;
    gen->pendingVsyncMode_ = VSYNC_MODE_INVALID;
    gen->pulse_ = 2777777;
    gen->dvsyncPeriodRecord_ = 0;
    gen->modeUpdate_ = false; // not updated
    ASSERT_EQ(gen->ApplyMultiTeRsOneShotAdvanceLocked(240), false);
    gen = nullptr;
}

/*
* Function: CanApplyMultiTeAdvanceTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test CanApplyMultiTeAdvance returns true when all conditions are met
*/
HWTEST_F(VSyncGeneratorTest, CanApplyMultiTeAdvanceTest001, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPO;
    gen->pendingVsyncMode_ = VSYNC_MODE_INVALID; // != LTPS
    gen->pulse_ = 2777777; // > 0
    gen->dvsyncPeriodRecord_ = 0;
    gen->modeUpdate_ = true;
    ASSERT_EQ(gen->CanApplyMultiTeAdvance(), true);
    gen->modeUpdate_ = false;
    gen = nullptr;
}

/*
* Function: CanApplyMultiTeAdvanceTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test CanApplyMultiTeAdvance returns false when vsyncMode_ is not LTPO
*/
HWTEST_F(VSyncGeneratorTest, CanApplyMultiTeAdvanceTest002, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPS; // not LTPO
    gen->pendingVsyncMode_ = VSYNC_MODE_INVALID;
    gen->pulse_ = 2777777;
    gen->dvsyncPeriodRecord_ = 0;
    gen->modeUpdate_ = true;
    ASSERT_EQ(gen->CanApplyMultiTeAdvance(), false);
    gen->modeUpdate_ = false;
    gen = nullptr;
}

/*
* Function: CanApplyMultiTeAdvanceTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test CanApplyMultiTeAdvance returns false when pendingVsyncMode_ is LTPS
*/
HWTEST_F(VSyncGeneratorTest, CanApplyMultiTeAdvanceTest003, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPO;
    gen->pendingVsyncMode_ = VSYNC_MODE_LTPS; // == LTPS
    gen->pulse_ = 2777777;
    gen->dvsyncPeriodRecord_ = 0;
    gen->modeUpdate_ = true;
    ASSERT_EQ(gen->CanApplyMultiTeAdvance(), false);
    gen->modeUpdate_ = false;
    gen = nullptr;
}

/*
* Function: CanApplyMultiTeAdvanceTest004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test CanApplyMultiTeAdvance returns false when pulse_ is 0
*/
HWTEST_F(VSyncGeneratorTest, CanApplyMultiTeAdvanceTest004, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPO;
    gen->pendingVsyncMode_ = VSYNC_MODE_INVALID;
    gen->pulse_ = 0; // not > 0
    gen->dvsyncPeriodRecord_ = 0;
    gen->modeUpdate_ = true;
    ASSERT_EQ(gen->CanApplyMultiTeAdvance(), false);
    gen->modeUpdate_ = false;
    gen = nullptr;
}

/*
* Function: CanApplyMultiTeAdvanceTest005
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test CanApplyMultiTeAdvance returns false when dvsyncPeriodRecord_ is non-zero
*/
HWTEST_F(VSyncGeneratorTest, CanApplyMultiTeAdvanceTest005, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPO;
    gen->pendingVsyncMode_ = VSYNC_MODE_INVALID;
    gen->pulse_ = 2777777;
    gen->dvsyncPeriodRecord_ = 1; // != 0
    gen->modeUpdate_ = true;
    ASSERT_EQ(gen->CanApplyMultiTeAdvance(), false);
    gen->modeUpdate_ = false;
    gen = nullptr;
}

/*
* Function: CanApplyMultiTeAdvanceTest006
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test CanApplyMultiTeAdvance returns false when modeUpdate_ is false
*/
HWTEST_F(VSyncGeneratorTest, CanApplyMultiTeAdvanceTest006, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPO;
    gen->pendingVsyncMode_ = VSYNC_MODE_INVALID;
    gen->pulse_ = 2777777;
    gen->dvsyncPeriodRecord_ = 0;
    gen->modeUpdate_ = false; // not updated
    ASSERT_EQ(gen->CanApplyMultiTeAdvance(), false);
    gen = nullptr;
}

/*
* Function: ApplyMultiTeRsOneShotAdvanceLockedTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test returns false when targetRate is 0
*/
HWTEST_F(VSyncGeneratorTest, ApplyMultiTeRsOneShotAdvanceLockedTest001, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    ASSERT_EQ(gen->ApplyMultiTeRsOneShotAdvanceLocked(0), false);
    gen = nullptr;
}

/*
* Function: ApplyMultiTeRsOneShotAdvanceLockedTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test returns false when targetRate is not greater than currRefreshRate_
*/
HWTEST_F(VSyncGeneratorTest, ApplyMultiTeRsOneShotAdvanceLockedTest002, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPO;
    gen->pendingVsyncMode_ = VSYNC_MODE_INVALID;
    gen->pulse_ = 2777777;
    gen->dvsyncPeriodRecord_ = 0;
    gen->modeUpdate_ = true;
    gen->currRefreshRate_ = 120;
    gen->vsyncMaxRefreshRate_ = 360;
    // 120 is not greater than currRefreshRate_ (120)
    ASSERT_EQ(gen->ApplyMultiTeRsOneShotAdvanceLocked(120), false);
    gen->modeUpdate_ = false;
    gen = nullptr;
}

/*
* Function: ApplyMultiTeRsOneShotAdvanceLockedTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test returns false when vsyncMaxRefreshRate_ % targetRate != 0
*/
HWTEST_F(VSyncGeneratorTest, ApplyMultiTeRsOneShotAdvanceLockedTest003, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPO;
    gen->pendingVsyncMode_ = VSYNC_MODE_INVALID;
    gen->pulse_ = 2777777;
    gen->dvsyncPeriodRecord_ = 0;
    gen->modeUpdate_ = true;
    gen->currRefreshRate_ = 60;
    gen->vsyncMaxRefreshRate_ = 360;
    // 100 > 60 but 360 % 100 != 0
    ASSERT_EQ(gen->ApplyMultiTeRsOneShotAdvanceLocked(100), false);
    gen->modeUpdate_ = false;
    gen = nullptr;
}

/*
* Function: ApplyMultiTeRsOneShotAdvanceLockedTest004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test returns false when no RS listener exists
*/
HWTEST_F(VSyncGeneratorTest, ApplyMultiTeRsOneShotAdvanceLockedTest004, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPO;
    gen->pendingVsyncMode_ = VSYNC_MODE_INVALID;
    gen->pulse_ = 2777777;
    gen->dvsyncPeriodRecord_ = 0;
    gen->modeUpdate_ = true;
    gen->listeners_.clear(); // no RS listener
    gen->currRefreshRate_ = 120;
    gen->vsyncMaxRefreshRate_ = 360;
    // 180 > 120 and 360 % 180 == 0, but no RS listener
    ASSERT_EQ(gen->ApplyMultiTeRsOneShotAdvanceLocked(180), false);
    gen->modeUpdate_ = false;
    gen = nullptr;
}

/*
* Function: ApplyMultiTeRsOneShotAdvanceLockedTest005
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test returns false when computed multiTeRsReferenceTime_ <= rsListener->lastTime_
*/
HWTEST_F(VSyncGeneratorTest, ApplyMultiTeRsOneShotAdvanceLockedTest005, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPO; // canApply requires LTPO
    gen->pendingVsyncMode_ = VSYNC_MODE_INVALID;
    gen->pulse_ = 2777777;
    gen->dvsyncPeriodRecord_ = 0;
    gen->modeUpdate_ = true;
    gen->listeners_.clear();
    sptr<VSyncGeneratorTestCallback> callback = new VSyncGeneratorTestCallback;
    impl::VSyncGenerator::Listener rsListener{0, callback, 0, true};
    gen->listeners_.push_back(rsListener);
    gen->currRefreshRate_ = 120;
    gen->vsyncMaxRefreshRate_ = 360;
    gen->periodRecord_ = 8333331; // pulse_ * 3
    gen->phaseRecord_ = 1000000000000000000LL; // 10^18, makes tmp very negative via - phaseRecord_
    gen->referenceTime_ = 0;
    gen->wakeupDelay_ = 0;
    gen->refreshRateIsChanged_ = false;
    gen->frameRateChanging_ = false;
    // lastTime_ = 0; the huge phaseRecord_ makes tmp = ... - phaseRecord_ very negative,
    // which is <= lastTime_(0), so the apply is rejected
    ASSERT_EQ(gen->ApplyMultiTeRsOneShotAdvanceLocked(180), false);
    gen->modeUpdate_ = false;
    gen = nullptr;
}

/*
* Function: ApplyMultiTeRsOneShotAdvanceLockedTest006
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test returns true and sets multiTeRsReferenceTime_ on success
*/
HWTEST_F(VSyncGeneratorTest, ApplyMultiTeRsOneShotAdvanceLockedTest006, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPO; // canApply requires LTPO
    gen->pendingVsyncMode_ = VSYNC_MODE_INVALID;
    gen->pulse_ = 2777777;
    gen->dvsyncPeriodRecord_ = 0;
    gen->modeUpdate_ = true;
    gen->listeners_.clear();
    sptr<VSyncGeneratorTestCallback> callback = new VSyncGeneratorTestCallback;
    impl::VSyncGenerator::Listener rsListener{0, callback, 0, true};
    gen->listeners_.push_back(rsListener);
    gen->currRefreshRate_ = 120;
    gen->vsyncMaxRefreshRate_ = 360;
    gen->periodRecord_ = 8333331; // pulse_ * 3
    gen->phaseRecord_ = 0;
    gen->referenceTime_ = 0;
    gen->wakeupDelay_ = 0;
    gen->refreshRateIsChanged_ = false;
    gen->frameRateChanging_ = false;
    gen->multiTeRsReferenceTime_ = 0;
    // lastTime_ = 0; the computed multiTeRsReferenceTime_ is a large future time > 0, so apply succeeds
    ASSERT_EQ(gen->ApplyMultiTeRsOneShotAdvanceLocked(180), true);
    ASSERT_GT(gen->multiTeRsReferenceTime_, 0); // set on success
    gen->modeUpdate_ = false;
    gen = nullptr;
}

/*
* Function: ComputeListenerNextVSyncTimeStampMultiTeTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test ComputeListenerNextVSyncTimeStamp uses multiTeRsReferenceTime_ for RS listener
*/
HWTEST_F(VSyncGeneratorTest, ComputeListenerNextVSyncTimeStampMultiTeTest, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->multiTeRsReferenceTime_ = 5000000; // > 0, triggers the RS branch
    gen->periodRecord_ = 8333333;
    gen->phaseRecord_ = 0;
    gen->wakeupDelay_ = 0;
    gen->vsyncMode_ = VSYNC_MODE_LTPS;
    gen->refreshRateIsChanged_ = false;
    gen->frameRateChanging_ = false;
    impl::VSyncGenerator::Listener listener{0, nullptr, 0, true}; // isRS_ = true
    int64_t now = 1000000000;       // 1s
    int64_t referenceTime = 0;      // distinct from multiTeRsReferenceTime_
    int64_t ret = gen->ComputeListenerNextVSyncTimeStamp(listener, now, referenceTime);
    // With the branch taken, referenceTime becomes 5000000:
    // numPeriod = (1000000000 - 5000000) / 8333333 = 119
    // nextTime = (119 + 1) * 8333333 + 5000000 = 1004999960
    ASSERT_EQ(ret, 1004999960);
    gen = nullptr;
}

/*
* Function: AdvanceRsVsyncOnceTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test AdvanceRsVsyncOnce returns false when advancedRate is 0
*/
HWTEST_F(VSyncGeneratorTest, AdvanceRsVsyncOnceTest001, Function | MediumTest| Level0)
{
    ASSERT_EQ(vsyncGenerator_->AdvanceRsVsyncOnce(0), false);
}

/*
* Function: AdvanceRsVsyncOnceTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test AdvanceRsVsyncOnce returns false when canApply guard fails
*/
HWTEST_F(VSyncGeneratorTest, AdvanceRsVsyncOnceTest002, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPS; // makes canApply guard fail
    ASSERT_EQ(gen->AdvanceRsVsyncOnce(60), false);
    gen = nullptr;
}

/*
* Function: AdvanceRsVsyncOnceTest003
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test AdvanceRsVsyncOnce covers the non-null distributor branch with needApply false
*/
HWTEST_F(VSyncGeneratorTest, AdvanceRsVsyncOnceTest003, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPO;
    gen->pendingVsyncMode_ = VSYNC_MODE_INVALID;
    gen->pulse_ = 2777777;
    gen->dvsyncPeriodRecord_ = 0;
    gen->vsyncMaxRefreshRate_ = 360; // no RS listener -> Apply returns false -> needApply false
    gen->modeUpdate_ = true;
    // non-null distributor covers the if (rsVSyncDistributor_ != nullptr) true branch
    sptr<VSyncController> controller = new VSyncController(gen, 0);
    sptr<VSyncDistributor> distributor = new VSyncDistributor(controller, "rs");
    gen->rsVSyncDistributor_ = distributor;
    ASSERT_EQ(gen->AdvanceRsVsyncOnce(240), false);
    gen->rsVSyncDistributor_ = nullptr;
    gen->modeUpdate_ = false;
    gen = nullptr;
}

/*
* Function: AdvanceRsVsyncOnceTest004
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test AdvanceRsVsyncOnce covers the null distributor branch
*/
HWTEST_F(VSyncGeneratorTest, AdvanceRsVsyncOnceTest004, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPO;
    gen->pendingVsyncMode_ = VSYNC_MODE_INVALID;
    gen->pulse_ = 2777777;
    gen->dvsyncPeriodRecord_ = 0;
    gen->rsVSyncDistributor_ = nullptr; // null distributor -> false branch
    gen->listeners_.clear();           // no RS listener -> needApply false
    gen->modeUpdate_ = true;
    ASSERT_EQ(gen->AdvanceRsVsyncOnce(180), false);
    gen->modeUpdate_ = false;
    gen = nullptr;
}

/*
* Function: AdvanceRsVsyncOnceTest005
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test AdvanceRsVsyncOnce returns true on the full success path (needApply true)
*/
HWTEST_F(VSyncGeneratorTest, AdvanceRsVsyncOnceTest005, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->vsyncMode_ = VSYNC_MODE_LTPO;
    gen->pendingVsyncMode_ = VSYNC_MODE_INVALID;
    gen->pulse_ = 2777777;
    gen->dvsyncPeriodRecord_ = 0;
    gen->currRefreshRate_ = 120;
    gen->vsyncMaxRefreshRate_ = 360;
    gen->periodRecord_ = 8333331;
    gen->phaseRecord_ = 0;
    gen->referenceTime_ = 0;
    gen->wakeupDelay_ = 0;
    gen->refreshRateIsChanged_ = false;
    gen->frameRateChanging_ = false;
    gen->multiTeRsReferenceTime_ = 0;
    gen->listeners_.clear();
    sptr<VSyncGeneratorTestCallback> callback = new VSyncGeneratorTestCallback;
    impl::VSyncGenerator::Listener rsListener{0, callback, 0, true};
    gen->listeners_.push_back(rsListener); // RS listener present -> Apply returns true
    gen->modeUpdate_ = true;
    // non-null distributor; needApply true -> WaitForTimeoutConNotifyLocked (returns early, nextTimeStamp_==0)
    sptr<VSyncController> controller = new VSyncController(gen, 0);
    sptr<VSyncDistributor> distributor = new VSyncDistributor(controller, "rs");
    gen->rsVSyncDistributor_ = distributor;
    ASSERT_EQ(gen->AdvanceRsVsyncOnce(180), true);
    ASSERT_GT(gen->multiTeRsReferenceTime_, 0);
    gen->rsVSyncDistributor_ = nullptr;
    gen->modeUpdate_ = false;
    gen = nullptr;
}

/*
* Function: UpdateChangeDataLockedMultiTeResetTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. test UpdateChangeDataLocked resets multiTeRsReferenceTime_ in both reset branches
*/
HWTEST_F(VSyncGeneratorTest, UpdateChangeDataLockedMultiTeResetTest, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();

    // Case 1: expectNextVsyncTime_ > 0 resets multiTeRsReferenceTime_ (expectNextVsyncTime_ branch)
    gen->multiTeRsReferenceTime_ = 12345;
    gen->expectNextVsyncTime_ = 1000000000; // > 0
    gen->needChangeGeneratorRefreshRate_ = false;
    bool ret = gen->UpdateChangeDataLocked(0, 0, 0);
    ASSERT_EQ(ret, true); // modelChanged
    ASSERT_EQ(gen->multiTeRsReferenceTime_, 0); // reset
    ASSERT_EQ(gen->referenceTime_, 1000000000); // set to expectNextVsyncTime_

    // Case 2: needChangeGeneratorRefreshRate_ resets multiTeRsReferenceTime_ (refresh rate branch)
    gen->multiTeRsReferenceTime_ = 67890;
    gen->expectNextVsyncTime_ = 2000000000; // > 0 to bypass CheckTimingCorrect
    gen->needChangeGeneratorRefreshRate_ = true;
    gen->changingGeneratorRefreshRate_ = 120;
    gen->pulse_ = 2777777;
    gen->vsyncMaxRefreshRate_ = 360;
    ret = gen->UpdateChangeDataLocked(0, 0, 0);
    ASSERT_EQ(ret, true);
    ASSERT_EQ(gen->multiTeRsReferenceTime_, 0); // reset
    ASSERT_EQ(gen->currRefreshRate_, 120u);
    gen = nullptr;
}

/*
* Function: UpdateChangeDataLockedPhaseOffsetTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. needChangePhaseOffset_=true, ChangeListenerOffsetInternal returns true
*/
HWTEST_F(VSyncGeneratorTest, UpdateChangeDataLockedPhaseOffsetTest001, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->expectNextVsyncTime_ = 1000000000; // >0, bypass CheckTimingCorrect
    gen->needChangeGeneratorRefreshRate_ = false;
    gen->needChangePhaseOffset_ = true;
    gen->changingPhaseOffset_.cb = nullptr; // ChangeListenerOffsetInternal returns true
    bool ret = gen->UpdateChangeDataLocked(0, 0, 0);
    ASSERT_EQ(ret, true); // modelChanged from expectNextVsyncTime_ and phaseOffset
    ASSERT_EQ(gen->needChangePhaseOffset_, false); // reset
    gen = nullptr;
}

/*
* Function: UpdateChangeDataLockedPhaseOffsetTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. needChangePhaseOffset_=true, ChangeListenerOffsetInternal returns false
*/
HWTEST_F(VSyncGeneratorTest, UpdateChangeDataLockedPhaseOffsetTest002, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->expectNextVsyncTime_ = 1000000000; // >0, bypass CheckTimingCorrect
    gen->needChangeGeneratorRefreshRate_ = false;
    gen->needChangePhaseOffset_ = true;
    sptr<VSyncGeneratorTestCallback> cb = new VSyncGeneratorTestCallback;
    gen->changingPhaseOffset_.cb = cb; // not in listenersRecord_ -> returns false
    gen->listenersRecord_.clear();
    bool ret = gen->UpdateChangeDataLocked(0, 0, 0);
    ASSERT_EQ(gen->needChangePhaseOffset_, true); // NOT reset (block not entered)
    ASSERT_EQ(ret, true); // modelChanged still true from expectNextVsyncTime_
    gen = nullptr;
}

/*
* Function: UpdateChangeDataLockedRefreshRatesTest001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. needChangeRefreshRates_=true, ChangeListenerRefreshRatesInternal returns true
*/
HWTEST_F(VSyncGeneratorTest, UpdateChangeDataLockedRefreshRatesTest001, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->expectNextVsyncTime_ = 1000000000; // >0, bypass CheckTimingCorrect
    gen->needChangeGeneratorRefreshRate_ = false;
    gen->needChangeRefreshRates_ = true;
    gen->changingRefreshRates_.clear(); // empty -> ChangeListenerRefreshRatesInternal returns true
    bool ret = gen->UpdateChangeDataLocked(0, 0, 0);
    ASSERT_EQ(ret, true); // modelChanged from expectNextVsyncTime_ and refreshRates
    ASSERT_EQ(gen->needChangeRefreshRates_, false); // reset
    gen = nullptr;
}

/*
* Function: UpdateChangeDataLockedRefreshRatesTest002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: 1. needChangeRefreshRates_=true, ChangeListenerRefreshRatesInternal returns false
*/
HWTEST_F(VSyncGeneratorTest, UpdateChangeDataLockedRefreshRatesTest002, Function | MediumTest| Level0)
{
    auto gen = CreateStoppedGeneratorForTest();
    gen->expectNextVsyncTime_ = 1000000000; // >0, bypass CheckTimingCorrect
    gen->needChangeGeneratorRefreshRate_ = false;
    gen->needChangeRefreshRates_ = true;
    sptr<VSyncGeneratorTestCallback> cb = new VSyncGeneratorTestCallback;
    gen->changingRefreshRates_.push_back({cb, {{1, 30}}}); // cb not in listenersRecord_ -> returns false
    gen->listenersRecord_.clear();
    bool ret = gen->UpdateChangeDataLocked(0, 0, 0);
    ASSERT_EQ(gen->needChangeRefreshRates_, true); // NOT reset (block not entered)
    ASSERT_EQ(ret, true); // modelChanged still true from expectNextVsyncTime_
    gen = nullptr;
}

/*
 * Function: CalculateRefreshRate_Boundaries
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test CalculateRefreshRate at section boundaries and inside ranges
 */
HWTEST_F(VSyncGeneratorTest, CalculateRefreshRate_Boundaries, Function | MediumTest | Level0)
{
    ASSERT_EQ(impl::CalculateRefreshRate(32500000), 30); // 30Hz range
    ASSERT_EQ(impl::CalculateRefreshRate(30000000), 0);  // boundary
    ASSERT_EQ(impl::CalculateRefreshRate(35000000), 0);  // boundary
    ASSERT_EQ(impl::CalculateRefreshRate(16000000), 60); // 60Hz range
    ASSERT_EQ(impl::CalculateRefreshRate(8000000), 120); // 120Hz range
    ASSERT_EQ(impl::CalculateRefreshRate(6500000), 144); // 144Hz range
}

/*
 * Function: ChangeListenerOffsetInternal_NotInRecord
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test ChangeListenerOffsetInternal returns false when callback not in listenersRecord_
 */
HWTEST_F(VSyncGeneratorTest, ChangeListenerOffsetInternal_NotInRecord, Function | MediumTest | Level0)
{
    sptr<impl::VSyncGenerator> gen = new impl::VSyncGenerator(true);
    {
        std::unique_lock<std::mutex> locker(gen->mutex_);
        gen->vsyncThreadRunning_ = false;
    }
    if (gen->ffrtThread_ != nullptr && gen->ffrtThread_->joinable()) {
        gen->con_.notify_all();
        gen->ffrtThread_->join();
    }

    sptr<VSyncGenerator::Callback> callback = new VSyncGeneratorTestCallback();
    gen->changingPhaseOffset_ = { callback, 1 };
    gen->listenersRecord_.clear();
    ASSERT_EQ(gen->ChangeListenerOffsetInternal(), false);
}

/*
 * Function: ChangeListenerRefreshRatesInternal_CbNull
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test ChangeListenerRefreshRatesInternal skips null callback and clears list
 */
HWTEST_F(VSyncGeneratorTest, ChangeListenerRefreshRatesInternal_CbNull, Function | MediumTest | Level0)
{
    sptr<impl::VSyncGenerator> gen = new impl::VSyncGenerator(true);
    {
        std::unique_lock<std::mutex> locker(gen->mutex_);
        gen->vsyncThreadRunning_ = false;
    }
    if (gen->ffrtThread_ != nullptr && gen->ffrtThread_->joinable()) {
        gen->con_.notify_all();
        gen->ffrtThread_->join();
    }

    gen->changingRefreshRates_.push_back({ nullptr, { { 1, 30 } } });
    ASSERT_EQ(gen->ChangeListenerRefreshRatesInternal(), true);
    ASSERT_TRUE(gen->changingRefreshRates_.empty());
}

/*
 * Function: ComputeListenerNextVSyncTimeStamp_NowBeforeLastTime
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test ComputeListenerNextVSyncTimeStamp clamps now to lastVsyncTime
 */
HWTEST_F(VSyncGeneratorTest, ComputeListenerNextVSyncTimeStamp_NowBeforeLastTime, Function | MediumTest | Level0)
{
    sptr<impl::VSyncGenerator> gen = new impl::VSyncGenerator(true);
    {
        std::unique_lock<std::mutex> locker(gen->mutex_);
        gen->vsyncThreadRunning_ = false;
    }
    if (gen->ffrtThread_ != nullptr && gen->ffrtThread_->joinable()) {
        gen->con_.notify_all();
        gen->ffrtThread_->join();
    }

    gen->periodRecord_ = 16666666;
    gen->phaseRecord_ = 0;
    gen->vsyncMode_ = VSYNC_MODE_LTPS;
    gen->wakeupDelay_ = 0;
    gen->frameRateChanging_ = false;
    gen->refreshRateIsChanged_ = false;
    impl::VSyncGenerator::Listener listener = { 0, nullptr, 100 };
    int64_t result = gen->ComputeListenerNextVSyncTimeStamp(listener, 50, 0);
    ASSERT_GT(result, 0);
}

/*
 * Function: SetExpectNextVsyncTime_TooFar
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetExpectNextVsyncTimeInternal returns INVALID_ARGUMENTS for time > 100ms away
 */
HWTEST_F(VSyncGeneratorTest, SetExpectNextVsyncTime_TooFar, Function | MediumTest | Level0)
{
    sptr<impl::VSyncGenerator> gen = new impl::VSyncGenerator(true);
    {
        std::unique_lock<std::mutex> locker(gen->mutex_);
        gen->vsyncThreadRunning_ = false;
    }
    if (gen->ffrtThread_ != nullptr && gen->ffrtThread_->joinable()) {
        gen->con_.notify_all();
        gen->ffrtThread_->join();
    }

    gen->referenceTime_ = 0;
    gen->pulse_ = 1;
    int64_t farTime = SystemTime() + 200000000; // 200ms
    ASSERT_EQ(gen->SetExpectNextVsyncTimeInternal(farTime), VSYNC_ERROR_INVALID_ARGUMENTS);
}

/*
 * Function: PeriodCheckLocked_ForceEndFrameRateChanging
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test PeriodCheckLocked ends frameRateChanging after 11 mismatched samples
 */
HWTEST_F(VSyncGeneratorTest, PeriodCheckLocked_ForceEndFrameRateChanging, Function | MediumTest | Level0)
{
    sptr<impl::VSyncGenerator> gen = new impl::VSyncGenerator(true);
    {
        std::unique_lock<std::mutex> locker(gen->mutex_);
        gen->vsyncThreadRunning_ = false;
    }
    if (gen->ffrtThread_ != nullptr && gen->ffrtThread_->joinable()) {
        gen->con_.notify_all();
        gen->ffrtThread_->join();
    }

    gen->period_ = 10000000;
    gen->lastPeriod_ = 10000000;
    gen->frameRateChanging_ = true;
    gen->periodCheckCounter_ = 0;
    for (int32_t i = 0; i < 11; i++) {
        gen->PeriodCheckLocked(20000000);
    }
    ASSERT_EQ(gen->frameRateChanging_, false);
}

/*
 * Function: GetVsyncRefreshRate_Fallback
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncRefreshRate falls back to rounded frequency when period is outside known sections
 */
HWTEST_F(VSyncGeneratorTest, GetVsyncRefreshRate_Fallback, Function | MediumTest | Level0)
{
    sptr<impl::VSyncGenerator> gen = new impl::VSyncGenerator(true);
    {
        std::unique_lock<std::mutex> locker(gen->mutex_);
        gen->vsyncThreadRunning_ = false;
    }
    if (gen->ffrtThread_ != nullptr && gen->ffrtThread_->joinable()) {
        gen->con_.notify_all();
        gen->ffrtThread_->join();
    }

    gen->period_ = 20000000; // 50Hz, not in CalculateRefreshRate sections
    ASSERT_EQ(gen->GetVsyncRefreshRate(), 50u);
}

/*
 * Function: UpdateMode_DvsyncDelay
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test UpdateMode returns API_FAILED when dvsyncPeriodRecord_ is non-zero
 */
HWTEST_F(VSyncGeneratorTest, UpdateMode_DvsyncDelay, Function | MediumTest | Level0)
{
    sptr<impl::VSyncGenerator> gen = new impl::VSyncGenerator(true);
    {
        std::unique_lock<std::mutex> locker(gen->mutex_);
        gen->vsyncThreadRunning_ = false;
    }
    if (gen->ffrtThread_ != nullptr && gen->ffrtThread_->joinable()) {
        gen->con_.notify_all();
        gen->ffrtThread_->join();
    }

    gen->dvsyncPeriodRecord_ = 1;
    ASSERT_EQ(gen->UpdateMode(0, 0, 0), VSYNC_ERROR_API_FAILED);
}

HWTEST_F(VSyncGeneratorTest, CheckTimingCorrect_RSAndNonRSListeners, Function | MediumTest| Level0)
{
    sptr<impl::VSyncGenerator> gen = new impl::VSyncGenerator(true);
    {
        std::unique_lock<std::mutex> locker(gen->mutex_);
        gen->vsyncThreadRunning_ = false;
    }
    if (gen->ffrtThread_ != nullptr && gen->ffrtThread_->joinable()) {
        gen->con_.notify_all();
        gen->ffrtThread_->join();
    }

    gen->wakeupDelay_ = 0;
    gen->phaseRecord_ = 0;
    gen->periodRecord_ = 16000000; // 16ms

    impl::VSyncGenerator::Listener nonRs;
    nonRs.phase_ = 1; // non-zero phase, not RS
    nonRs.callback_ = new VSyncGeneratorTestCallback();
    nonRs.lastTime_ = 0;
    nonRs.isRS_ = false;
    gen->listeners_ = { nonRs };
    // Neither isRS_ nor phase_ == 0 satisfies the match condition.
    ASSERT_FALSE(gen->CheckTimingCorrect(0, 0, gen->periodRecord_));

    impl::VSyncGenerator::Listener rs = nonRs;
    rs.isRS_ = true;
    gen->listeners_ = { rs };
    ASSERT_TRUE(gen->CheckTimingCorrect(0, 0, gen->periodRecord_));

    gen->listeners_.clear();
}

HWTEST_F(VSyncGeneratorTest, ClearAllSamplesInternal_FlagAndCallback, Function | MediumTest| Level0)
{
    sptr<impl::VSyncGenerator> gen = new impl::VSyncGenerator(true);
    {
        std::unique_lock<std::mutex> locker(gen->mutex_);
        gen->vsyncThreadRunning_ = false;
    }
    if (gen->ffrtThread_ != nullptr && gen->ffrtThread_->joinable()) {
        gen->con_.notify_all();
        gen->ffrtThread_->join();
    }

    int32_t callbackCount = 0;
    gen->SetOnClearAllSamples([&callbackCount]() { callbackCount++; });
    gen->ClearAllSamplesInternal(false);
    ASSERT_EQ(callbackCount, 0);
    gen->ClearAllSamplesInternal(true);
    ASSERT_EQ(callbackCount, 1);

    gen->SetOnClearAllSamples(nullptr);
    gen->ClearAllSamplesInternal(true);
    ASSERT_EQ(callbackCount, 1);
}

HWTEST_F(VSyncGeneratorTest, CollectDVSyncListener_Expired, Function | MediumTest| Level0)
{
    sptr<impl::VSyncGenerator> gen = new impl::VSyncGenerator(true);
    // Stop the vsync thread deterministically before mutating internals.
    {
        std::unique_lock<std::mutex> locker(gen->mutex_);
        gen->vsyncThreadRunning_ = false;
    }
    if (gen->ffrtThread_ != nullptr && gen->ffrtThread_->joinable()) {
        gen->con_.notify_all();
        gen->ffrtThread_->join();
    }

    gen->SetDVSync(sptr<DVSync>::MakeSptr(DVSyncFeatureParam{}));
    gen->wakeupDelay_ = 0;
    gen->phaseRecord_ = 0;
    gen->dvsyncPeriodRecord_ = 1000;
    gen->occurDvsyncReferenceTime_ = 0;
    impl::VSyncGenerator::Listener listener;
    listener.phase_ = 0;
    listener.callback_ = new VSyncGeneratorTestCallback();
    listener.lastTime_ = 0;

    std::vector<impl::VSyncGenerator::Listener> ret;
    // now == 0 makes the computed next timestamp far in the past relative to the real clock,
    // so the listener is considered expired and pushed into ret.
    int64_t t = gen->CollectDVSyncListener(listener, 0, ret);
    ASSERT_EQ(ret.size(), 1u);
    ASSERT_NE(t, INT64_MAX);
}

HWTEST_F(VSyncGeneratorTest, CollectDVSyncListener_NotExpired, Function | MediumTest| Level0)
{
    sptr<impl::VSyncGenerator> gen = new impl::VSyncGenerator(true);
    {
        std::unique_lock<std::mutex> locker(gen->mutex_);
        gen->vsyncThreadRunning_ = false;
    }
    if (gen->ffrtThread_ != nullptr && gen->ffrtThread_->joinable()) {
        gen->con_.notify_all();
        gen->ffrtThread_->join();
    }

    gen->SetDVSync(nullptr);
    gen->wakeupDelay_ = 0;
    gen->phaseRecord_ = 0;
    const int64_t period = 10000000; // 10ms in ns
    gen->dvsyncPeriodRecord_ = period;
    gen->occurDvsyncReferenceTime_ = 0;
    impl::VSyncGenerator::Listener listener;
    listener.phase_ = 0;
    listener.callback_ = new VSyncGeneratorTestCallback();
    // A far-future lastTime_ makes ComputeDVSyncListenerNextVSyncTimeStamp start from lastTime_,
    // so the computed timestamp stays far beyond the real clock and the listener is not due.
    listener.lastTime_ = INT64_MAX / 2;

    std::vector<impl::VSyncGenerator::Listener> ret;
    int64_t t = gen->CollectDVSyncListener(listener, SystemTime(), ret);
    ASSERT_EQ(ret.size(), 0u);
    ASSERT_NE(t, INT64_MAX);
}

HWTEST_F(VSyncGeneratorTest, CollectDVSyncListener_NotExpiredSkipsPush, Function | MediumTest| Level0)
{
    sptr<impl::VSyncGenerator> gen = new impl::VSyncGenerator(true);
    {
        std::unique_lock<std::mutex> locker(gen->mutex_);
        gen->vsyncThreadRunning_ = false;
    }
    if (gen->ffrtThread_ != nullptr && gen->ffrtThread_->joinable()) {
        gen->con_.notify_all();
        gen->ffrtThread_->join();
    }

    gen->SetDVSync(nullptr);
    gen->wakeupDelay_ = 0;
    gen->phaseRecord_ = 0;
    gen->dvsyncPeriodRecord_ = 10000000000; // 10s period
    // Put the reference time ten seconds ahead so the next vsync stays far from due.
    gen->occurDvsyncReferenceTime_ = SystemTime() + 10000000000;
    impl::VSyncGenerator::Listener listener;
    listener.phase_ = 0;
    listener.callback_ = new VSyncGeneratorTestCallback();
    listener.lastTime_ = 0;

    std::vector<impl::VSyncGenerator::Listener> ret;
    int64_t t = gen->CollectDVSyncListener(listener, 0, ret);
    ASSERT_EQ(ret.size(), 0u);
    ASSERT_NE(t, INT64_MAX);
}

HWTEST_F(VSyncGeneratorTest, CollectDVSyncListener_NullDvsyncSkipsPeriodUpdate, Function | MediumTest| Level0)
{
    sptr<impl::VSyncGenerator> gen = new impl::VSyncGenerator(true);
    {
        std::unique_lock<std::mutex> locker(gen->mutex_);
        gen->vsyncThreadRunning_ = false;
    }
    if (gen->ffrtThread_ != nullptr && gen->ffrtThread_->joinable()) {
        gen->con_.notify_all();
        gen->ffrtThread_->join();
    }

    gen->SetDVSync(nullptr);
    gen->wakeupDelay_ = 0;
    gen->phaseRecord_ = 0;
    gen->dvsyncPeriodRecord_ = 1000;
    gen->occurDvsyncReferenceTime_ = 0;
    impl::VSyncGenerator::Listener listener;
    listener.phase_ = 0;
    listener.callback_ = new VSyncGeneratorTestCallback();
    listener.lastTime_ = 0;

    std::vector<impl::VSyncGenerator::Listener> ret;
    int64_t t = gen->CollectDVSyncListener(listener, 0, ret);
    ASSERT_EQ(ret.size(), 1u);
    ASSERT_NE(t, INT64_MAX);
}

HWTEST_F(VSyncGeneratorTest, GetListenerTimeoutedLTPO_CollectsDueListener, Function | MediumTest| Level0)
{
    sptr<impl::VSyncGenerator> gen = new impl::VSyncGenerator(true);
    {
        std::unique_lock<std::mutex> locker(gen->mutex_);
        gen->vsyncThreadRunning_ = false;
    }
    if (gen->ffrtThread_ != nullptr && gen->ffrtThread_->joinable()) {
        gen->con_.notify_all();
        gen->ffrtThread_->join();
    }

    gen->wakeupDelay_ = 0;
    gen->phaseRecord_ = 0;
    gen->periodRecord_ = 16000000; // 16ms
    gen->dvsyncPeriodRecord_ = 0;
    gen->dvsyncListener_ = { 0, nullptr, 0 };
    gen->listeners_.clear();
    impl::VSyncGenerator::Listener listener;
    listener.phase_ = 0;
    listener.callback_ = new VSyncGeneratorTestCallback();
    listener.lastTime_ = 0;
    listener.isRS_ = true;
    gen->listeners_.push_back(listener);

    auto due = gen->GetListenerTimeoutedLTPO(gen->periodRecord_, 0);
    ASSERT_EQ(due.size(), 1u);
    ASSERT_EQ(gen->dvsyncListener_.lastTime_, 0);

    gen->listeners_.clear();
}

HWTEST_F(VSyncGeneratorTest, GetListenerTimeouted_DueAndNotDue, Function | MediumTest| Level0)
{
    sptr<impl::VSyncGenerator> gen = new impl::VSyncGenerator(true);
    {
        std::unique_lock<std::mutex> locker(gen->mutex_);
        gen->vsyncThreadRunning_ = false;
    }
    if (gen->ffrtThread_ != nullptr && gen->ffrtThread_->joinable()) {
        gen->con_.notify_all();
        gen->ffrtThread_->join();
    }

    gen->wakeupDelay_ = 0;
    gen->phaseRecord_ = 0;
    gen->periodRecord_ = 16000000; // 16ms
    gen->listeners_.clear();
    impl::VSyncGenerator::Listener listener;
    listener.phase_ = 0;
    listener.callback_ = new VSyncGeneratorTestCallback();
    listener.lastTime_ = 0;
    listener.isRS_ = true;
    gen->listeners_.push_back(listener);

    // Just before the next vsync (16ms - 100ns) the listener is due.
    int64_t now = gen->periodRecord_ - 100;
    auto due = gen->GetListenerTimeouted(now, now, 0);
    ASSERT_EQ(due.size(), 1u);

    // One full period earlier the next vsync is still ~16ms away, so it is not due.
    gen->listeners_[0].lastTime_ = 0;
    auto notDue = gen->GetListenerTimeouted(0, 0, 0);
    ASSERT_EQ(notDue.size(), 0u);

    gen->listeners_.clear();
}
} // namespace
} // namespace Rosen
} // namespace OHOS