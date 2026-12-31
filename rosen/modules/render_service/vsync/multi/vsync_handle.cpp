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
#include <new>
#include "dvsync.h"
#include "hgm_core.h"
#include "pipeline/rs_uni_render_judgement.h"
#include "vsync_utils.h"

namespace OHOS {
namespace Rosen {

namespace {
constexpr int64_t UNI_RENDER_VSYNC_OFFSET = 5000000; // ns
constexpr int64_t UNI_RENDER_VSYNC_OFFSET_DELAY_MODE = -3300000; // ns
}

RSVsyncHandle::RSVsyncHandle(ScreenId screenId) : screenId_(screenId)
{
}

RSVsyncHandle::~RSVsyncHandle()
{
    // Finish any clear callback before the generator can lose its last owner on its own thread.
    if (vsyncGenerator_ != nullptr) {
        vsyncGenerator_->SetOnClearAllSamples(nullptr);
    }
}

bool RSVsyncHandle::Init(DVSyncFeatureParam param)
{
    vsyncGenerator_ = new (std::nothrow) impl::VSyncGenerator(screenId_);
    if (vsyncGenerator_ == nullptr) {
        return false;
    }

    int64_t offset = 0;
    bool isLtpoEnabled = false;
    const bool isHgmManaged = RSVsyncUtils::IsHgmManagedScreen(screenId_);
    if (isHgmManaged) {
        auto& hgmCore = HgmCore::Instance();
        isLtpoEnabled = hgmCore.GetLtpoEnabled();
        if (!isLtpoEnabled &&
            RSUniRenderJudgement::GetUniRenderEnabledType() == UniRenderEnabledType::UNI_RENDER_ENABLED_FOR_ALL) {
            offset = hgmCore.IsDelayMode() ? UNI_RENDER_VSYNC_OFFSET_DELAY_MODE : UNI_RENDER_VSYNC_OFFSET;
        }
    }
    rsVSyncController_ = sptr<VSyncController>::MakeSptr(vsyncGenerator_, offset);
    appVSyncController_ = sptr<VSyncController>::MakeSptr(vsyncGenerator_, offset);
    if (isLtpoEnabled) {
        vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    }

    vsyncSampler_ = new (std::nothrow) impl::VSyncSampler(vsyncGenerator_);
    if (vsyncSampler_ == nullptr) {
        return false;
    }
    vsyncGenerator_->SetOnClearAllSamples(vsyncSampler_->CreateClearAllSamplesCallback());
    sptr<IDVSync> dvsync = sptr<DVSync>::MakeSptr(param);
    rsVSyncDistributor_ = sptr<VSyncDistributor>::MakeSptr(rsVSyncController_, "rs", screenId_, dvsync);
    appVSyncDistributor_ = sptr<VSyncDistributor>::MakeSptr(appVSyncController_, "app", screenId_, dvsync);
    rsVSyncDistributor_->InitDVSync();
    appVSyncDistributor_->InitDVSync();
    vsyncGenerator_->SetRSDistributor(rsVSyncDistributor_);
    vsyncGenerator_->SetAppDistributor(appVSyncDistributor_);
    vsyncGenerator_->SetDVSync(dvsync);
    if (isHgmManaged) {
        InitVsyncGeneratorFromHgm();
    }

    return true;
}

void RSVsyncHandle::Destroy()
{
    if (vsyncSampler_ != nullptr) {
        vsyncSampler_->RegSetScreenVsyncEnabledCallback(nullptr);
    }
}

ScreenId RSVsyncHandle::GetScreenId() const
{
    return screenId_;
}

void RSVsyncHandle::SetBufferInfo(const BufferInfo& bufferInfo)
{
    if (appVSyncDistributor_ == nullptr) {
        return;
    }
    appVSyncDistributor_->SetBufferInfo(bufferInfo);
}

VsyncError RSVsyncHandle::SetQosVSyncAppRateByPidPublic(
    uint32_t pid, uint32_t rate, bool isSystemAnimateScene)
{
    if (appVSyncDistributor_ == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    return appVSyncDistributor_->SetQosVSyncRateByPidPublic(pid, rate, isSystemAnimateScene);
}

bool RSVsyncHandle::IsVsyncAppDistributorExist()
{
    return appVSyncDistributor_ != nullptr;
}

void RSVsyncHandle::ForceRsDVsync(const std::string& sceneId)
{
    if (rsVSyncDistributor_ == nullptr) {
        return;
    }
    rsVSyncDistributor_->ForceRsDVsync(sceneId);
}

void RSVsyncHandle::DVSyncUpdate(uint64_t dvsyncTime, uint64_t vsyncTime)
{
    if (rsVSyncDistributor_ == nullptr) {
        return;
    }
    rsVSyncDistributor_->DVSyncUpdate(dvsyncTime, vsyncTime);
}

void RSVsyncHandle::SetTaskEndWithTime(uint64_t time)
{
    if (rsVSyncDistributor_ == nullptr) {
        return;
    }
    rsVSyncDistributor_->SetTaskEndWithTime(time);
}

void RSVsyncHandle::NotifyPackageEvent(const std::vector<std::string>& packageList)
{
    if (rsVSyncDistributor_ == nullptr) {
        return;
    }
    rsVSyncDistributor_->NotifyPackageEvent(packageList);
}

void RSVsyncHandle::SetHardwareTaskNum(uint32_t num)
{
    if (rsVSyncDistributor_ == nullptr) {
        return;
    }
    rsVSyncDistributor_->SetHardwareTaskNum(num);
}

uint64_t RSVsyncHandle::GetRealTimeOffsetOfDvsync(int64_t time, int64_t& preTime)
{
    if (rsVSyncDistributor_ == nullptr) {
        return 0;
    }
    return rsVSyncDistributor_->GetRealTimeOffsetOfDvsync(time, preTime);
}

uint64_t RSVsyncHandle::CheckVsyncReceivedAndGetRelTs(uint64_t timestamp)
{
    if (rsVSyncDistributor_ == nullptr) {
        return timestamp;
    }
    return rsVSyncDistributor_->CheckVsyncReceivedAndGetRelTs(timestamp);
}

void RSVsyncHandle::PrintConnectionsStatus()
{
    if (rsVSyncDistributor_ == nullptr) {
        return;
    }
    rsVSyncDistributor_->PrintConnectionsStatus();
}

void RSVsyncHandle::SetFrameIsRender(bool isRender)
{
    if (rsVSyncDistributor_ == nullptr) {
        return;
    }
    rsVSyncDistributor_->SetFrameIsRender(isRender);
}

int64_t RSVsyncHandle::GetUiCommandDelayTime()
{
    if (rsVSyncDistributor_ == nullptr) {
        return 0;
    }
    return rsVSyncDistributor_->GetUiCommandDelayTime();
}

void RSVsyncHandle::SetVSyncTimeUpdated()
{
    if (rsVSyncDistributor_ == nullptr) {
        return;
    }
    rsVSyncDistributor_->SetVSyncTimeUpdated();
}

bool RSVsyncHandle::NeedUpdateVSyncTime(int32_t& pid)
{
    if (rsVSyncDistributor_ == nullptr) {
        return false;
    }
    return rsVSyncDistributor_->NeedUpdateVSyncTime(pid);
}

int64_t RSVsyncHandle::GetLastUpdateTime()
{
    if (rsVSyncDistributor_ == nullptr) {
        return 0;
    }
    return rsVSyncDistributor_->GetLastUpdateTime();
}

bool RSVsyncHandle::IsUiDvsyncOn()
{
    if (rsVSyncDistributor_ == nullptr) {
        return false;
    }
    return rsVSyncDistributor_->IsUiDvsyncOn();
}

bool RSVsyncHandle::GetWaitForDvsyncFrame()
{
    return waitForDVSyncFrame_.load();
}

void RSVsyncHandle::SetWaitForDvsyncFrame(bool wait)
{
    waitForDVSyncFrame_.store(wait);
}

void RSVsyncHandle::VsyncRSDistributorHandleTouchEvent(int32_t touchStatus, int32_t touchCnt)
{
    if (rsVSyncDistributor_ == nullptr) {
        return;
    }
    rsVSyncDistributor_->HandleTouchEvent(touchStatus, touchCnt);
}

bool RSVsyncHandle::IsVsyncRSDistributorExist()
{
    return rsVSyncDistributor_ != nullptr;
}

bool RSVsyncHandle::DvsyncNeedSkipRsCommitDelay() const
{
    if (rsVSyncDistributor_ == nullptr) {
        return false;
    }
    return rsVSyncDistributor_->DvsyncNeedSkipRsCommitDelay();
}

void RSVsyncHandle::SetThermalFrameRateLimit(uint32_t frameRate)
{
    if (rsVSyncDistributor_ != nullptr) {
        rsVSyncDistributor_->SetThermalFrameRateLimit(frameRate);
    }
    if (appVSyncDistributor_ != nullptr) {
        appVSyncDistributor_->SetThermalFrameRateLimit(frameRate);
    }
}

uint32_t RSVsyncHandle::GetRefreshRate()
{
    if (rsVSyncDistributor_ == nullptr) {
        return 0;
    }
    return rsVSyncDistributor_->GetRefreshRate();
}

// Generator
void RSVsyncHandle::PrintGeneratorStatus()
{
    if (vsyncGenerator_ == nullptr) {
        return;
    }
    vsyncGenerator_->PrintGeneratorStatus();
}

sptr<VSyncGenerator> RSVsyncHandle::GetVsyncGenerator() const
{
    return vsyncGenerator_;
}

sptr<VSyncSampler> RSVsyncHandle::GetVsyncSampler() const
{
    return vsyncSampler_;
}

sptr<VSyncController> RSVsyncHandle::GetVsyncRSController() const
{
    return rsVSyncController_;
}

sptr<VSyncController> RSVsyncHandle::GetVsyncAppController() const
{
    return appVSyncController_;
}

sptr<VSyncDistributor> RSVsyncHandle::GetVsyncRSDistributor() const
{
    return rsVSyncDistributor_;
}

sptr<VSyncDistributor> RSVsyncHandle::GetVsyncAppDistributor() const
{
    return appVSyncDistributor_;
}

// Controller
VsyncError RSVsyncHandle::SetPhaseOffset(int64_t appPhaseOffset, int64_t phaseOffset)
{
    if (appVSyncController_ != nullptr) {
        appVSyncController_->SetPhaseOffset(appPhaseOffset);
    }
    if (rsVSyncController_ != nullptr) {
        rsVSyncController_->SetPhaseOffset(phaseOffset);
    }
    return VSYNC_ERROR_OK;
}

// Generator
int64_t RSVsyncHandle::GetVSyncPulse()
{
    if (vsyncGenerator_ == nullptr) {
        return 0;
    }
    return vsyncGenerator_->GetVSyncPulse();
}

VsyncError RSVsyncHandle::ChangeGeneratorRefreshRateModel(
    const std::vector<ListenerData>& listenerData,
    uint32_t generatorRefreshRate,
    int64_t& rsVsyncCount,
    int64_t expectNextVsyncTime)
{
    if (vsyncGenerator_ == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }

    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRates;
    VSyncGenerator::ListenerPhaseOffsetData phaseData;
    for (const auto& data : listenerData) {
        if (!data.refreshRates.empty()) {
            listenerRates.push_back({
                .cb = data.isApp ? appVSyncController_ : rsVSyncController_,
                .refreshRates = data.refreshRates
            });
        }
        if (data.isApp && data.isNeedUpdateAppOffset) {
            phaseData.cb = appVSyncController_;
            phaseData.phaseByPulseNum = data.phaseByPulseNum;
        }
    }

    return vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRates, phaseData, generatorRefreshRate, rsVsyncCount, expectNextVsyncTime);
}

bool RSVsyncHandle::IsNeedAdaptiveAfterUpdateMode()
{
    if (vsyncGenerator_ == nullptr) {
        return false;
    }
    return vsyncGenerator_->IsNeedAdaptiveAfterUpdateMode();
}

VsyncError RSVsyncHandle::SetVSyncMode(VSyncMode vsyncMode)
{
    if (vsyncGenerator_ == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    return vsyncGenerator_->SetVSyncMode(vsyncMode);
}

VsyncError RSVsyncHandle::SetVSyncMaxRefreshRate(uint32_t refreshRate)
{
    if (vsyncGenerator_ == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    return vsyncGenerator_->SetVSyncMaxRefreshRate(refreshRate);
}

VsyncError RSVsyncHandle::SetVSyncMaxTE(uint32_t maxTE)
{
    if (vsyncGenerator_ == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    return vsyncGenerator_->SetVSyncMaxTE(maxTE);
}

VsyncError RSVsyncHandle::SetVSyncMaxTE144(uint32_t maxTE144)
{
    if (vsyncGenerator_ == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    return vsyncGenerator_->SetVSyncMaxTE144(maxTE144);
}

VsyncError RSVsyncHandle::SetVSyncPhaseByPulseNum(int32_t phaseByPulseNum)
{
    if (vsyncGenerator_ == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    return vsyncGenerator_->SetVSyncPhaseByPulseNum(phaseByPulseNum);
}

uint32_t RSVsyncHandle::GetVSyncMaxRefreshRate()
{
    if (vsyncGenerator_ == nullptr) {
        return 0;
    }
    return vsyncGenerator_->GetVSyncMaxRefreshRate();
}

int64_t RSVsyncHandle::SetCurrentRefreshRate(uint32_t currRefreshRate, uint32_t lastRefreshRate)
{
    if (vsyncGenerator_ == nullptr) {
        return 0;
    }
    return vsyncGenerator_->SetCurrentRefreshRate(currRefreshRate, lastRefreshRate);
}

bool RSVsyncHandle::DVSyncRateChanged(uint32_t currRefreshRate, bool& frameRateChanged,
    bool needChangeDssRefreshRate)
{
    if (vsyncGenerator_ == nullptr) {
        return false;
    }
    return vsyncGenerator_->DVSyncRateChanged(currRefreshRate, frameRateChanged, needChangeDssRefreshRate);
}

int64_t RSVsyncHandle::GetVSyncOffset()
{
    if (vsyncGenerator_ == nullptr) {
        return 0;
    }
    return vsyncGenerator_->GetVSyncOffset();
}

// App Distributor
VsyncError RSVsyncHandle::SetQosVSyncRateByConnId(uint64_t connId, int32_t rate)
{
    if (appVSyncDistributor_ == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    return appVSyncDistributor_->SetQosVSyncRateByConnId(connId, rate);
}

std::vector<uint64_t> RSVsyncHandle::GetVsyncNameLinkerIds(uint32_t pid, const std::string& name)
{
    if (appVSyncDistributor_ == nullptr) {
        return {};
    }
    return appVSyncDistributor_->GetVsyncNameLinkerIds(pid, name);
}

VsyncError RSVsyncHandle::SetVsyncRateDiscountLTPS(uint32_t pid, const std::string& name,
    uint32_t rateDiscount)
{
    if (appVSyncDistributor_ == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    return appVSyncDistributor_->SetVsyncRateDiscountLTPS(pid, name, rateDiscount);
}

// Sampler
void RSVsyncHandle::SetAdaptive(bool isAdaptive)
{
    if (vsyncSampler_ == nullptr) {
        return;
    }
    vsyncSampler_->SetAdaptive(isAdaptive);
}

void RSVsyncHandle::InitVsyncGeneratorFromHgm()
{
    auto& hgmCore = HgmCore::Instance();
    uint32_t maxTE = hgmCore.GetSupportedMaxTE();
    if (maxTE != 0) {
        vsyncGenerator_->SetVSyncMaxRefreshRate(maxTE);
        vsyncGenerator_->SetVSyncMaxTE(maxTE);
    }
    uint32_t maxTE144 = hgmCore.GetSupportedMaxTE144();
    if (maxTE144 != 0) {
        vsyncGenerator_->SetVSyncMaxTE144(maxTE144);
    }
    vsyncGenerator_->SetVSyncPhaseByPulseNum(hgmCore.GetPipelineOffsetPulseNum());
}

} // namespace Rosen
} // namespace OHOS
