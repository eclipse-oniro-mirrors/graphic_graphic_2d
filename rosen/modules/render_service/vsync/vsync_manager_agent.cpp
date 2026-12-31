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

#include "vsync_manager_agent.h"
#include "vsync_manager.h"
#include "common/rs_common_def.h"

namespace OHOS {
namespace Rosen {
RSVsyncManagerAgent::RSVsyncManagerAgent(sptr<VSyncGenerator> vsyncGenerator,
    sptr<VSyncDistributor> rsVsyncDistributor, sptr<VSyncDistributor> appVSyncDistributor)
    : vsyncGenerator_(vsyncGenerator), rsVsyncDistributor_(rsVsyncDistributor),
    appVSyncDistributor_(appVSyncDistributor) {}

RSVsyncManagerAgent::~RSVsyncManagerAgent()
{
    Uninitialize();
}

void RSVsyncManagerAgent::Initialize(const sptr<RSVsyncManager>& manager)
{
    manager_ = manager;
}

void RSVsyncManagerAgent::Uninitialize()
{
    manager_ = nullptr;
}

// AppDistributor connection management (direct)
sptr<VSyncConnection> RSVsyncManagerAgent::CreateAppVsyncConnection(std::string name,
    const sptr<VSyncIConnectionToken>& token, uint64_t id, uint64_t windowNodeId)
{
    sptr<VSyncConnection> conn = new VSyncConnection(appVSyncDistributor_, name, token->AsObject(), id, windowNodeId);
    return conn;
}

sptr<VSyncConnection> RSVsyncManagerAgent::CreateAppVsyncConnection(std::string name,
    const sptr<VSyncIConnectionToken>& token, const VSyncConnParam& param)
{
    return CreateAppVsyncConnection(name, token, param.id, param.windowNodeId);
}

VsyncError RSVsyncManagerAgent::AddAppVsyncConnection(const sptr<VSyncConnection>& connection, uint64_t windowNodeId)
{
    if (appVSyncDistributor_ != nullptr) {
        auto ret = appVSyncDistributor_->AddConnection(connection, windowNodeId);
        return ret;
    }
    return VSYNC_ERROR_API_FAILED;
}

VsyncError RSVsyncManagerAgent::AddAppVsyncConnection(const sptr<VSyncConnection>& connection,
    const VSyncConnParam& param)
{
    return AddAppVsyncConnection(connection, param.windowNodeId);
}

VsyncError RSVsyncManagerAgent::MigrateAppVsyncConnection(const sptr<VSyncConnection>& connection,
    ScreenId targetScreenId)
{
    (void)connection;
    (void)targetScreenId;
    return VSYNC_ERROR_NOT_SUPPORT;
}

// Controller
VsyncError RSVsyncManagerAgent::SetPhaseOffset(
    int64_t appPhaseOffset, int64_t phaseOffset, ScreenId screenId)
{
    (void)screenId;
    auto manager = manager_.promote();
    if (manager == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    auto appController = manager->GetVsyncAppController();
    auto rsController = manager->GetVsyncRSController();
    if (appController != nullptr) {
        appController->SetPhaseOffset(appPhaseOffset);
    }
    if (rsController != nullptr) {
        rsController->SetPhaseOffset(phaseOffset);
    }
    return VSYNC_ERROR_OK;
}

// Generator
sptr<VSyncGenerator> RSVsyncManagerAgent::GetVsyncGenerator(ScreenId screenId)
{
    (void)screenId;
    return vsyncGenerator_;
}

void RSVsyncManagerAgent::PrintGeneratorStatus(ScreenId screenId)
{
    (void)screenId;
    if (vsyncGenerator_ == nullptr) {
        return;
    }
    vsyncGenerator_->PrintGeneratorStatus();
}

int64_t RSVsyncManagerAgent::GetVSyncPulse(ScreenId screenId)
{
    (void)screenId;
    if (vsyncGenerator_ == nullptr) {
        return 0;
    }
    return vsyncGenerator_->GetVSyncPulse();
}

VsyncError RSVsyncManagerAgent::ChangeGeneratorRefreshRateModel(
    const std::vector<ListenerData>& listenerData,
    uint32_t generatorRefreshRate,
    int64_t& rsVsyncCount,
    int64_t expectNextVsyncTime,
    ScreenId screenId)
{
    (void)screenId;
    auto manager = manager_.promote();
    if (vsyncGenerator_ == nullptr || manager == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    auto appController = manager->GetVsyncAppController();
    auto rsController = manager->GetVsyncRSController();

    std::vector<VSyncGenerator::ListenerRefreshRateData> listenerRates;
    VSyncGenerator::ListenerPhaseOffsetData phaseData;
    for (const auto& data : listenerData) {
        if (!data.refreshRates.empty()) {
            listenerRates.push_back({
                .cb = data.isApp ? appController : rsController,
                .refreshRates = data.refreshRates
            });
        }
        if (data.isApp && data.isNeedUpdateAppOffset) {
            phaseData.cb = appController;
            phaseData.phaseByPulseNum = data.phaseByPulseNum;
        }
    }

    return vsyncGenerator_->ChangeGeneratorRefreshRateModel(
        listenerRates, phaseData, generatorRefreshRate, rsVsyncCount, expectNextVsyncTime);
}

bool RSVsyncManagerAgent::IsNeedAdaptiveAfterUpdateMode(ScreenId screenId)
{
    (void)screenId;
    if (vsyncGenerator_ == nullptr) {
        return false;
    }
    return vsyncGenerator_->IsNeedAdaptiveAfterUpdateMode();
}

VsyncError RSVsyncManagerAgent::SetVSyncMode(VSyncMode vsyncMode, ScreenId screenId)
{
    (void)screenId;
    if (vsyncGenerator_ == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    return vsyncGenerator_->SetVSyncMode(vsyncMode);
}

VsyncError RSVsyncManagerAgent::SetVSyncMaxRefreshRate(uint32_t refreshRate, ScreenId screenId)
{
    (void)screenId;
    if (vsyncGenerator_ == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    return vsyncGenerator_->SetVSyncMaxRefreshRate(refreshRate);
}

VsyncError RSVsyncManagerAgent::SetVSyncMaxTE(uint32_t maxTE, ScreenId screenId)
{
    (void)screenId;
    if (vsyncGenerator_ == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    return vsyncGenerator_->SetVSyncMaxTE(maxTE);
}

VsyncError RSVsyncManagerAgent::SetVSyncMaxTE144(uint32_t maxTE144, ScreenId screenId)
{
    (void)screenId;
    if (vsyncGenerator_ == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    return vsyncGenerator_->SetVSyncMaxTE144(maxTE144);
}

VsyncError RSVsyncManagerAgent::SetVSyncPhaseByPulseNum(int32_t phaseByPulseNum, ScreenId screenId)
{
    (void)screenId;
    if (vsyncGenerator_ == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    return vsyncGenerator_->SetVSyncPhaseByPulseNum(phaseByPulseNum);
}

uint32_t RSVsyncManagerAgent::GetVSyncMaxRefreshRate(ScreenId screenId)
{
    (void)screenId;
    if (vsyncGenerator_ == nullptr) {
        return 0;
    }
    return vsyncGenerator_->GetVSyncMaxRefreshRate();
}

int64_t RSVsyncManagerAgent::SetCurrentRefreshRate(
    uint32_t currRefreshRate, uint32_t lastRefreshRate, ScreenId screenId)
{
    (void)screenId;
    if (vsyncGenerator_ == nullptr) {
        return 0;
    }
    return vsyncGenerator_->SetCurrentRefreshRate(currRefreshRate, lastRefreshRate);
}

bool RSVsyncManagerAgent::DVSyncRateChanged(
    uint32_t currRefreshRate, bool& frameRateChanged, bool needChangeDssRefreshRate, ScreenId screenId)
{
    (void)screenId;
    if (vsyncGenerator_ == nullptr) {
        return false;
    }
    return vsyncGenerator_->DVSyncRateChanged(currRefreshRate, frameRateChanged, needChangeDssRefreshRate);
}

int64_t RSVsyncManagerAgent::GetVSyncOffset(ScreenId screenId)
{
    (void)screenId;
    if (vsyncGenerator_ == nullptr) {
        return 0;
    }
    return vsyncGenerator_->GetVSyncOffset();
}

// Distributor — RS Distributor — Non-DVSync
void RSVsyncManagerAgent::PrintConnectionsStatus(ScreenId screenId)
{
    (void)screenId;
    if (rsVsyncDistributor_ == nullptr) {
        return;
    }
    rsVsyncDistributor_->PrintConnectionsStatus();
}

bool RSVsyncManagerAgent::IsVsyncRSDistributorExist(ScreenId screenId)
{
    (void)screenId;
    return rsVsyncDistributor_ != nullptr;
}

uint64_t RSVsyncManagerAgent::CheckVsyncReceivedAndGetRelTs(uint64_t timestamp, ScreenId screenId)
{
    (void)screenId;
    if (rsVsyncDistributor_ == nullptr) {
        return timestamp;
    }
    return rsVsyncDistributor_->CheckVsyncReceivedAndGetRelTs(timestamp);
}

void RSVsyncManagerAgent::VsyncRSDistributorHandleTouchEvent(int32_t touchStatus, int32_t touchCnt,
    ScreenId screenId)
{
    (void)screenId;
    if (rsVsyncDistributor_ == nullptr) {
        return;
    }
    rsVsyncDistributor_->HandleTouchEvent(touchStatus, touchCnt);
}

void RSVsyncManagerAgent::SetThermalFrameRateLimit(uint32_t frameRate, ScreenId screenId)
{
    (void)screenId;
    if (rsVsyncDistributor_ != nullptr) {
        rsVsyncDistributor_->SetThermalFrameRateLimit(frameRate);
    }
    if (appVSyncDistributor_ != nullptr) {
        appVSyncDistributor_->SetThermalFrameRateLimit(frameRate);
    }
}

uint32_t RSVsyncManagerAgent::GetRefreshRate(ScreenId screenId)
{
    (void)screenId;
    if (rsVsyncDistributor_ == nullptr) {
        return 0;
    }
    return rsVsyncDistributor_->GetRefreshRate();
}

// Distributor — RS Distributor — DVSync-related
void RSVsyncManagerAgent::ForceRsDVsync(const std::string& sceneId, ScreenId screenId)
{
    (void)screenId;
    if (rsVsyncDistributor_ == nullptr) {
        return;
    }
    rsVsyncDistributor_->ForceRsDVsync(sceneId);
}

void RSVsyncManagerAgent::DVSyncUpdate(uint64_t dvsyncTime, uint64_t vsyncTime, ScreenId screenId)
{
    (void)screenId;
    if (rsVsyncDistributor_ == nullptr) {
        return;
    }
    rsVsyncDistributor_->DVSyncUpdate(dvsyncTime, vsyncTime);
}

void RSVsyncManagerAgent::SetTaskEndWithTime(uint64_t time, ScreenId screenId)
{
    (void)screenId;
    if (rsVsyncDistributor_ == nullptr) {
        return;
    }
    rsVsyncDistributor_->SetTaskEndWithTime(time);
}

void RSVsyncManagerAgent::NotifyPackageEvent(const std::vector<std::string>& packageList, ScreenId screenId)
{
    (void)screenId;
    if (rsVsyncDistributor_ == nullptr) {
        return;
    }
    rsVsyncDistributor_->NotifyPackageEvent(packageList);
}

void RSVsyncManagerAgent::SetHardwareTaskNum(uint32_t num, ScreenId screenId)
{
    (void)screenId;
    if (rsVsyncDistributor_ == nullptr) {
        return;
    }
    rsVsyncDistributor_->SetHardwareTaskNum(num);
}

uint64_t RSVsyncManagerAgent::GetRealTimeOffsetOfDvsync(int64_t time, int64_t& preTime, ScreenId screenId)
{
    (void)screenId;
    if (rsVsyncDistributor_ == nullptr) {
        return 0;
    }
    return rsVsyncDistributor_->GetRealTimeOffsetOfDvsync(time, preTime);
}

void RSVsyncManagerAgent::SetFrameIsRender(bool isRender, ScreenId screenId)
{
    (void)screenId;
    if (rsVsyncDistributor_ == nullptr) {
        return;
    }
    rsVsyncDistributor_->SetFrameIsRender(isRender);
}

int64_t RSVsyncManagerAgent::GetUiCommandDelayTime(ScreenId screenId)
{
    (void)screenId;
    if (rsVsyncDistributor_ == nullptr) {
        return 0;
    }
    return rsVsyncDistributor_->GetUiCommandDelayTime();
}

void RSVsyncManagerAgent::SetVSyncTimeUpdated(ScreenId screenId)
{
    (void)screenId;
    if (rsVsyncDistributor_ == nullptr) {
        return;
    }
    rsVsyncDistributor_->SetVSyncTimeUpdated();
}

bool RSVsyncManagerAgent::NeedUpdateVSyncTime(int32_t& pid, ScreenId screenId)
{
    (void)screenId;
    if (rsVsyncDistributor_ == nullptr) {
        return false;
    }
    return rsVsyncDistributor_->NeedUpdateVSyncTime(pid);
}

int64_t RSVsyncManagerAgent::GetLastUpdateTime(ScreenId screenId)
{
    (void)screenId;
    if (rsVsyncDistributor_ == nullptr) {
        return 0;
    }
    return rsVsyncDistributor_->GetLastUpdateTime();
}

bool RSVsyncManagerAgent::IsUiDvsyncOn(ScreenId screenId)
{
    (void)screenId;
    if (rsVsyncDistributor_ == nullptr) {
        return false;
    }
    return rsVsyncDistributor_->IsUiDvsyncOn();
}

bool RSVsyncManagerAgent::GetWaitForDvsyncFrame(ScreenId screenId)
{
    (void)screenId;
    return waitForDVSyncFrame_.load();
}

void RSVsyncManagerAgent::SetWaitForDvsyncFrame(bool wait, ScreenId screenId)
{
    (void)screenId;
    waitForDVSyncFrame_.store(wait);
}

bool RSVsyncManagerAgent::DvsyncNeedSkipRsCommitDelay(ScreenId screenId) const
{
    (void)screenId;
    if (rsVsyncDistributor_ == nullptr) {
        return false;
    }
    return rsVsyncDistributor_->DvsyncNeedSkipRsCommitDelay();
}

// Distributor — App Distributor — Non-DVSync
sptr<VSyncDistributor> RSVsyncManagerAgent::GetVsyncAppDistributor(ScreenId screenId)
{
    (void)screenId;
    return appVSyncDistributor_;
}

void RSVsyncManagerAgent::SetBufferInfo(const BufferInfo& bufferInfo, ScreenId screenId)
{
    (void)screenId;
    if (appVSyncDistributor_ == nullptr) {
        return;
    }
    appVSyncDistributor_->SetBufferInfo(bufferInfo);
}

VsyncError RSVsyncManagerAgent::SetQosVSyncAppRateByPidPublic(uint32_t pid, uint32_t rate, bool isSystemAnimateScene,
    ScreenId screenId)
{
    (void)screenId;
    if (appVSyncDistributor_ != nullptr) {
        auto ret = appVSyncDistributor_->SetQosVSyncRateByPidPublic(pid, rate, isSystemAnimateScene);
        return ret;
    }
    return VSYNC_ERROR_API_FAILED;
}

bool RSVsyncManagerAgent::IsVsyncAppDistributorExist(ScreenId screenId)
{
    (void)screenId;
    return appVSyncDistributor_ != nullptr;
}

VsyncError RSVsyncManagerAgent::SetQosVSyncRateByConnId(
    uint64_t connId, int32_t rate, ScreenId screenId)
{
    (void)screenId;
    if (appVSyncDistributor_ == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    return appVSyncDistributor_->SetQosVSyncRateByConnId(connId, rate);
}

std::vector<uint64_t> RSVsyncManagerAgent::GetSurfaceNodeLinkerIds(uint64_t windowNodeId)
{
    if (appVSyncDistributor_ == nullptr) {
        return {};
    }
    return appVSyncDistributor_->GetSurfaceNodeLinkerIds(windowNodeId);
}

std::vector<uint64_t> RSVsyncManagerAgent::GetVsyncNameLinkerIds(
    uint32_t pid, const std::string& name, ScreenId screenId)
{
    (void)screenId;
    if (appVSyncDistributor_ == nullptr) {
        return {};
    }
    return appVSyncDistributor_->GetVsyncNameLinkerIds(pid, name);
}

VsyncError RSVsyncManagerAgent::SetVsyncRateDiscountLTPS(
    uint32_t pid, const std::string& name, uint32_t rateDiscount, ScreenId screenId)
{
    (void)screenId;
    if (appVSyncDistributor_ == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    return appVSyncDistributor_->SetVsyncRateDiscountLTPS(pid, name, rateDiscount);
}

// Sampler
sptr<VSyncSampler> RSVsyncManagerAgent::GetVsyncSampler(ScreenId screenId)
{
    (void)screenId;
    return impl::VSyncSampler::GetInstance();
}

void RSVsyncManagerAgent::SetAdaptive(bool isAdaptive, ScreenId screenId)
{
    (void)screenId;
    auto sampler = impl::VSyncSampler::GetInstance();
    if (sampler != nullptr) {
        sampler->SetAdaptive(isAdaptive);
    }
}

} // namespace Rosen
} // namespace OHOS

