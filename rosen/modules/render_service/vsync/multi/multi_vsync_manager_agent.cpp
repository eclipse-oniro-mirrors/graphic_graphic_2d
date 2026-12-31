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

#include "multi_vsync_manager_agent.h"
#include "multi_vsync_manager.h"
#include "vsync_iconnection_token.h"
#include "common/rs_common_def.h"
#include "screen_manager/screen_types.h"

namespace OHOS {
namespace Rosen {

void RSMultiVsyncManagerAgent::Initialize(const sptr<RSMultiVsyncManager>& manager)
{
    manager_ = manager;
}

void RSMultiVsyncManagerAgent::Uninitialize()
{
    manager_ = nullptr;
}

sptr<IVSyncHandle> RSMultiVsyncManagerAgent::DoGetHandle(ScreenId screenId) const
{
    VsyncError error;
    return DoGetHandle(screenId, error);
}

sptr<IVSyncHandle> RSMultiVsyncManagerAgent::DoGetHandle(ScreenId screenId, VsyncError& error) const
{
    auto manager = manager_.promote();
    if (manager == nullptr) {
        error = VSYNC_ERROR_API_FAILED;
        return nullptr;
    }
    auto handle = manager->FindHandle(screenId);
    error = handle != nullptr ? VSYNC_ERROR_OK : VSYNC_ERROR_INVALID_ARGUMENTS;
    return handle;
}

sptr<VSyncConnection> RSMultiVsyncManagerAgent::CreateAppVsyncConnection(std::string name,
    const sptr<VSyncIConnectionToken>& token, uint64_t id, uint64_t windowNodeId)
{
    auto manager = manager_.promote();
    if (manager == nullptr) {
        return nullptr;
    }
    auto distributor = manager->GetVsyncAppDistributor();
    if (distributor == nullptr) {
        return nullptr;
    }
    return sptr<VSyncConnection>::MakeSptr(distributor, name, token->AsObject(), id, windowNodeId);
}

sptr<VSyncConnection> RSMultiVsyncManagerAgent::CreateAppVsyncConnection(std::string name,
    const sptr<VSyncIConnectionToken>& token, const VSyncConnParam& param)
{
    auto distributor = GetVsyncAppDistributor(param.screenId);
    if (distributor == nullptr) {
        return nullptr;
    }
    auto bindType = (param.screenId == INVALID_SCREEN_ID)
        ? ConnectionBindType::MAIN_SCREEN
        : ConnectionBindType::FIXED_SCREEN;
    auto conn = sptr<VSyncConnection>::MakeSptr(distributor, name, token->AsObject(), param.id, param.windowNodeId);
    conn->SetConnectionBindType(bindType);
    return conn;
}

VsyncError RSMultiVsyncManagerAgent::AddAppVsyncConnection(
    const sptr<VSyncConnection>& connection, uint64_t windowNodeId)
{
    auto manager = manager_.promote();
    if (manager == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    VSyncConnParam param;
    param.screenId = INVALID_SCREEN_ID;
    param.windowNodeId = windowNodeId;
    return manager->AddAppVsyncConnection(connection, param);
}

VsyncError RSMultiVsyncManagerAgent::AddAppVsyncConnection(
    const sptr<VSyncConnection>& connection, const VSyncConnParam& param)
{
    auto manager = manager_.promote();
    if (manager == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    return manager->AddAppVsyncConnection(connection, param);
}

sptr<VSyncDistributor> RSMultiVsyncManagerAgent::GetVsyncAppDistributor(ScreenId screenId)
{
    auto manager = manager_.promote();
    if (manager == nullptr) {
        return nullptr;
    }
    return manager->FindVsyncAppDistributor(screenId);
}

VsyncError RSMultiVsyncManagerAgent::MigrateAppVsyncConnection(const sptr<VSyncConnection>& connection,
    ScreenId targetScreenId)
{
    auto manager = manager_.promote();
    if (manager == nullptr) {
        return VSYNC_ERROR_API_FAILED;
    }
    return manager->MigrateAppVsyncConnection(connection, targetScreenId);
}

void RSMultiVsyncManagerAgent::SetBufferInfo(const BufferInfo& bufferInfo, ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        handle->SetBufferInfo(bufferInfo);
    }
}

VsyncError RSMultiVsyncManagerAgent::SetQosVSyncAppRateByPidPublic(
    uint32_t pid, uint32_t rate, bool isSystemAnimateScene, ScreenId screenId)
{
    VsyncError error;
    if (auto handle = DoGetHandle(screenId, error); handle != nullptr) {
        return handle->SetQosVSyncAppRateByPidPublic(pid, rate, isSystemAnimateScene);
    }
    return error;
}

bool RSMultiVsyncManagerAgent::IsVsyncAppDistributorExist(ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        return handle->IsVsyncAppDistributorExist();
    }
    return false;
}

std::vector<uint64_t> RSMultiVsyncManagerAgent::GetSurfaceNodeLinkerIds(uint64_t windowNodeId)
{
    auto manager = manager_.promote();
    if (manager == nullptr) {
        return {};
    }

    std::vector<uint64_t> allLinkerIds;
    for (ScreenId screenId : manager->GetAllScreenIds()) {
        auto appDistributor = manager->FindVsyncAppDistributor(screenId);
        if (appDistributor == nullptr) {
            continue;
        }
        auto linkerIds = appDistributor->GetSurfaceNodeLinkerIds(windowNodeId);
        allLinkerIds.insert(allLinkerIds.end(), linkerIds.begin(), linkerIds.end());
    }
    return allLinkerIds;
}

void RSMultiVsyncManagerAgent::ForceRsDVsync(const std::string& sceneId, ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        handle->ForceRsDVsync(sceneId);
    }
}

void RSMultiVsyncManagerAgent::DVSyncUpdate(uint64_t dvsyncTime, uint64_t vsyncTime, ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        handle->DVSyncUpdate(dvsyncTime, vsyncTime);
    }
}

void RSMultiVsyncManagerAgent::SetTaskEndWithTime(uint64_t time, ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        handle->SetTaskEndWithTime(time);
    }
}

void RSMultiVsyncManagerAgent::NotifyPackageEvent(const std::vector<std::string>& packageList, ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        handle->NotifyPackageEvent(packageList);
    }
}

void RSMultiVsyncManagerAgent::SetHardwareTaskNum(uint32_t num, ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        handle->SetHardwareTaskNum(num);
    }
}

uint64_t RSMultiVsyncManagerAgent::GetRealTimeOffsetOfDvsync(int64_t time, int64_t& preTime, ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        return handle->GetRealTimeOffsetOfDvsync(time, preTime);
    }
    return 0;
}

uint64_t RSMultiVsyncManagerAgent::CheckVsyncReceivedAndGetRelTs(uint64_t timestamp, ScreenId screenId)
{
    VsyncError error;
    if (auto handle = DoGetHandle(screenId, error); handle != nullptr) {
        return handle->CheckVsyncReceivedAndGetRelTs(timestamp);
    }
    return error == VSYNC_ERROR_INVALID_ARGUMENTS ? 0 : timestamp;
}

void RSMultiVsyncManagerAgent::PrintConnectionsStatus(ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        handle->PrintConnectionsStatus();
    }
}

void RSMultiVsyncManagerAgent::SetFrameIsRender(bool isRender, ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        handle->SetFrameIsRender(isRender);
    }
}

int64_t RSMultiVsyncManagerAgent::GetUiCommandDelayTime(ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        return handle->GetUiCommandDelayTime();
    }
    return 0;
}

void RSMultiVsyncManagerAgent::SetVSyncTimeUpdated(ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        handle->SetVSyncTimeUpdated();
    }
}

bool RSMultiVsyncManagerAgent::NeedUpdateVSyncTime(int32_t& pid, ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        return handle->NeedUpdateVSyncTime(pid);
    }
    return false;
}

int64_t RSMultiVsyncManagerAgent::GetLastUpdateTime(ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        return handle->GetLastUpdateTime();
    }
    return 0;
}

bool RSMultiVsyncManagerAgent::IsUiDvsyncOn(ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        return handle->IsUiDvsyncOn();
    }
    return false;
}

bool RSMultiVsyncManagerAgent::GetWaitForDvsyncFrame(ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        return handle->GetWaitForDvsyncFrame();
    }
    return false;
}

void RSMultiVsyncManagerAgent::SetWaitForDvsyncFrame(bool wait, ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        handle->SetWaitForDvsyncFrame(wait);
    }
}

void RSMultiVsyncManagerAgent::VsyncRSDistributorHandleTouchEvent(int32_t touchStatus, int32_t touchCnt,
    ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        handle->VsyncRSDistributorHandleTouchEvent(touchStatus, touchCnt);
    }
}

bool RSMultiVsyncManagerAgent::IsVsyncRSDistributorExist(ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        return handle->IsVsyncRSDistributorExist();
    }
    return false;
}

bool RSMultiVsyncManagerAgent::DvsyncNeedSkipRsCommitDelay(ScreenId screenId) const
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        return handle->DvsyncNeedSkipRsCommitDelay();
    }
    return false;
}

void RSMultiVsyncManagerAgent::SetThermalFrameRateLimit(uint32_t frameRate, ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        handle->SetThermalFrameRateLimit(frameRate);
    }
}

uint32_t RSMultiVsyncManagerAgent::GetRefreshRate(ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        return handle->GetRefreshRate();
    }
    return 0;
}

sptr<VSyncGenerator> RSMultiVsyncManagerAgent::GetVsyncGenerator(ScreenId screenId)
{
    auto manager = manager_.promote();
    if (manager == nullptr) {
        return nullptr;
    }
    return manager->GetVsyncGenerator(screenId);
}

void RSMultiVsyncManagerAgent::PrintGeneratorStatus(ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        handle->PrintGeneratorStatus();
    }
}

sptr<VSyncSampler> RSMultiVsyncManagerAgent::GetVsyncSampler(ScreenId screenId)
{
    auto manager = manager_.promote();
    return manager != nullptr ? manager->GetVsyncSampler(screenId) : nullptr;
}

void RSMultiVsyncManagerAgent::SetAdaptive(bool isAdaptive, ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        handle->SetAdaptive(isAdaptive);
    }
}

// Controller
VsyncError RSMultiVsyncManagerAgent::SetPhaseOffset(
    int64_t appPhaseOffset, int64_t phaseOffset, ScreenId screenId)
{
    VsyncError error;
    if (auto handle = DoGetHandle(screenId, error); handle != nullptr) {
        return handle->SetPhaseOffset(appPhaseOffset, phaseOffset);
    }
    return error;
}

// Generator
int64_t RSMultiVsyncManagerAgent::GetVSyncPulse(ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        return handle->GetVSyncPulse();
    }
    return 0;
}

VsyncError RSMultiVsyncManagerAgent::ChangeGeneratorRefreshRateModel(
    const std::vector<ListenerData>& listenerData,
    uint32_t generatorRefreshRate,
    int64_t& rsVsyncCount,
    int64_t expectNextVsyncTime,
    ScreenId screenId)
{
    VsyncError error;
    if (auto handle = DoGetHandle(screenId, error); handle != nullptr) {
        return handle->ChangeGeneratorRefreshRateModel(
            listenerData, generatorRefreshRate, rsVsyncCount, expectNextVsyncTime);
    }
    return error;
}

bool RSMultiVsyncManagerAgent::IsNeedAdaptiveAfterUpdateMode(ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        return handle->IsNeedAdaptiveAfterUpdateMode();
    }
    return false;
}

VsyncError RSMultiVsyncManagerAgent::SetVSyncMode(VSyncMode vsyncMode, ScreenId screenId)
{
    VsyncError error;
    if (auto handle = DoGetHandle(screenId, error); handle != nullptr) {
        return handle->SetVSyncMode(vsyncMode);
    }
    return error;
}

VsyncError RSMultiVsyncManagerAgent::SetVSyncMaxRefreshRate(uint32_t refreshRate, ScreenId screenId)
{
    VsyncError error;
    if (auto handle = DoGetHandle(screenId, error); handle != nullptr) {
        return handle->SetVSyncMaxRefreshRate(refreshRate);
    }
    return error;
}

VsyncError RSMultiVsyncManagerAgent::SetVSyncMaxTE(uint32_t maxTE, ScreenId screenId)
{
    VsyncError error;
    if (auto handle = DoGetHandle(screenId, error); handle != nullptr) {
        return handle->SetVSyncMaxTE(maxTE);
    }
    return error;
}

VsyncError RSMultiVsyncManagerAgent::SetVSyncMaxTE144(uint32_t maxTE144, ScreenId screenId)
{
    VsyncError error;
    if (auto handle = DoGetHandle(screenId, error); handle != nullptr) {
        return handle->SetVSyncMaxTE144(maxTE144);
    }
    return error;
}

VsyncError RSMultiVsyncManagerAgent::SetVSyncPhaseByPulseNum(int32_t phaseByPulseNum, ScreenId screenId)
{
    VsyncError error;
    if (auto handle = DoGetHandle(screenId, error); handle != nullptr) {
        return handle->SetVSyncPhaseByPulseNum(phaseByPulseNum);
    }
    return error;
}

uint32_t RSMultiVsyncManagerAgent::GetVSyncMaxRefreshRate(ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        return handle->GetVSyncMaxRefreshRate();
    }
    return 0;
}

int64_t RSMultiVsyncManagerAgent::SetCurrentRefreshRate(
    uint32_t currRefreshRate, uint32_t lastRefreshRate, ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        return handle->SetCurrentRefreshRate(currRefreshRate, lastRefreshRate);
    }
    return 0;
}

bool RSMultiVsyncManagerAgent::DVSyncRateChanged(
    uint32_t currRefreshRate, bool& frameRateChanged, bool needChangeDssRefreshRate, ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        return handle->DVSyncRateChanged(currRefreshRate, frameRateChanged, needChangeDssRefreshRate);
    }
    return false;
}

int64_t RSMultiVsyncManagerAgent::GetVSyncOffset(ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        return handle->GetVSyncOffset();
    }
    return 0;
}

// App Distributor
VsyncError RSMultiVsyncManagerAgent::SetQosVSyncRateByConnId(
    uint64_t connId, int32_t rate, ScreenId screenId)
{
    VsyncError error;
    if (auto handle = DoGetHandle(screenId, error); handle != nullptr) {
        return handle->SetQosVSyncRateByConnId(connId, rate);
    }
    return error;
}

std::vector<uint64_t> RSMultiVsyncManagerAgent::GetVsyncNameLinkerIds(
    uint32_t pid, const std::string& name, ScreenId screenId)
{
    if (auto handle = DoGetHandle(screenId); handle != nullptr) {
        return handle->GetVsyncNameLinkerIds(pid, name);
    }
    return {};
}

VsyncError RSMultiVsyncManagerAgent::SetVsyncRateDiscountLTPS(
    uint32_t pid, const std::string& name, uint32_t rateDiscount, ScreenId screenId)
{
    VsyncError error;
    if (auto handle = DoGetHandle(screenId, error); handle != nullptr) {
        return handle->SetVsyncRateDiscountLTPS(pid, name, rateDiscount);
    }
    return error;
}

} // namespace Rosen
} // namespace OHOS
