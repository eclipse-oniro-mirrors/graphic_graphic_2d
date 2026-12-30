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
#include "pipeline/rs_uni_render_judgement.h"
#include "hgm_core.h"
#include "vsync_utils.h"
#include <platform/common/rs_log.h>
#include <cinttypes>
#include <tuple>
#include "rs_trace.h"
#include "common/rs_common_def.h"

namespace OHOS {
namespace Rosen {

RSMultiVsyncManager::RSMultiVsyncManager() {}

RSMultiVsyncManager::~RSMultiVsyncManager() {}

bool RSMultiVsyncManager::init(sptr<RSScreenManager> screenManager, bool isMultiProcessMode)
{
    screenManager_ = screenManager;
    return VsyncComponentInit(isMultiProcessMode);
}

bool RSMultiVsyncManager::VsyncComponentInit(bool isMultiProcessMode)
{
    if (screenManager_ == nullptr) {
        return false;
    }
    isMultiProcessMode_ = isMultiProcessMode;
    DVSyncFeatureParam dvsyncParam = RSVsyncUtils::InitDVSyncParams(isMultiProcessMode);
    nullVsyncHandle_ = sptr<RSVsyncHandle>::MakeSptr();
    RS_LOGI("[MultiVsyncManager] %{public}s: nullHandle created", __func__);
    if (!nullVsyncHandle_->Init(dvsyncParam)) {
        RS_LOGE("[MultiVsyncManager] %{public}s: nullHandle init failed", __func__);
        return false;
    }
    RegisterSamplerCallbacks(nullVsyncHandle_->GetVsyncSampler());

    rsVsyncManagerAgent_ = sptr<RSMultiVsyncManagerAgent>::MakeSptr();
    rsVsyncManagerAgent_->Initialize(this);
    RS_LOGI("[MultiVsyncManager] %{public}s: VsyncComponentInit done, nullHandle only", __func__);
    return true;
}

void RSMultiVsyncManager::RegisterSamplerCallbacks(const sptr<VSyncSampler>& sampler)
{
    if (sampler == nullptr) {
        return;
    }
    sampler->RegUpdateVsyncEnabledScreenIdCallback([this](uint64_t vsyncEnabledScreenId) -> bool {
        return this->screenManager_->UpdateVsyncEnabledScreenId(vsyncEnabledScreenId);
    });

    sampler->RegJudgeVSyncEnabledScreenWhilePowerStatusChangedCallback([this](
        uint64_t screenId, ScreenPowerStatus status, uint64_t enabledScreenId) -> uint64_t {
        return this->screenManager_->JudgeVSyncEnabledScreenWhilePowerStatusChanged(screenId, status, enabledScreenId);
    });

    sampler->RegSetScreenVsyncEnableByIdCallback([this](
        uint64_t vsyncEnabledScreenId, uint64_t screenId, bool enabled) {
        return this->screenManager_->SetScreenVsyncEnableById(vsyncEnabledScreenId, screenId, enabled);
    });

    sampler->RegGetScreenVsyncEnableByIdCallback([this](uint64_t vsyncEnabledScreenId) {
        return this->screenManager_->GetScreenVsyncEnableById(vsyncEnabledScreenId);
    });
}

/**
 * Called when a physical screen is connected (hot-plug).
 * - Creates a new RSVsyncHandle for the screen and registers sampler callbacks.
 * - If this is the first screen (no previous main), auto-promotes it to mainScreenId_
 *   and migrates all connections from the fallback nullVsyncHandle_ to the new handle.
 * - Updates the physical screen count on all handles.
*/
ScreenId RSMultiVsyncManager::OnScreenConnected(ScreenId screenId, std::shared_ptr<AppExecFwk::EventHandler> handler)
{
    bool initSucceeded = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        RS_LOGI("[MultiVsyncManager] OnScreenConnected, screenId=%{public}" PRIu64 ", mainScreenId=%{public}" PRIu64,
            screenId, mainScreenId_);
        if (physicalScreens_.find(screenId) == physicalScreens_.end()) {
            physicalScreens_.insert(screenId);
        }
        DVSyncFeatureParam dvsyncParam = RSVsyncUtils::InitDVSyncParams(isMultiProcessMode_);
        sptr<RSVsyncHandle> handle = sptr<RSVsyncHandle>::MakeSptr(screenId);
        if (handle->Init(dvsyncParam)) {
            RegisterSamplerCallbacks(handle->GetVsyncSampler());
            vsyncHandles_[screenId] = handle;
            initSucceeded = true;
            SetPhysicalScreenNumOnAllHandlesLocked();
            if (mainScreenId_ == INVALID_SCREEN_ID) {
                mainScreenId_ = screenId;
                prevMainScreenId_ = INVALID_SCREEN_ID;
                MigrateAllConnectionsLocked(nullVsyncHandle_, handle);
                RS_LOGI("[MultiVsyncManager] Default mainScreenId_ set to %{public}" PRIu64, screenId);
            }
            RS_LOGI("[MultiVsyncManager] handle created for screenId=%{public}" PRIu64 \
                ", mainScreenId_=%{public}" PRIu64, screenId, mainScreenId_);
        }

        std::string screenIds = GetScreenIdsString();
        RS_TRACE_NAME_FMT("OnScreenConnected screenId=%" PRIu64 ", screens=%zu, mainId=%" PRIu64
            ", handleNum=%zu, screenIds=[%s]", screenId, physicalScreens_.size(), mainScreenId_,
            vsyncHandles_.size(), screenIds.c_str());
        RS_LOGI("[MultiVsyncManager] OnScreenConnected screenId=%{public}" PRIu64
            ", screens=%{public}zu, mainId=%{public}" PRIu64 ", handleNum=%{public}zu, screenIds=[%{public}s]",
            screenId, physicalScreens_.size(), mainScreenId_, vsyncHandles_.size(), screenIds.c_str());
    }
    if (initSucceeded) {
        RegSetScreenVsyncEnabledCallbackForRenderService(screenId, handler);
    }
    return initSucceeded ? screenId : INVALID_SCREEN_ID;
}

/**
 * Called when a physical screen is disconnected.
 * - Clears prevMainScreenId_ if it matches the disconnected screen.
 * - Migrates all RS and App connections from the disconnecting screen to either
 *   the current main screen (if another main exists) or the fallback nullVsyncHandle_.
 * - Erases the screen from physicalScreens_, destroys its handle, and updates counts.
 * - Clears mainScreenId_ if it was the disconnected screen.
*/
void RSMultiVsyncManager::OnScreenDisconnected(ScreenId screenId, std::shared_ptr<AppExecFwk::EventHandler> handler)
{
    std::lock_guard<std::mutex> lock(mutex_);
    RS_LOGI("[MultiVsyncManager] OnScreenDisconnected, screenId=%{public}" PRIu64 ", mainScreenId=%{public}" PRIu64,
        screenId, mainScreenId_);

    if (prevMainScreenId_ == screenId) {
        prevMainScreenId_ = INVALID_SCREEN_ID;
    }
    MigrateConnectionsOnDisconnectLocked(screenId);

    auto it = physicalScreens_.find(screenId);
    if (it != physicalScreens_.end()) {
        physicalScreens_.erase(it);
    }
    auto ctxIt = vsyncHandles_.find(screenId);
    if (ctxIt != vsyncHandles_.end()) {
        DestroyVsyncHandleLocked(ctxIt->second);
        vsyncHandles_.erase(ctxIt);
    }
    SetPhysicalScreenNumOnAllHandlesLocked();
    if (mainScreenId_ == screenId) {
        mainScreenId_ = INVALID_SCREEN_ID;
        RS_LOGI("[MultiVsyncManager] mainScreenId_ cleared (disconnected screenId=%{public}" PRIu64 ")", screenId);
    }
    std::string screenIds = GetScreenIdsString();
    RS_TRACE_NAME_FMT("OnScreenDisconnected screenId=%" PRIu64 ", screens=%zu, mainId=%" PRIu64
        ", handleNum=%zu, screenIds=[%s]", screenId, physicalScreens_.size(), mainScreenId_,
        vsyncHandles_.size(), screenIds.c_str());
    RS_LOGI("[MultiVsyncManager] OnScreenDisconnected screenId=%{public}" PRIu64
        ", screens=%{public}zu, mainId=%{public}" PRIu64 ", handleNum=%{public}zu, screenIds=[%{public}s]",
        screenId, physicalScreens_.size(), mainScreenId_, vsyncHandles_.size(), screenIds.c_str());
}

void RSMultiVsyncManager::DestroyVsyncHandleLocked(const sptr<RSVsyncHandle>& handle)
{
    // Export the converged calibration state before teardown when this is the last screen.
    bool isLastScreen = (vsyncHandles_.size() == 1);
    int64_t period = 0;
    int64_t phase = 0;
    int64_t referenceTime = 0;
    auto sampler = handle->GetVsyncSampler();
    if (isLastScreen && sampler != nullptr) {
        sampler->GetCalibrationState(period, phase, referenceTime);
    }
    handle->Destroy();
    if (!isLastScreen || period <= 0 || nullVsyncHandle_ == nullptr ||
        nullVsyncHandle_->GetVsyncSampler() == nullptr) {
        return;
    }
    nullVsyncHandle_->GetVsyncSampler()->SetCalibrationState(period, phase, referenceTime);
    RS_LOGI("[MultiVsyncManager] calibration handed over to nullHandle, period=%{public}" PRId64,
        period);
}

void RSMultiVsyncManager::SetPhysicalScreenNumOnAllHandlesLocked()
{
    for (const auto& [screenId, handle] : vsyncHandles_) {
        if (handle == nullptr) {
            continue;
        }
        auto rsDistributor = handle->GetVsyncRSDistributor();
        if (rsDistributor != nullptr) {
            rsDistributor->SetPhysicalScreenNum(physicalScreens_.size());
        }
    }
}

void RSMultiVsyncManager::OnScreenPropertyChanged(ScreenId screenId, ScreenPropertyType type,
    const sptr<ScreenPropertyBase>& property, std::shared_ptr<AppExecFwk::EventHandler> handler, bool isFoldScreen)
{
    if (type == ScreenPropertyType::POWER_STATUS) {
        HandlePowerStatusChanged(screenId, property, handler, isFoldScreen);
    } else if (type == ScreenPropertyType::IS_MAIN_SCREEN) {
        HandleMainScreenPropertyChanged(screenId, property);
    } else if (type == ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE) {
        HandleResolutionRefreshRateChanged(screenId, property);
    }
}

void RSMultiVsyncManager::HandlePowerStatusChanged(ScreenId screenId, const sptr<ScreenPropertyBase>& property,
    std::shared_ptr<AppExecFwk::EventHandler> handler, bool isFoldScreen)
{
    auto prop = static_cast<ScreenProperty<uint32_t>*>(property.GetRefPtr());
    if (!prop) {
        return;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    RS_LOGI("[MultiVsyncManager] OnScreenPropertyChanged POWER_STATUS screenId=%{public}" PRIu64
        ", property=%{public}s, isFoldScreen=%{public}d, mainScreenId=%{public}" PRIu64,
        screenId, PropertyToString(ScreenPropertyType::POWER_STATUS, property).c_str(), isFoldScreen, mainScreenId_);
    auto sampler = GetHandleImplLocked(screenId)->GetVsyncSampler();
    if (sampler != nullptr) {
        sampler->ProcessVSyncScreenIdWhilePowerStatusChanged(screenId,
            static_cast<ScreenPowerStatus>(prop->Get()), handler, isFoldScreen);
    }
    auto rsDistributor = GetHandleImplLocked(screenId)->GetVsyncRSDistributor();
    if (rsDistributor == nullptr) {
        return;
    }
    auto it = physicalScreens_.find(screenId);
    if (static_cast<ScreenPowerStatus>(prop->Get()) == ScreenPowerStatus::POWER_STATUS_ON) {
        if (it == physicalScreens_.end()) {
            physicalScreens_.insert(screenId);
            SetPhysicalScreenNumOnAllHandlesLocked();
        }
    } else if (static_cast<ScreenPowerStatus>(prop->Get()) == ScreenPowerStatus::POWER_STATUS_OFF) {
        if (it != physicalScreens_.end()) {
            physicalScreens_.erase(it);
            SetPhysicalScreenNumOnAllHandlesLocked();
        }
        if (HasOtherMainScreenLocked(screenId)) {
            MigrateFloatingAppConnectionsLocked(screenId, mainScreenId_);
        }
    }
    RS_TRACE_NAME_FMT("OnScreenPropertyChanged POWER_STATUS screenId=%" PRIu64 ", screens=%zu",
        screenId, physicalScreens_.size());
}

/**
 * Handles IS_MAIN_SCREEN property changes.
 * - When a screen is set as main (true): promotes it via PromoteMainScreenLocked,
 *   migrating RS connections and swapping App connections.
 * - When the current main screen is unset (false): demotes it via DemoteMainScreenLocked,
 *   moving all its connections to the fallback nullVsyncHandle_.
*/
void RSMultiVsyncManager::HandleMainScreenPropertyChanged(ScreenId screenId, const sptr<ScreenPropertyBase>& property)
{
    auto prop = static_cast<ScreenProperty<bool>*>(property.GetRefPtr());
    if (!prop) {
        return;
    }

    const bool isMainScreen = prop->Get();

    std::lock_guard<std::mutex> lock(mutex_);
    RS_LOGI("[MultiVsyncManager] OnScreenPropertyChanged IS_MAIN_SCREEN screenId=%{public}" PRIu64
        ", property=%{public}s, mainScreenId=%{public}" PRIu64,
        screenId, PropertyToString(ScreenPropertyType::IS_MAIN_SCREEN, property).c_str(), mainScreenId_);
    if (isMainScreen) {
        PromoteMainScreenLocked(screenId);
    } else if (mainScreenId_ == screenId) {
        DemoteMainScreenLocked(screenId);
    }
    RS_TRACE_NAME_FMT("OnScreenPropertyChanged IS_MAIN_SCREEN screenId=%" PRIu64 ", mainId=%" PRIu64,
        screenId, mainScreenId_);
}

void RSMultiVsyncManager::HandleResolutionRefreshRateChanged(ScreenId id,
    const sptr<ScreenPropertyBase>& property)
{
    // Aligned with the legacy-manager implementation: on devices without HGM ability,
    // leave refresh-rate changes to the fence-error resampling fallback.
    if (!HgmCore::Instance().HgmAbilityEnabled()) {
        RS_LOGW("[MultiVsyncManager] HandleResolutionRefreshRateChanged: HGM ability disabled, skip");
        return;
    }
    using T = typename PropertyTypeMapper<ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE>::value_type;
    auto prop = static_cast<ScreenProperty<T>*>(property.GetRefPtr());
    if (prop == nullptr) {
        return;
    }
    auto newRefreshRate = std::get<2>(prop->Get());
    sptr<VSyncSampler> sampler;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        RS_LOGI("[MultiVsyncManager] OnScreenPropertyChanged PHYSICAL_RESOLUTION_REFRESHRATE screenId=%{public}" PRIu64
            ", property=%{public}s, mainScreenId=%{public}" PRIu64,
            id, PropertyToString(ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE, property).c_str(), mainScreenId_);
        auto handle = GetHandleImplLocked(id);
        // Skip virtual/unregistered screens, whose queries fall back to nullVsyncHandle_.
        if (handle == nullVsyncHandle_ || handle->GetScreenId() != id) {
            RS_LOGW("[MultiVsyncManager] HandleResolutionRefreshRateChanged skip, id=%{public}" PRIu64, id);
            return;
        }
        sampler = handle->GetVsyncSampler();
    }
    if (sampler == nullptr) {
        return;
    }
    // Mirror hgm_hardware_utils.cpp PerformSetActiveMode: tell the sampler the target period,
    // then force a re-sample so that it converges to the new refresh rate deterministically.
    int64_t pendingPeriod = HgmCore::Instance().GetIdealPeriod(newRefreshRate);
    if (pendingPeriod > 0) {
        sampler->SetPendingPeriod(pendingPeriod);
    }
    // StartSample no-ops when sampling was disabled (vsync_sampler.cpp:238), so re-enable first.
    sampler->SetVsyncSamplerEnabled(true);
    sampler->StartSample(true);
    RS_LOGI("[MultiVsyncManager] HandleResolutionRefreshRateChanged StartSample force, id=%{public}" PRIu64
        ", pendingPeriod=%{public}" PRId64, id, pendingPeriod);
}

VsyncError RSMultiVsyncManager::AddRSVsyncConnection(const sptr<VSyncConnection>& connection, ScreenId screenId)
{
    if (connection == nullptr) {
        return VSYNC_ERROR_NULLPTR;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto rsDistributor = GetHandleImplLocked(screenId)->GetVsyncRSDistributor();
    return AddConnectionLocked(connection, rsDistributor, 0);
}

sptr<VSyncConnection> RSMultiVsyncManager::CreateRSVSyncConnection(std::string name, const sptr<IRemoteObject>& token,
    ScreenId screenId)
{
    return sptr<VSyncConnection>::MakeSptr(GetHandleImpl(screenId)->GetVsyncRSDistributor(), name, token);
}

void RSMultiVsyncManager::RegSetScreenVsyncEnabledCallbackForRenderService(ScreenId vsyncEnabledScreenId,
    std::shared_ptr<AppExecFwk::EventHandler> handler)
{
    auto sampler = GetHandleImpl(vsyncEnabledScreenId)->GetVsyncSampler();
    if (sampler != nullptr) {
        sampler->RegSetScreenVsyncEnabledCallbackForRenderService(vsyncEnabledScreenId, handler);
    }
}

sptr<IVSyncManagerAgent> RSMultiVsyncManager::GetVsyncManagerAgent()
{
    return rsVsyncManagerAgent_;
}

VsyncError RSMultiVsyncManager::MigrateAppVsyncConnection(const sptr<VSyncConnection>& connection,
    ScreenId targetScreenId)
{
    if (connection == nullptr) {
        return VSYNC_ERROR_NULLPTR;
    }
    if (targetScreenId == INVALID_SCREEN_ID) {
        return VSYNC_ERROR_INVALID_ARGUMENTS;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto dstHandle = FindHandleImplLocked(targetScreenId);
    if (dstHandle == nullptr) {
        return VSYNC_ERROR_INVALID_ARGUMENTS;
    }
    auto dstDistributor = dstHandle->GetVsyncAppDistributor();
    auto ret = MigrateAppVsyncConnectionLocked(connection, dstDistributor);
    if (ret == VSYNC_ERROR_OK) {
        connection->SetConnectionBindType(ConnectionBindType::FIXED_SCREEN);
    }
    return ret;
}

VsyncError RSMultiVsyncManager::AddAppVsyncConnection(
    const sptr<VSyncConnection>& connection, const VSyncConnParam& param)
{
    if (connection == nullptr) {
        return VSYNC_ERROR_NULLPTR;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto handle = FindHandleImplLocked(param.screenId);
    if (handle == nullptr) {
        return VSYNC_ERROR_INVALID_ARGUMENTS;
    }
    return AddConnectionLocked(connection, handle->GetVsyncAppDistributor(), param.windowNodeId);
}

/**
 * Adds a VSync |connection| to |distributor|.
 * - If the connection already belongs to |distributor|, performs a re-add.
 * - Otherwise updates the connection's distributor pointer; on failure rolls back
 *   to the previous distributor.
*/
VsyncError RSMultiVsyncManager::AddConnectionLocked(const sptr<VSyncConnection>& connection,
    const sptr<VSyncDistributor>& distributor, uint64_t windowNodeId)
{
    if (distributor == nullptr) {
        return VSYNC_ERROR_NULLPTR;
    }
    // The main screen may have changed since the connection was created.
    auto oldDistributor = connection->GetDistributor();
    if (oldDistributor == distributor) {
        return distributor->AddConnection(connection, windowNodeId);
    }
    connection->SetDistributor(distributor);
    auto ret = distributor->AddConnection(connection, windowNodeId);
    if (ret != VSYNC_ERROR_OK) {
        connection->SetDistributor(oldDistributor);
    }
    return ret;
}

sptr<VSyncDistributor> RSMultiVsyncManager::GetVsyncAppDistributor(ScreenId screenId)
{
    return GetHandleImpl(screenId)->GetVsyncAppDistributor();
}

sptr<VSyncDistributor> RSMultiVsyncManager::GetVsyncRSDistributor(ScreenId screenId)
{
    return GetHandleImpl(screenId)->GetVsyncRSDistributor();
}

sptr<VSyncController> RSMultiVsyncManager::GetVsyncRSController(ScreenId screenId)
{
    return GetHandleImpl(screenId)->GetVsyncRSController();
}

sptr<VSyncController> RSMultiVsyncManager::GetVsyncAppController(ScreenId screenId)
{
    return GetHandleImpl(screenId)->GetVsyncAppController();
}

sptr<VSyncGenerator> RSMultiVsyncManager::GetVsyncGenerator(ScreenId screenId)
{
    return GetHandleImpl(screenId)->GetVsyncGenerator();
}

sptr<VSyncSampler> RSMultiVsyncManager::GetVsyncSampler(ScreenId screenId)
{
    return GetHandleImpl(screenId)->GetVsyncSampler();
}

/**
 * Looks up the VSync handle for |screenId|.
 * - If |screenId| is INVALID_SCREEN_ID, resolves to mainScreenId_.
 * - Falls back to nullVsyncHandle_ if the screen is not found.
 * Note: This never returns nullptr; use FindHandleImplLocked when nullptr is needed.
*/
sptr<RSVsyncHandle> RSMultiVsyncManager::GetHandleImpl(ScreenId screenId)
{
    std::lock_guard<std::mutex> lock(mutex_);
    return GetHandleImplLocked(screenId);
}

std::vector<ScreenId> RSMultiVsyncManager::GetAllScreenIds() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<ScreenId> screenIds;
    screenIds.reserve(vsyncHandles_.size());
    for (const auto& [screenId, handle] : vsyncHandles_) {
        screenIds.push_back(screenId);
    }
    return screenIds;
}

/**
 * Looks up the VSync handle for |screenId| under mutex_ lock.
 * - If |screenId| is INVALID_SCREEN_ID, resolves to mainScreenId_.
 * - Falls back to nullVsyncHandle_ if the screen is not found.
 * Note: This never returns nullptr; use FindHandleImplLocked when nullptr is needed.
*/
sptr<RSVsyncHandle> RSMultiVsyncManager::GetHandleImplLocked(ScreenId screenId)
{
    if (screenId == INVALID_SCREEN_ID) {
        screenId = mainScreenId_;
    }

    auto it = vsyncHandles_.find(screenId);
    if (it != vsyncHandles_.end()) {
        return it->second;
    }

    RS_LOGD("[MultiVsyncManager] GetHandleImplLocked returning nullVsyncHandle_ for screenId=%{public}" PRIu64,
        screenId);
    return nullVsyncHandle_;
}

sptr<IVSyncHandle> RSMultiVsyncManager::GetHandle(ScreenId screenId)
{
    return GetHandleImpl(screenId);
}

sptr<IVSyncHandle> RSMultiVsyncManager::FindHandle(ScreenId screenId)
{
    std::lock_guard<std::mutex> lock(mutex_);
    return FindHandleImplLocked(screenId);
}

sptr<VSyncDistributor> RSMultiVsyncManager::FindVsyncAppDistributor(ScreenId screenId)
{
    std::lock_guard<std::mutex> lock(mutex_);
    auto handle = FindHandleImplLocked(screenId);
    return handle != nullptr ? handle->GetVsyncAppDistributor() : nullptr;
}

sptr<RSVsyncHandle> RSMultiVsyncManager::FindHandleImplLocked(ScreenId screenId)
{
    if (screenId == INVALID_SCREEN_ID) {
        return GetHandleImplLocked(screenId);
    }
    auto it = vsyncHandles_.find(screenId);
    if (it == vsyncHandles_.end()) {
        RS_LOGD("[MultiVsyncManager] FindHandleImplLocked: no handle for screenId=%{public}" PRIu64, screenId);
        return nullptr;
    }
    return it->second;
}

std::string RSMultiVsyncManager::GetScreenIdsString()
{
    std::string screenIds;
    for (const auto& pair : vsyncHandles_) {
        screenIds += std::to_string(pair.first) + " ";
    }
    return screenIds;
}

bool RSMultiVsyncManager::HasOtherMainScreenLocked(ScreenId screenId) const
{
    return mainScreenId_ != INVALID_SCREEN_ID && screenId != mainScreenId_;
}

/**
 * Promotes |screenId| to become the new main screen.
 * RS connections:
 *   - Moves RS connections from the old main (if any) to the new main.
 *   - Moves RS connections from nullVsyncHandle_ to the new main.
 * App connections:
 *   - If there was an old main: swaps App connections between old and new main
 *     (old main's connections go to new main; new main's original connections go to old main).
 *   - If there was no old main but a prevMainScreenId_ exists: migrates App connections
 *     from the new main to the previously demoted screen's handle.
 *   - Finally, moves any remaining App connections from nullVsyncHandle_ to the new main.
 * Clears prevMainScreenId_ after promotion.
*/
void RSMultiVsyncManager::PromoteMainScreenLocked(ScreenId screenId)
{
    if (mainScreenId_ == screenId) {
        return;
    }
    const ScreenId oldMainScreenId = mainScreenId_;
    mainScreenId_ = screenId;
    RS_LOGI("[MultiVsyncManager] mainScreenId_ set to %{public}" PRIu64 " (IS_MAIN_SCREEN property)", screenId);

    auto newMainHandle = GetHandleImplLocked(screenId);
    if (oldMainScreenId != INVALID_SCREEN_ID) {
        auto oldMainHandle = GetHandleImplLocked(oldMainScreenId);
        MigrateAllRSConnectionsLocked(oldMainHandle, newMainHandle);
    }
    MigrateAllRSConnectionsLocked(nullVsyncHandle_, newMainHandle);

    if (oldMainScreenId != INVALID_SCREEN_ID) {
        SwapAllAppConnectionsLocked(oldMainScreenId, screenId);
    } else if (prevMainScreenId_ != INVALID_SCREEN_ID) {
        // The demoted screen's connections are already on the fallback handle.
        MigrateAllAppConnectionsLocked(screenId, prevMainScreenId_);
    }
    MigrateAllAppConnectionsLocked(nullVsyncHandle_, newMainHandle);
    prevMainScreenId_ = INVALID_SCREEN_ID;
}

/**
 * Demotes the current main screen (|screenId|) by clearing mainScreenId_.
 * - Saves the demoted screenId into prevMainScreenId_ for potential re-promotion optimization.
 * - Migrates ALL RS and App connections from the demoted screen's handle to
 *   the fallback nullVsyncHandle_, ensuring they keep receiving vsync until a new
 *   main screen is promoted.
*/
void RSMultiVsyncManager::DemoteMainScreenLocked(ScreenId screenId)
{
    prevMainScreenId_ = screenId;
    mainScreenId_ = INVALID_SCREEN_ID;
    RS_LOGI("[MultiVsyncManager] mainScreenId_ cleared, was %{public}" PRIu64 " (IS_MAIN_SCREEN property)", screenId);
    auto oldMainHandle = GetHandleImplLocked(screenId);
    MigrateAllConnectionsLocked(oldMainHandle, nullVsyncHandle_);
}

/**
 * Migrates all connections away from a disconnected screen.
 * - If another main screen exists: moves connections to that main screen.
 * - Otherwise: moves connections to the fallback nullVsyncHandle_.
*/
void RSMultiVsyncManager::MigrateConnectionsOnDisconnectLocked(ScreenId disconnectedScreenId)
{
    auto srcHandle = GetHandleImplLocked(disconnectedScreenId);
    auto dstHandle = nullVsyncHandle_;
    if (HasOtherMainScreenLocked(disconnectedScreenId)) {
        dstHandle = GetHandleImplLocked(mainScreenId_);
    }
    MigrateAllConnectionsLocked(srcHandle, dstHandle);
}

// Migrates both RS and App VSync connections from |srcHandle| to |dstHandle|.
void RSMultiVsyncManager::MigrateAllConnectionsLocked(const sptr<RSVsyncHandle>& srcHandle,
    const sptr<RSVsyncHandle>& dstHandle)
{
    MigrateAllRSConnectionsLocked(srcHandle, dstHandle);
    MigrateAllAppConnectionsLocked(srcHandle, dstHandle);
}

// Migrates all RS (RenderService) VSync connections from |srcHandle| to |dstHandle|.
void RSMultiVsyncManager::MigrateAllRSConnectionsLocked(const sptr<RSVsyncHandle>& srcHandle,
    const sptr<RSVsyncHandle>& dstHandle)
{
    auto srcDistributor = srcHandle->GetVsyncRSDistributor();
    auto dstDistributor = dstHandle->GetVsyncRSDistributor();
    MigrateAllConnectionsLocked(srcDistributor, dstDistributor);
}

// Migrates all App VSync connections from |srcHandle| to |dstHandle|.
void RSMultiVsyncManager::MigrateAllAppConnectionsLocked(const sptr<RSVsyncHandle>& srcHandle,
    const sptr<RSVsyncHandle>& dstHandle)
{
    auto srcDistributor = srcHandle->GetVsyncAppDistributor();
    auto dstDistributor = dstHandle->GetVsyncAppDistributor();
    MigrateAllConnectionsLocked(srcDistributor, dstDistributor);
}

// Migrates all App VSync connections from the handle of |srcScreenId|
// to the handle of |dstScreenId|. No-op if either screen is missing or identical.
void RSMultiVsyncManager::MigrateAllAppConnectionsLocked(ScreenId srcScreenId, ScreenId dstScreenId)
{
    auto src = vsyncHandles_.find(srcScreenId);
    auto dst = vsyncHandles_.find(dstScreenId);
    if (src == vsyncHandles_.end() || dst == vsyncHandles_.end() || src == dst) {
        return;
    }
    MigrateAllAppConnectionsLocked(src->second, dst->second);
}

/**
 * Swaps App VSync connections between two screens.
 * - First moves all App connections from |srcScreenId| to |dstScreenId|.
 * - Then moves the original App connections of |dstScreenId| (captured before migration)
 *   back to |srcScreenId|.
 * Used during main-screen promotion to exchange connection ownership.
*/
void RSMultiVsyncManager::SwapAllAppConnectionsLocked(ScreenId srcScreenId, ScreenId dstScreenId)
{
    if (srcScreenId == dstScreenId) {
        return;
    }
    auto srcHandle = GetHandleImplLocked(srcScreenId);
    auto dstHandle = GetHandleImplLocked(dstScreenId);
    auto dstAppConns = dstHandle->GetVsyncAppDistributor()->GetAllConnections();
    MigrateAllAppConnectionsLocked(srcHandle, dstHandle);
    auto srcAppDistributor = srcHandle->GetVsyncAppDistributor();
    for (const auto& conn : dstAppConns) {
        MigrateAppVsyncConnectionLocked(conn, srcAppDistributor);
    }
}

/**
 * Migrates only MAIN_SCREEN-bound (floating) App connections from |srcScreenId|
 * to |dstScreenId|. These connections follow the main screen and are identified
 * by ConnectionBindType::MAIN_SCREEN.
*/
void RSMultiVsyncManager::MigrateFloatingAppConnectionsLocked(ScreenId srcScreenId, ScreenId dstScreenId)
{
    auto src = vsyncHandles_.find(srcScreenId);
    auto dst = vsyncHandles_.find(dstScreenId);
    if (src == vsyncHandles_.end() || dst == vsyncHandles_.end() || src == dst) {
        return;
    }
    auto srcDistributor = src->second->GetVsyncAppDistributor();
    auto dstDistributor = dst->second->GetVsyncAppDistributor();
    MigrateFloatingAppConnectionsLocked(srcDistributor, dstDistributor);
}

// Migrates only MAIN_SCREEN-bound (floating) App connections from |srcDistributor|
// to |dstDistributor|.
void RSMultiVsyncManager::MigrateFloatingAppConnectionsLocked(const sptr<VSyncDistributor>& srcDistributor,
    const sptr<VSyncDistributor>& dstDistributor)
{
    if (srcDistributor == nullptr || dstDistributor == nullptr || srcDistributor == dstDistributor) {
        return;
    }
    auto floatingConns = srcDistributor->GetConnectionsByBindType(ConnectionBindType::MAIN_SCREEN);
    for (const auto& conn : floatingConns) {
        MigrateAppVsyncConnectionLocked(conn, dstDistributor);
    }
}

// Bulk-migrates all VSync connections from |srcDistributor| to |dstDistributor|.
void RSMultiVsyncManager::MigrateAllConnectionsLocked(const sptr<VSyncDistributor>& srcDistributor,
    const sptr<VSyncDistributor>& dstDistributor)
{
    if (srcDistributor == nullptr || dstDistributor == nullptr || srcDistributor == dstDistributor) {
        return;
    }
    auto allConns = srcDistributor->GetAllConnections();
    for (const auto& conn : allConns) {
        MigrateAppVsyncConnectionLocked(conn, dstDistributor);
    }
}

VsyncError RSMultiVsyncManager::MigrateAppVsyncConnectionLocked(const sptr<VSyncConnection>& connection,
    const sptr<VSyncDistributor>& dstDistributor)
{
    if (dstDistributor == nullptr) {
        return VSYNC_ERROR_NULLPTR;
    }
    auto srcDistributor = connection->GetDistributor();
    if (srcDistributor == dstDistributor) {
        return VSYNC_ERROR_OK;
    }
    if (srcDistributor != nullptr) {
        srcDistributor->RemoveConnection(connection);
    }
    VsyncError ret = dstDistributor->AddConnection(connection, connection->windowNodeId_);
    if (ret != VSYNC_ERROR_OK && srcDistributor != nullptr) {
        srcDistributor->AddConnection(connection, connection->windowNodeId_);
        return ret;
    }
    connection->SetDistributor(dstDistributor);
    return ret;
}

std::string RSMultiVsyncManager::PropertyToString(ScreenPropertyType type, const sptr<ScreenPropertyBase>& property)
{
    switch (type) {
        case ScreenPropertyType::POWER_STATUS: {
            auto prop = static_cast<ScreenProperty<uint32_t>*>(property.GetRefPtr());
            return prop ? std::to_string(prop->Get()) : "null";
        }
        case ScreenPropertyType::IS_MAIN_SCREEN: {
            auto prop = static_cast<ScreenProperty<bool>*>(property.GetRefPtr());
            return prop ? (prop->Get() ? "true" : "false") : "null";
        }
        case ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE: {
            using T = typename PropertyTypeMapper<ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE>::value_type;
            auto prop = static_cast<ScreenProperty<T>*>(property.GetRefPtr());
            if (prop == nullptr) {
                return "null";
            }
            auto [width, height, refreshRate] = prop->Get();
            return std::to_string(width) + "x" + std::to_string(height) + "@" + std::to_string(refreshRate);
        }
        default:
            return "unknown";
    }
}

} // namespace Rosen
} // namespace OHOS
