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

#include "vsync_manager.h"
#include "dvsync.h"
#include "vsync_utils.h"
#include "pipeline/rs_uni_render_judgement.h"

namespace OHOS {
namespace Rosen {
namespace {
constexpr int64_t UNI_RENDER_VSYNC_OFFSET = 5000000; // ns
constexpr int64_t UNI_RENDER_VSYNC_OFFSET_DELAY_MODE = -3300000; // ns
}
RSVsyncManager::RSVsyncManager()
{
}

RSVsyncManager::~RSVsyncManager()
{
}

void RSVsyncManager::SetScreenManager(sptr<RSScreenManager> screenManager)
{
    screenManager_ = screenManager;
}

bool RSVsyncManager::init(sptr<RSScreenManager> screenManager, bool isMultiProcessMode)
{
    SetScreenManager(screenManager);
    return VsyncComponentInit(isMultiProcessMode);
}

bool RSVsyncManager::VsyncComponentInit(bool isMultiProcessMode)
{
    if (screenManager_ == nullptr) {
        return false;
    }
    vsyncGenerator_ = impl::VSyncGenerator::GetInstance();
    // The offset needs to be set
    int64_t offset = 0;
    if (!HgmCore::Instance().GetLtpoEnabled()) {
        if (RSUniRenderJudgement::GetUniRenderEnabledType() == UniRenderEnabledType::UNI_RENDER_ENABLED_FOR_ALL) {
            offset = HgmCore::Instance().IsDelayMode() ? UNI_RENDER_VSYNC_OFFSET_DELAY_MODE : UNI_RENDER_VSYNC_OFFSET;
        }
        rsVSyncController_ = new VSyncController(vsyncGenerator_, offset);
        appVSyncController_ = new VSyncController(vsyncGenerator_, offset);
    } else {
        rsVSyncController_ = new VSyncController(vsyncGenerator_, 0);
        appVSyncController_ = new VSyncController(vsyncGenerator_, 0);
        vsyncGenerator_->SetVSyncMode(VSYNC_MODE_LTPO);
    }
    vsyncSampler_ = impl::VSyncSampler::GetInstance();
    vsyncGenerator_->SetOnClearAllSamples(vsyncSampler_->CreateClearAllSamplesCallback());
    vsyncSampler_->RegUpdateVsyncEnabledScreenIdCallback([this](uint64_t vsyncEnabledScreenId) -> bool {
       return this->screenManager_->UpdateVsyncEnabledScreenId(vsyncEnabledScreenId);
    });

    vsyncSampler_->RegJudgeVSyncEnabledScreenWhilePowerStatusChangedCallback([this](
        uint64_t screenId, ScreenPowerStatus status, uint64_t enabledScreenId) -> uint64_t {
        return this->screenManager_->JudgeVSyncEnabledScreenWhilePowerStatusChanged(screenId, status, enabledScreenId);
    });

    vsyncSampler_->RegUpdateFoldScreenConnectStatusLockedCallback([this](uint64_t screenId, bool connected) {
        return this->screenManager_->UpdateFoldScreenConnectStatus(screenId, connected);
    });

    vsyncSampler_->RegSetScreenVsyncEnableByIdCallback([this](
        uint64_t vsyncEnabledScreenId, uint64_t screenId, bool enabled) {
        return this->screenManager_->SetScreenVsyncEnableById(vsyncEnabledScreenId, screenId, enabled);
    });

    vsyncSampler_->RegGetScreenVsyncEnableByIdCallback([this](uint64_t vsyncEnabledScreenId) {
        return this->screenManager_->GetScreenVsyncEnableById(vsyncEnabledScreenId);
    });

    DVSyncFeatureParam dvsyncParam = RSVsyncUtils::InitDVSyncParams(isMultiProcessMode);
    auto dvsync = sptr<DVSync>::MakeSptr(dvsyncParam);
    rsVSyncDistributor_ = new VSyncDistributor(rsVSyncController_, "rs", INVALID_SCREEN_ID, dvsync);
    appVSyncDistributor_ = new VSyncDistributor(appVSyncController_, "app", INVALID_SCREEN_ID, dvsync);
    rsVSyncDistributor_->InitDVSync();
    appVSyncDistributor_->InitDVSync();
    vsyncGenerator_->SetRSDistributor(rsVSyncDistributor_);
    vsyncGenerator_->SetAppDistributor(appVSyncDistributor_);
    vsyncGenerator_->SetDVSync(dvsync);
    rsVsyncManagerAgent_ = new RSVsyncManagerAgent(vsyncGenerator_, rsVSyncDistributor_, appVSyncDistributor_);
    rsVsyncManagerAgent_->Initialize(this);
    return true;
}

ScreenId RSVsyncManager::OnScreenConnected(ScreenId screenId, std::shared_ptr<AppExecFwk::EventHandler> handler)
{
    ScreenId vsyncEnabledScreenId = JudgeVSyncEnabledScreenWhileHotPlug(screenId, true);
    RegSetScreenVsyncEnabledCallbackForRenderService(vsyncEnabledScreenId, handler);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (physicalScreens_.find(screenId) == physicalScreens_.end()) {
            physicalScreens_.insert(screenId);
        }
        if (rsVSyncDistributor_ != nullptr) {
            rsVSyncDistributor_->SetPhysicalScreenNum(physicalScreens_.size());
        }
    }
    return vsyncEnabledScreenId;
}

void RSVsyncManager::OnScreenDisconnected(ScreenId screenId, std::shared_ptr<AppExecFwk::EventHandler> handler)
{
    ScreenId vsyncEnabledScreenId = JudgeVSyncEnabledScreenWhileHotPlug(screenId, false);
    RegSetScreenVsyncEnabledCallbackForRenderService(vsyncEnabledScreenId, handler);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = physicalScreens_.find(screenId);
        if (it != physicalScreens_.end()) {
            physicalScreens_.erase(it);
        }
        if (rsVSyncDistributor_ != nullptr) {
            rsVSyncDistributor_->SetPhysicalScreenNum(physicalScreens_.size());
        }
    }
}

void RSVsyncManager::OnScreenPropertyChanged(ScreenId screenId, ScreenPropertyType type,
    const sptr<ScreenPropertyBase>& property, std::shared_ptr<AppExecFwk::EventHandler> handler, bool isFoldScreen)
{
    if (type == ScreenPropertyType::POWER_STATUS) {
        auto prop = static_cast<ScreenProperty<uint32_t>*>(property.GetRefPtr());
        if (!prop) {
            return;
        }
        auto status = static_cast<ScreenPowerStatus>(prop->Get());
        if (vsyncSampler_ != nullptr) {
            vsyncSampler_->ProcessVSyncScreenIdWhilePowerStatusChanged(screenId, status, handler, isFoldScreen);
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (rsVSyncDistributor_ == nullptr) {
                return;
            }
            auto it = physicalScreens_.find(screenId);
            if (status == ScreenPowerStatus::POWER_STATUS_ON) {
                if (it == physicalScreens_.end()) {
                    physicalScreens_.insert(screenId);
                    rsVSyncDistributor_->SetPhysicalScreenNum(physicalScreens_.size());
                }
            } else if (status == ScreenPowerStatus::POWER_STATUS_OFF) {
                if (it != physicalScreens_.end()) {
                    physicalScreens_.erase(it);
                    rsVSyncDistributor_->SetPhysicalScreenNum(physicalScreens_.size());
                }
            }
        }
    }
}

VsyncError RSVsyncManager::AddRSVsyncConnection(const sptr<VSyncConnection>& connection, ScreenId screenId)
{
    (void)screenId;
    if (rsVSyncDistributor_ != nullptr) {
        return rsVSyncDistributor_->AddConnection(connection);
    }
    return VSYNC_ERROR_NULLPTR;
}

sptr<VSyncConnection> RSVsyncManager::CreateRSVSyncConnection(std::string name, const sptr<IRemoteObject>& token,
    ScreenId screenId)
{
    (void)screenId;
    auto conn = new VSyncConnection(rsVSyncDistributor_, name, token);
    return conn;
}

void RSVsyncManager::RegSetScreenVsyncEnabledCallbackForRenderService(ScreenId vsyncEnabledScreenId,
    std::shared_ptr<AppExecFwk::EventHandler> handler)
{
    if (vsyncSampler_ != nullptr) {
        vsyncSampler_->RegSetScreenVsyncEnabledCallbackForRenderService(vsyncEnabledScreenId, handler);
    }
}

uint64_t RSVsyncManager::JudgeVSyncEnabledScreenWhileHotPlug(ScreenId screenId, bool connected)
{
    if (vsyncSampler_ != nullptr) {
        return vsyncSampler_->JudgeVSyncEnabledScreenWhileHotPlug(screenId, connected);
    }
    return INVALID_SCREEN_ID;
}

sptr<IVSyncManagerAgent> RSVsyncManager::GetVsyncManagerAgent()
{
    return rsVsyncManagerAgent_;
}

sptr<VSyncDistributor> RSVsyncManager::GetVsyncAppDistributor(ScreenId screenId)
{
    (void)screenId;
    return appVSyncDistributor_;
}

sptr<VSyncDistributor> RSVsyncManager::GetVsyncRSDistributor(ScreenId screenId)
{
    (void)screenId;
    return rsVSyncDistributor_;
}

sptr<VSyncGenerator> RSVsyncManager::GetVsyncGenerator(ScreenId screenId)
{
    (void)screenId;
    return vsyncGenerator_;
}

sptr<VSyncController> RSVsyncManager::GetVsyncRSController(ScreenId screenId)
{
    (void)screenId;
    return rsVSyncController_;
}

sptr<VSyncController> RSVsyncManager::GetVsyncAppController(ScreenId screenId)
{
    (void)screenId;
    return appVSyncController_;
}

sptr<VSyncSampler> RSVsyncManager::GetVsyncSampler(ScreenId screenId)
{
    (void)screenId;
    return vsyncSampler_;
}
} // namespace Rosen
} // namespace OHOS

