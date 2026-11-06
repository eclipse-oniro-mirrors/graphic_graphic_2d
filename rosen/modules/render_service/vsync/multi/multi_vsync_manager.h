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

#ifndef RS_MULTI_VSYNC_MANAGER_H
#define RS_MULTI_VSYNC_MANAGER_H

#include <map>
#include <unordered_set>
#include <vector>
#include "ivsync_manager.h"
#include "vsync_handle.h"
#include "multi_vsync_manager_agent.h"
#include "screen_manager/rs_screen_manager.h"

namespace OHOS {
namespace Rosen {

class RSMultiVsyncManager : public IVSyncManager {
public:
    RSMultiVsyncManager();
    ~RSMultiVsyncManager();

    bool init(sptr<RSScreenManager> screenManager, bool isMultiProcessMode = false);

    sptr<VSyncDistributor> GetVsyncAppDistributor(ScreenId screenId = INVALID_SCREEN_ID);
    sptr<VSyncDistributor> GetVsyncRSDistributor(ScreenId screenId = INVALID_SCREEN_ID);
    sptr<VSyncGenerator> GetVsyncGenerator(ScreenId screenId = INVALID_SCREEN_ID);
    sptr<VSyncController> GetVsyncRSController(ScreenId screenId = INVALID_SCREEN_ID);
    sptr<VSyncController> GetVsyncAppController(ScreenId screenId = INVALID_SCREEN_ID);
    sptr<VSyncSampler> GetVsyncSampler(ScreenId screenId = INVALID_SCREEN_ID);
    ScreenId OnScreenConnected(ScreenId screenId, std::shared_ptr<AppExecFwk::EventHandler> handler);
    void OnScreenDisconnected(ScreenId screenId, std::shared_ptr<AppExecFwk::EventHandler> handler);
    void OnScreenPropertyChanged(ScreenId screenId, ScreenPropertyType type, const sptr<ScreenPropertyBase>& property,
        std::shared_ptr<AppExecFwk::EventHandler> handler, bool isFoldScreen);
    sptr<IVSyncHandle> GetHandle(ScreenId screenId = INVALID_SCREEN_ID);
    sptr<IVSyncHandle> FindHandle(ScreenId screenId);
    sptr<VSyncDistributor> FindVsyncAppDistributor(ScreenId screenId);
    std::vector<ScreenId> GetAllScreenIds() const;
    VsyncError AddRSVsyncConnection(const sptr<VSyncConnection>& connection,
        ScreenId screenId = INVALID_SCREEN_ID);
    sptr<VSyncConnection> CreateRSVSyncConnection(std::string name, const sptr<IRemoteObject>& token = nullptr,
        ScreenId screenId = INVALID_SCREEN_ID);
    sptr<IVSyncManagerAgent> GetVsyncManagerAgent();
    VsyncError MigrateAppVsyncConnection(const sptr<VSyncConnection>& connection,
        ScreenId targetScreenId);
    VsyncError AddAppVsyncConnection(const sptr<VSyncConnection>& connection,
        const VSyncConnParam& param);

private:
    bool VsyncComponentInit(bool isMultiProcessMode = false);
    void RegisterSamplerCallbacks(const sptr<VSyncSampler>& sampler);
    void RegSetScreenVsyncEnabledCallbackForRenderService(ScreenId vsyncEnabledScreenId,
        std::shared_ptr<AppExecFwk::EventHandler> handler);
    sptr<RSVsyncHandle> GetHandleImpl(ScreenId screenId = INVALID_SCREEN_ID);
    sptr<RSVsyncHandle> GetHandleImplLocked(ScreenId screenId = INVALID_SCREEN_ID);
    sptr<RSVsyncHandle> FindHandleImplLocked(ScreenId screenId);
    std::string GetScreenIdsString();
    void HandlePowerStatusChanged(ScreenId id, const sptr<ScreenPropertyBase>& property,
        std::shared_ptr<AppExecFwk::EventHandler> handler, bool isFoldScreen);
    void HandleMainScreenPropertyChanged(ScreenId id, const sptr<ScreenPropertyBase>& property);

    VsyncError AddConnectionLocked(const sptr<VSyncConnection>& connection,
        const sptr<VSyncDistributor>& distributor, uint64_t windowNodeId);

    bool HasOtherMainScreenLocked(ScreenId screenId) const;
    void PromoteMainScreenLocked(ScreenId screenId);
    void DemoteMainScreenLocked(ScreenId screenId);
    void MigrateConnectionsOnDisconnectLocked(ScreenId disconnectedScreenId);

    void MigrateAllConnectionsLocked(const sptr<RSVsyncHandle>& srcHandle,
        const sptr<RSVsyncHandle>& dstHandle);
    void MigrateAllRSConnectionsLocked(const sptr<RSVsyncHandle>& srcHandle,
        const sptr<RSVsyncHandle>& dstHandle);
    void MigrateAllAppConnectionsLocked(const sptr<RSVsyncHandle>& srcHandle,
        const sptr<RSVsyncHandle>& dstHandle);
    void MigrateAllAppConnectionsLocked(ScreenId srcScreenId, ScreenId dstScreenId);
    void SwapAllAppConnectionsLocked(ScreenId srcScreenId, ScreenId dstScreenId);
    void MigrateFloatingAppConnectionsLocked(ScreenId srcScreenId, ScreenId dstScreenId);
    void MigrateFloatingAppConnectionsLocked(const sptr<VSyncDistributor>& srcDistributor,
        const sptr<VSyncDistributor>& dstDistributor);
    void MigrateAllConnectionsLocked(const sptr<VSyncDistributor>& srcDistributor,
        const sptr<VSyncDistributor>& dstDistributor);
    VsyncError MigrateAppVsyncConnectionLocked(const sptr<VSyncConnection>& connection,
        const sptr<VSyncDistributor>& dstDistributor);

    void DestroyVsyncHandleLocked(const sptr<RSVsyncHandle>& handle);
    void SetPhysicalScreenNumOnAllHandlesLocked();
    void HandleResolutionRefreshRateChanged(ScreenId id, const sptr<ScreenPropertyBase>& property);

    static std::string PropertyToString(ScreenPropertyType type, const sptr<ScreenPropertyBase>& property);

    sptr<RSScreenManager> screenManager_ = nullptr;
    sptr<RSMultiVsyncManagerAgent> rsVsyncManagerAgent_ = nullptr;
    ScreenId mainScreenId_ = INVALID_SCREEN_ID;
    ScreenId prevMainScreenId_ = INVALID_SCREEN_ID;
    sptr<RSVsyncHandle> nullVsyncHandle_;
    std::map<ScreenId, sptr<RSVsyncHandle>> vsyncHandles_;
    mutable std::mutex mutex_;
    std::unordered_set<ScreenId> physicalScreens_;
    bool isMultiProcessMode_ = false;
};

} // namespace Rosen
} // namespace OHOS
#endif // RS_MULTI_VSYNC_MANAGER_H
