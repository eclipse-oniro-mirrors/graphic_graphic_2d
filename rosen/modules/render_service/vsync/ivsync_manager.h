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

#ifndef VSYNC_IVSYNC_MANAGER_H
#define VSYNC_IVSYNC_MANAGER_H

#include <memory>
#include <refbase.h>
#include "graphic_common.h"
#include "screen_manager/screen_types.h"

namespace OHOS {
class IRemoteObject;
namespace AppExecFwk {
class EventHandler;
}
}

namespace OHOS {
namespace Rosen {

class IVSyncManagerAgent;
class IVSyncHandle;
class RSScreenManager;
class VSyncController;
class VSyncGenerator;
class VSyncSampler;
class VSyncDistributor;
class VSyncConnection;
class ScreenPropertyBase;
enum class ScreenPropertyType : uint32_t;

class IVSyncManager : public RefBase {
public:
    virtual bool init(sptr<RSScreenManager> screenManager, bool isMultiProcessMode = false) = 0;
    virtual sptr<IVSyncManagerAgent> GetVsyncManagerAgent() = 0;
    virtual sptr<VSyncGenerator> GetVsyncGenerator(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual sptr<VSyncSampler> GetVsyncSampler(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual sptr<VSyncDistributor> GetVsyncRSDistributor(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual sptr<VSyncDistributor> GetVsyncAppDistributor(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual sptr<VSyncController> GetVsyncRSController(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual sptr<VSyncController> GetVsyncAppController(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual ScreenId OnScreenConnected(ScreenId screenId, std::shared_ptr<AppExecFwk::EventHandler> handler) = 0;
    virtual void OnScreenDisconnected(ScreenId screenId, std::shared_ptr<AppExecFwk::EventHandler> handler) = 0;
    virtual void OnScreenPropertyChanged(ScreenId screenId, ScreenPropertyType type,
        const sptr<ScreenPropertyBase>& property, std::shared_ptr<AppExecFwk::EventHandler> handler,
        bool isFoldScreen) = 0;
    virtual VsyncError AddRSVsyncConnection(const sptr<VSyncConnection>& connection,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual sptr<VSyncConnection> CreateRSVSyncConnection(std::string name,
        const sptr<IRemoteObject>& token = nullptr,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
};

} // namespace Rosen
} // namespace OHOS

#endif // VSYNC_IVSYNC_MANAGER_H
