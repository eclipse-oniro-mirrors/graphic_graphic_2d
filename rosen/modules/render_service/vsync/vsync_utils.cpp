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

#include "vsync_utils.h"

#include <cstdint>
#include <utility>
#include <vector>

#include "dvsync_param.h"
#include "hgm_core.h"
#include "vsync_distributor.h"

namespace OHOS {
namespace Rosen {

DVSyncFeatureParam RSVsyncUtils::InitDVSyncParams(bool isMultiProcessMode)
{
    std::vector<bool> switchParams = {
        DVSyncParam::IsDVSyncEnable() && !isMultiProcessMode,
        DVSyncParam::IsUiDVSyncEnable() && !isMultiProcessMode,
        DVSyncParam::IsNativeDVSyncEnable() && !isMultiProcessMode,
        DVSyncParam::IsAdaptiveDVSyncEnable() && !isMultiProcessMode,
    };
    std::vector<uint32_t> bufferCountParams = {
        DVSyncParam::GetUiBufferCount(),
        DVSyncParam::GetRsBufferCount(),
        DVSyncParam::GetNativeBufferCount(),
        DVSyncParam::GetWebBufferCount(),
    };
    auto adaptiveConfigs = DVSyncParam::GetAdaptiveConfig();
    DVSyncFeatureParam dvsyncParam = {
        std::move(switchParams),
        std::move(bufferCountParams),
        std::move(adaptiveConfigs)
    };
    return dvsyncParam;
}

bool RSVsyncUtils::IsHgmManagedScreen(ScreenId screenId)
{
    if (screenId == INVALID_SCREEN_ID) {
        return false;
    }
    auto screen = HgmCore::Instance().GetScreen(screenId);
    return screen != nullptr && screen->GetSelfOwnedScreenFlag();
}

} // namespace Rosen
} // namespace OHOS
