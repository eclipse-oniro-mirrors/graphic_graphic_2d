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

#ifndef RS_COMMON_EVENT_SERVICE_LISTENER_H
#define RS_COMMON_EVENT_SERVICE_LISTENER_H

#include "system_ability_status_change_stub.h"

namespace OHOS {
namespace Rosen {
class RSCommonEventServiceListener : public SystemAbilityStatusChangeStub {
public:
    RSCommonEventServiceListener(const std::string& threadName, const std::string& pid,
        const std::string& tid) : threadName_(threadName), pid_(pid), tid_(tid) {}
    virtual ~RSCommonEventServiceListener() = default;
    void OnAddSystemAbility(int32_t systemAbilityId, const std::string& deviceId) override;
    void OnRemoveSystemAbility(int32_t systemAbilityId, const std::string& deviceId) override;

private:
    std::string threadName_ = "";
    std::string pid_ = "";
    std::string tid_ = "";
};
} // namespace Rosen
} // namespace OHOS
#endif