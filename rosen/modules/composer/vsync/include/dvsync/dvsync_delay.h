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

#ifndef DVSYNC_DELAY_H
#define DVSYNC_DELAY_H

#include <string>

#include "event_handler.h"

namespace OHOS {
namespace Rosen {
class DVSyncDelay {
public:
    static DVSyncDelay& Instance();
    using Callback = AppExecFwk::InnerEvent::Callback;
    bool IsDelayLibInitialized() { return false; }
    void ToDelay(const Callback &callback, const std::string& name, int32_t fd);
    void SetTouchEvent(int32_t touchType);
    void UpdateDelayInfo();
    bool GetDelaySwitch();
};
}  // namespace Rosen
}  // namespace OHOS
#endif
