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

#include "dvsync_delay.h"

namespace OHOS {
namespace Rosen {

DVSyncDelay& DVSyncDelay::Instance()
{
    static DVSyncDelay instance;
    return instance;
}

void DVSyncDelay::ToDelay(const Callback& callback, const std::string&, int32_t)
{
    // No delay is applied in the mock; run the task immediately.
    if (callback != nullptr) {
        callback();
    }
}

void DVSyncDelay::SetTouchEvent(int32_t) {}
void DVSyncDelay::UpdateDelayInfo() {}
bool DVSyncDelay::GetDelaySwitch() { return false; }

}  // namespace Rosen
}  // namespace OHOS
