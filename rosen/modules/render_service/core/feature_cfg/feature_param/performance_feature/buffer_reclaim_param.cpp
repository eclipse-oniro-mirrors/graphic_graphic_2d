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

#include "buffer_reclaim_param.h"
#include "platform/common/rs_system_properties.h"
#include "rs_trace.h"

namespace OHOS::Rosen {

BufferReclaimParam& BufferReclaimParam::GetInstance()
{
    static BufferReclaimParam instance;
    return instance;
}

bool BufferReclaimParam::IsBufferReclaimEnable() const
{
    // BufferReclaimEnabled is configured on: enable only in PC mode, disable in other mode
    bool isPcMode = RSSystemProperties::GetSceneBoardIsPcMode();
    bool isEnabled = isBufferReclaimEnable_ && isPcMode;
    RS_TRACE_NAME_FMT("BufferReclaim isEnabled:%d, xmlConfigured:%d, isPcMode:%d",
        isEnabled ? 1 : 0, isBufferReclaimEnable_ ? 1 : 0, isPcMode ? 1 : 0);
    return isEnabled;
}

void BufferReclaimParam::SetBufferReclaimEnable(bool enable)
{
    isBufferReclaimEnable_ = enable;
}
} // namespace OHOS::Rosen