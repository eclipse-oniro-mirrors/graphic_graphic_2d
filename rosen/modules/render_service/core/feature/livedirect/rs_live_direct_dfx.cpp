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

#include "feature/livedirect/rs_live_direct_dfx.h"

#include "platform/common/rs_log.h"
#include "rs_trace.h"

namespace OHOS {
namespace Rosen {

RSLiveDirectDfx& RSLiveDirectDfx::Instance()
{
    static RSLiveDirectDfx instance;
    return instance;
}

std::shared_ptr<RSLiveDirectScreenStats> RSLiveDirectDfx::GetOrCreateStats(ScreenId screenId)
{
    std::lock_guard<std::mutex> lock(statsMutex_);
    auto it = screenStats_.find(screenId);
    if (it == screenStats_.end()) {
        auto stats = std::make_shared<RSLiveDirectScreenStats>();
        screenStats_[screenId] = stats;
        return stats;
    }
    return it->second;
}

void RSLiveDirectDfx::OnBufferAvailable(ScreenId screenId)
{
    // Hold a strong reference so a concurrent EraseStats (OnExit/OnScreenDestroyed)
    // cannot free the stats while we are incrementing it.
    auto stats = GetOrCreateStats(screenId);
    if (stats == nullptr) {
        return;
    }
    uint32_t count = stats->bufferCount.fetch_add(1, std::memory_order_relaxed) + 1;
    RS_TRACE_NAME_FMT("LiveDirect::OnBufferAvailable screenId=%" PRIu64 " bufferCount=%" PRIu32,
        screenId, count);
}

void RSLiveDirectDfx::OnEnter(ScreenId screenId)
{
    RS_TRACE_NAME_FMT("LiveDirect::OnEnter screenId=%" PRIu64, screenId);
    RS_LOGI("RSLiveDirectDfx::OnEnter screenId:%{public}" PRIu64, screenId);
}

void RSLiveDirectDfx::OnExit(ScreenId screenId)
{
    RS_TRACE_NAME_FMT("LiveDirect::OnExit screenId=%" PRIu64, screenId);
    RS_LOGI("RSLiveDirectDfx::OnExit screenId:%{public}" PRIu64, screenId);
    EraseStats(screenId);
}

void RSLiveDirectDfx::EraseStats(ScreenId screenId)
{
    std::lock_guard<std::mutex> lock(statsMutex_);
    screenStats_.erase(screenId);
}

} // namespace Rosen
} // namespace OHOS
