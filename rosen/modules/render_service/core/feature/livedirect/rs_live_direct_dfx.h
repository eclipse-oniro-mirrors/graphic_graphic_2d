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

#ifndef RS_LIVE_DIRECT_DFX_H
#define RS_LIVE_DIRECT_DFX_H

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <unordered_map>

#include "common/rs_common_def.h"
#include "feature/livedirect/rs_live_direct_types.h"

namespace OHOS {
namespace Rosen {

struct RSLiveDirectScreenStats {
    std::atomic<uint32_t> bufferCount{0};
};

class RSLiveDirectDfx {
public:
    static RSLiveDirectDfx& Instance();

    void OnBufferAvailable(ScreenId screenId);
    void OnEnter(ScreenId screenId);
    void OnExit(ScreenId screenId);
    void EraseStats(ScreenId screenId);

private:
    RSLiveDirectDfx() = default;
    ~RSLiveDirectDfx() = default;

    RSLiveDirectDfx(const RSLiveDirectDfx&) = delete;
    RSLiveDirectDfx& operator=(const RSLiveDirectDfx&) = delete;

    // Returns a shared_ptr so the stats object stays alive even if another thread erases
    // its map entry (OnExit/OnScreenDestroyed) while OnBufferAvailable still uses it.
    std::shared_ptr<RSLiveDirectScreenStats> GetOrCreateStats(ScreenId screenId);

    mutable std::mutex statsMutex_;
    std::unordered_map<ScreenId, std::shared_ptr<RSLiveDirectScreenStats>> screenStats_;
};

} // namespace Rosen
} // namespace OHOS

#endif // RS_LIVE_DIRECT_DFX_H
