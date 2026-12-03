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

#ifndef RENDER_SERVICE_BASE_EFFECT_RS_FRAME_CACHE_LEVEL_H
#define RENDER_SERVICE_BASE_EFFECT_RS_FRAME_CACHE_LEVEL_H

#include <cstdint>
#include <string>
#include <vector>

namespace OHOS {
namespace Rosen {

enum class RSFrameCacheLevel : int32_t {
    NONE = 0,
    PER_EFFECT = 1,
    CONTAINER = 2,
};

enum class RSFrameSkipMode : int32_t {
    NONE = 0,
    ON_PARAM_SAME = 1,
    FIXED_RATE = 2,
};

struct RSFrameSkipPolicy {
    RSFrameSkipMode mode = RSFrameSkipMode::NONE;
    // Expected refresh rate in fps; <= 0 means unset (no rate-based skipping).
    int32_t targetRate = 0;
};

struct RSPerEffectCachePolicy {
    // GEFrameCacheStore effect key (filter type + chain index), fixed at sync time;
    // empty when no matching chained filter.
    std::string key;
    RSFrameSkipPolicy policy {};
};

struct RSShaderCacheConfig {
    // Policy of the (last) CONTAINER-level effect.
    RSFrameSkipPolicy containerPolicy {};
    // One entry per effect in the chain, aligned with the container's filter order.
    // Empty means CONTAINER mode: RefreshCacheSkipInterval branches on this to refresh
    // the container-level policy instead of per-effect entries.
    std::vector<RSPerEffectCachePolicy> perEffectPolicies;
};

} // namespace Rosen
} // namespace OHOS

#endif // RENDER_SERVICE_BASE_EFFECT_RS_FRAME_CACHE_LEVEL_H
