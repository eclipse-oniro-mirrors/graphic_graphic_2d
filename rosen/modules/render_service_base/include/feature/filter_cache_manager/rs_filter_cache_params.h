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

#ifndef RENDER_SERVICE_BASE_RENDER_RS_FILTER_CACHE_PARAMS_H
#define RENDER_SERVICE_BASE_RENDER_RS_FILTER_CACHE_PARAMS_H

#include "common/rs_common_def.h"
#include "render/rs_filter.h"

namespace OHOS {
namespace Rosen {

// Per-frame conditions of the filter cache: written by the main thread, synced to the render
// side during OnSync and consumed by the cache store (RSFilterCacheManager) while drawing.
struct FilterCacheContext {
    bool forceUseCache = false;
    bool filterHashChanged = false;
    bool forceClearCacheForLastFrame = false;
    bool isEffectNode = false;
    bool isSkipFrame = false;
    FilterCacheType clearType = FilterCacheType::NONE;
    NodeId offscreenNodeId = INVALID_NODEID;
    bool filterRegionChanged = false;
    bool filterInteractWithDirty = false;
    RSFilter::FilterType filterType = RSFilter::NONE;
    bool isOccluded = false;
};

// Results of the last frame fed back from the cache store to the next frame's planning.
// lastCacheType is held by the planner, lastHpaeClearCache by the cache manager.
struct StoreFeedback {
    FilterCacheType lastCacheType = FilterCacheType::NONE;
    bool lastHpaeClearCache = false;
};

// Staging-thread local planning parameters, never synced to the render side.
struct FilterCacheStagingParams {
    bool rotationChanged = false;
    bool isFilterCacheValid = false;   // cache status in current frame
    bool forceClearCache = false;
};

} // namespace Rosen
} // namespace OHOS

#endif // RENDER_SERVICE_BASE_RENDER_RS_FILTER_CACHE_PARAMS_H
