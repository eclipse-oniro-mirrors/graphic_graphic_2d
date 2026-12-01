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

#ifndef RENDER_SERVICE_BASE_FEATURE_FILTER_CACHE_MANAGER_RS_FILTER_CACHE_PARAMS_H
#define RENDER_SERVICE_BASE_FEATURE_FILTER_CACHE_MANAGER_RS_FILTER_CACHE_PARAMS_H

#include <sstream>
#include <string>

#include "common/rs_common_def.h"
#include "render/rs_filter.h"

namespace OHOS {
namespace Rosen {

// Rotation forces a shorter skip-frame interval (1 frame) to avoid visible lag.
constexpr int ROTATION_CACHE_UPDATE_INTERVAL = 1;

// AIBAR uses a fixed cache update interval to amortise regeneration cost.
constexpr int AIBAR_CACHE_UPDATE_INTERVAL = 6;

// Where the current cache update interval came from. Resolved once per cache-invalid frame.
enum class CacheIntervalSource : uint8_t {
    NONE = 0,
    FILTER_POLICY,
    NODE_RATE,
    ROTATION,
};

struct CacheIntervalPlan {
    CacheIntervalSource source = CacheIntervalSource::FILTER_POLICY;
    int frames = 0;
};

// Per-node cache update budget: the remaining frames until the next forced
// refresh plus the source that produced it.
class CacheUpdateBudget {
public:
    void Set(CacheIntervalSource source, int frames)
    {
        source_ = source;
        remaining_ = frames;
    }

    void Tick()
    {
        if (remaining_ > 0) {
            remaining_--;
        }
    }

    void ForceExhaust()
    {
        remaining_ = 0;
    }

    void Reset()
    {
        remaining_ = 0;
        source_ = CacheIntervalSource::NONE;
    }

    bool HasRemaining() const { return remaining_ > 0; }
    bool IsExhausted() const { return remaining_ <= 0; }
    bool IsLastFrame() const { return remaining_ == 1; }
    int GetRemaining() const { return remaining_; }
    CacheIntervalSource Source() const { return source_; }

private:
    int remaining_ = 0;
    CacheIntervalSource source_ = CacheIntervalSource::NONE;
};

enum class FilterCacheType : uint8_t {
    NONE              = 0,
    SNAPSHOT          = 1,
    FILTERED_SNAPSHOT = 2,
    BOTH              = SNAPSHOT | FILTERED_SNAPSHOT,
};

// Describes what to clear (rather than what is cached).
// Used by InvalidateFilterCache parameters, clearType_ members, FilterCacheContext::clearType.
enum class FilterClearType : uint8_t {
    NONE              = 0,
    SNAPSHOT          = 1,
    FILTERED_SNAPSHOT = 2,
    BOTH              = SNAPSHOT | FILTERED_SNAPSHOT,
};

// Explicit states for the filter cache lifecycle
enum class FilterCacheState : uint8_t {
    NO_CACHE, // no valid cache exists (lastCacheType_ == NONE)
    USE_CACHE, // use cache, refresh filtered snapshot if hash changed
    FORCE_USE_CACHE, // forceUseCache: use cache as-is, skip all clearing (including hash changes)
    NEED_CLEAR_BOTH, // both snapshot and filtered snapshot must be cleared
    NEED_CLEAR_FILTERED, // only filtered snapshot must be cleared
};

// Staging -> Render: pure hand-over package produced by
// RSFilterCachePlanner::BuildCacheContext() at sync time and consumed by
// RSFilterCacheManager. It is assembled from FilterCacheStagingParams and is
// not part of the staging accumulator itself. cachePolicy describes the filter
// rather than the frame, so it persists across frames; every other field is
// per-frame evidence.
struct FilterCacheContext {
    bool forceUseCache = false;
    bool filterHashChanged = false;
    bool forceClearCacheForLastFrame = false;
    bool isEffectNode = false;
    bool isSkipFrame = false;
    FilterClearType clearType = FilterClearType::NONE;
    bool filterRegionChanged = false;
    bool filterBelowDirty = false;
    FilterCachePolicyType cachePolicy = FilterCachePolicyType::DEFAULT;
    NodeId offscreenNodeId = INVALID_NODEID;

    std::string Dump() const
    {
        std::ostringstream oss;
        oss << "forceUseCache:" << forceUseCache
            << ", filterHashChanged:" << filterHashChanged
            << ", forceClearCacheForLastFrame:" << forceClearCacheForLastFrame
            << ", isEffectNode:" << isEffectNode
            << ", isSkipFrame:" << isSkipFrame
            << ", clearType:" << static_cast<int>(clearType)
            << ", filterRegionChanged:" << filterRegionChanged
            << ", filterBelowDirty:" << filterBelowDirty
            << ", cachePolicy:" << static_cast<int>(cachePolicy)
            << ", offscreenNodeId:" << offscreenNodeId << "]";
        return oss.str();
    }
};

// Per-frame staging control signals that are not part of the FilterCacheContext
// hand-over package. Owned by RSFilterCachePlanner and reset by
// ResetStagingFlags() after OnSync. The context-bound fields live in the
// planner's dedicated FilterCacheContext member instead.
struct FilterCacheStagingParams {
    bool forceClearCache = false;
    bool rotationChanged = false;
    bool isFilterCacheValid = false;   // cache status in current frame

    std::string Dump() const
    {
        std::ostringstream oss;
        oss << "forceClearCache:" << forceClearCache
            << ", rotationChanged:" << rotationChanged
            << ", isFilterCacheValid:" << isFilterCacheValid << "]";
        return oss.str();
    }
};

// Render -> Staging: feedback from RSFilterCacheManager after rendering, consumed by RSFilterCachePlanner.
struct StoreFeedback {
    FilterCacheType lastCacheType = FilterCacheType::NONE;
    bool lastHpaeClearCache = false;
};

// ------------------------------ Policy decision vocabulary ------------------------------ //
struct RenderReuseDecision {
    bool holdSnapshotAfterClear = false;
    bool suppressHpaeForceUpdate = false;
};

struct SkipFrameDecision {
    bool canSkip = false;
    // Skip interval in frames (0 = no skip). Must be 0 when canSkip is false.
    // The controller's FILTER_POLICY branch additionally gates the interval on
    // the filter's own skip capability.
    int skipInterval = 0;
    std::string reason;
};

// ------------------------------ Phase-local evidence ------------------------------ //
struct SkipFrameEvidence {
    SkipFrameEvidence() = default;
    SkipFrameEvidence(bool largeArea, bool regionChanged)
        : isLargeArea(largeArea), isFilterRegionChanged(regionChanged)
    {}

    bool isLargeArea = false;
    bool isFilterRegionChanged = false;
};

struct RenderReuseEvidence {
    RenderReuseEvidence() = default;
    RenderReuseEvidence(const FilterCacheContext& context, FilterCacheType type)
        : cacheContext(context), cachedType(type)
    {}

    FilterCacheContext cacheContext;
    FilterCacheType cachedType = FilterCacheType::NONE;
};

} // namespace Rosen
} // namespace OHOS

#endif // RENDER_SERVICE_BASE_FEATURE_FILTER_CACHE_MANAGER_RS_FILTER_CACHE_PARAMS_H
