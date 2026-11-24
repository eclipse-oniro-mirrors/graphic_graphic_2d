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

#ifndef RENDER_SERVICE_BASE_FEATURE_FILTER_CACHE_MANAGER_RS_FILTER_CACHE_PLANNER_H
#define RENDER_SERVICE_BASE_FEATURE_FILTER_CACHE_MANAGER_RS_FILTER_CACHE_PLANNER_H

#include <memory>
#include <string>

#include "feature/filter_cache_manager/rs_filter_cache_params.h"
#include "feature/filter_cache_manager/rs_filter_skip_frame_controller.h"
#include "render/rs_filter.h"

namespace OHOS {
namespace Rosen {

class RSDrawingFilter;

// Staging-phase cache planner. It is the decision authority for filter-cache
// usage on the main thread: it collects the per-frame validity signals (Mark* APIs),
// runs the explicit cache state machine together with the skip-frame strategy,
// and plans the resulting FilterCacheContext that the render-phase RSFilterCacheManager
// consumes at sync time. StoreFeedback flows back from the render phase so the
// next frame is planned against the cache that actually exists.
//
// This class is used exclusively on the main thread. All methods
// are non-thread-safe and must be called from the same thread.
class RSB_EXPORT RSFilterCachePlanner final {
public:
    RSFilterCachePlanner();
    ~RSFilterCachePlanner();
    RSFilterCachePlanner(const RSFilterCachePlanner&) = delete;
    RSFilterCachePlanner& operator=(const RSFilterCachePlanner&) = delete;

    // Collects the per-frame validity signals
    void RecordNodeInfos(NodeId nodeId, const std::string& nodeName);
    void RecordFilterInfos(const std::shared_ptr<RSFilter>& rsFilter);

    void MarkFilterRegionChanged();
    void MarkFilterRegionIsLargeArea(int width, int height);
    void MarkFilterBelowDirty();
    void MarkRotationChanged();
    void MarkFilterForceClearCache();
    void MarkForceClearCacheWithLastFrame();
    void MarkOffscreenAndCheckForceClearCache(NodeId offscreenCanvasNodeId);
    void MarkFilterForceUseCache(bool forceUseCache = true);
    void MarkEffectNode();

    // Status or Info Queries
    bool IsFilterCacheValid() const;
    bool IsForceUseFilterCache() const;
    bool IsForceClearFilterCache() const;
    bool IsSkippingFrame() const;
    bool IsPendingPurge() const;
    bool IsDrawLargeAreaBlur();
    bool IsDrawLargeAreaBlurPrecisely();
    bool IsLastHpaeClearCache() const { return storeFeedback_.lastHpaeClearCache; }
    RSFilter::FilterType GetFilterType() const { return filterType_; }

    // AIBar-specific adaption
    bool MarkAIBarCacheStatus(bool intersectHwcDamage);
    // Reduce the AIBar cache update interval; returns true if reduced.
    bool MarkAIBarForceReduceInterval(bool intersectHwcDamage);
    bool IsAIBarFilter() const
    {
        return cacheContext_.cachePolicy == FilterCachePolicy::AIBAR;
    }

    // Per-node target rate (APS/App), forwarded to the skip-frame controller.
    void SetNodeFilterApsRate(int32_t nodeApsRate);
    void SetNodeFilterAppRate(int32_t nodeAppRate);

    void ResolveCacheState(NodeId nodeId);

    // ------------------------------ Sync API ------------------------------ //
    FilterCacheContext BuildCacheContext() const;
    void ApplyStoreFeedback(const StoreFeedback& storeFeedback);
    void ResetStagingFlags();

private:
    FilterCacheState ComputeNextState() const;
    bool NeedClearBoth() const;
    void UpdateFlags(FilterClearType type, bool cacheValid);

    NodeId nodeId_ = INVALID_NODEID;
    std::string nodeName_;

    // Persists across frames.
    uint32_t cachedFilterHash_ = 0;
    NodeId lastOffscreenNodeId_ = INVALID_NODEID;
    std::shared_ptr<RSDrawingFilter> filter_; // Only update when the filter slot is dirty.
    RSFilter::FilterType filterType_ = RSFilter::NONE;

    FilterCacheStagingParams stagingParams_; // Reset by ResetStagingFlags.
    FilterCacheContext cacheContext_; // Reset by ResetStagingFlags, except cachePolicy which persists.
    StoreFeedback storeFeedback_;

    RSFilterSkipFrameController skipFrameController_;
};

}   // namespace Rosen
}   // namespace OHOS

#endif  // RENDER_SERVICE_BASE_FEATURE_FILTER_CACHE_MANAGER_RS_FILTER_CACHE_PLANNER_H