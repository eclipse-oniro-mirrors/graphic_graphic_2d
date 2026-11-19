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

#ifndef RENDER_SERVICE_BASE_RENDER_RS_FILTER_CACHE_PLANNER_H
#define RENDER_SERVICE_BASE_RENDER_RS_FILTER_CACHE_PLANNER_H
#include <atomic>
#include <condition_variable>
#include <string>
#include "common/rs_macros.h"
#include "common/rs_rect.h"
#include "feature/filter_cache_manager/rs_filter_cache_params.h"
#include "pipeline/rs_dirty_region_manager.h"
#include "pipeline/rs_paint_filter_canvas.h"
#include "render/rs_filter.h"
#include "utils/rect.h"
namespace OHOS {
namespace Rosen {
class RSDrawingFilter;
class RSHpaeFilterCacheManager;

// Planning-side state of the filter cache: staging flags written by the main thread, cache
// update interval and per-frame clear decisions. It is held directly by RSFilterDrawable and
// written on the main thread. Data exchange with the cache store (RSFilterCacheManager) is
// done through FilterCacheContext and StoreFeedback, the planner is not visible to the store.
class RSB_EXPORT RSFilterCachePlanner final {
public:
    RSFilterCachePlanner();
    ~RSFilterCachePlanner();
    RSFilterCachePlanner(const RSFilterCachePlanner&) = delete;
    RSFilterCachePlanner(const RSFilterCachePlanner&&) = delete;
    RSFilterCachePlanner& operator=(const RSFilterCachePlanner&) = delete;
    RSFilterCachePlanner& operator=(const RSFilterCachePlanner&&) = delete;

    bool IsForceUseFilterCache() const;
    void MarkFilterForceUseCache(bool forceUseCache = true);
    bool IsForceClearFilterCache() const;
    void MarkFilterForceClearCache();
    void RecordFilterInfos(const std::shared_ptr<RSFilter>& rsFilter);
    void SetNodeInfo(NodeId nodeId, const std::string& nodeName);
    void MarkFilterRegionChanged();
    void MarkFilterRegionInteractWithDirty();
    void MarkForceClearCacheWithLastFrame();
    void MarkFilterRegionIsLargeArea();
    bool CheckAndUpdateAIBarCacheStatus(bool intersectHwcDamage);
    void MarkEffectNode();
    void MarkNeedClearFilterCache(NodeId nodeId);
    bool NeedPendingPurge() const;
    bool IsSkippingFrame() const;
    void MarkRotationChanged();
    void MarkNodeIsOccluded(bool isOcclude);
    bool WouldDrawLargeAreaBlur();
    bool WouldDrawLargeAreaBlurPrecisely();

    // Return true if the interval is successfully reduced, return false otherwise.
    bool ReduceCacheUpdateInterval();
    bool ReduceCacheUpdateIntervalIfPendingPurge();

    // Reset the staging params for the next frame, called after the store feedback is applied.
    void OnSyncStagingParams();

    // Build the per-frame context to hand over to the cache store during OnSync.
    FilterCacheContext BuildCacheContext() const
    {
        return context_;
    }

    // Apply the last frame feedback built by the cache store.
    void ApplyStoreFeedback(const StoreFeedback& storeFeedback)
    {
        storeFeedback_ = storeFeedback;
    }

    // Whether the cache store cleared the hpae cache in the last frame.
    bool LastHpaeClearCache() const
    {
        return storeFeedback_.lastHpaeClearCache;
    }

    RSFilter::FilterType GetFilterType() const
    {
        return context_.filterType;
    }

    void MarkInForegroundFilterAndCheckNeedForceClearCache(NodeId offscreenCanvasNodeId);
    bool IsFilterCacheValid() const;
    void MarkDebugEnabled()
    {
        debugEnabled_ = true;
    }
    inline int32_t GetNodeFilterApsRate() const
    {
        return nodeFilterApsRate_;
    }
    inline void SetNodeFilterApsRate(int32_t nodeApsRate)
    {
        nodeFilterApsRate_ = nodeApsRate;
    }

    inline int32_t GetNodeFilterAppRate() const
    {
        return nodeFilterAppRate_;
    }
    inline void SetNodeFilterAppRate(int32_t nodeAppRate)
    {
        nodeFilterAppRate_ = nodeAppRate;
    }

    static void SetCurrentVsyncRefreshRate(uint32_t rate);
    static uint32_t GetCurrentVsyncRefreshRate();

    int CalApsCacheUpdateInterval(int cacheUpdateInterval_tmp, int32_t nodeTargetRate);

private:
    void UpdateFlags(FilterCacheType type, bool cacheValid);

    // per-frame planning state, see the struct definitions above
    FilterCacheContext context_;
    StoreFeedback storeFeedback_;
    FilterCacheStagingParams stagingParams_;

    // flags for clearing filter cache
    uint32_t stagingCachedFilterHash_ = 0;
    bool stagingIsAIBarInteractWithHWC_ = false;

    // force cache with cacheUpdateInterval_
    bool stagingIsLargeArea_ = false;
    bool canSkipFrame_ = false;

    // Cache age, used to determine if we can delay the cache update.
    int cacheUpdateInterval_ = 0;
    // whether we need to purge the cache after this frame.
    bool pendingPurge_ = false;

    // last offscreenNodeId_ value
    NodeId lastOffscreenNodeId_ = INVALID_NODEID;
    bool lastStagingFilterInteractWithDirty_ = false;
    bool debugEnabled_ = false;

    int nodeFilterApsRate_ = INVALID_FILTER_RATE;
    int nodeFilterAppRate_ = INVALID_FILTER_RATE;
    int nodeFilterRate_ = INVALID_FILTER_RATE;

    // node identity, for perf reporting and tracing
    NodeId nodeId_ = INVALID_NODEID;
    std::string nodeName_;

    static std::atomic<uint32_t> currentVsyncRefreshRate_;
};
}   // namespace Rosen
}   // namespace OHOS

#endif  // RENDER_SERVICE_BASE_RENDER_RS_FILTER_CACHE_PLANNER_H
