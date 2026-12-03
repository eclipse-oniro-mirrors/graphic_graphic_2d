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

#ifndef RENDER_SERVICE_BASE_FEATURE_FILTER_CACHE_MANAGER_RS_FILTER_SKIP_FRAME_CONTROLLER_H
#define RENDER_SERVICE_BASE_FEATURE_FILTER_CACHE_MANAGER_RS_FILTER_SKIP_FRAME_CONTROLLER_H

#include <atomic>
#include <cstdint>
#include <memory>

#include "feature/filter_cache_manager/rs_filter_cache_params.h"
#include "feature/filter_cache_manager/rs_filter_cache_policy.h"
#include "render/rs_filter.h"

namespace OHOS {
namespace Rosen {

class RSDrawingFilter;

// Encapsulates all skip-frame logic for RSFilterCachePlanner:
// interval countdown, pending-purge tracking, can-skip evaluation,
// and AIBAR cache-status checks.
//
// This class does NOT own the planner's staging params or cross-phase state —
// it reads them via pointers bound by the Planner. It does own the per-frame
// large-area verdict, which is derived from the snapshot size. All methods are
// non-thread-safe, called from the same (process/staging) thread.
class RSB_EXPORT RSFilterSkipFrameController final {
public:
    RSFilterSkipFrameController();
    ~RSFilterSkipFrameController();
    RSFilterSkipFrameController(const RSFilterSkipFrameController&) = delete;
    RSFilterSkipFrameController& operator=(const RSFilterSkipFrameController&) = delete;

    // Build read-only reference to Planner-owned state. Called once at Planner construction.
    void BindContext(const FilterCacheStagingParams& stagingParams,
        const FilterCacheContext& cacheContext, const RSFilter::FilterType& filterType);
    
    bool IsLargeArea(int width, int height);
    bool IsFilterRegionLargeArea() const { return isLargeArea_; }
    void ResetFilterRegionIsLargeArea() { isLargeArea_ = false; }

    void EvaluateSkipFrame(const std::shared_ptr<RSDrawingFilter>& filter);
    bool CanSkipFrame() const { return canSkipFrame_; }

    // Generation and consumption of frame skipping budget and status query.
    void ResetIntervalOnCacheInvalid(bool rotationChanged);
    void ReduceIntervalOnCacheValid();
    bool ReduceCacheUpdateInterval(bool needCheckPendingPurge = false);
    void ForceImmediateInterval();
    bool IsSkippingFrame() const;
    bool IsPendingPurge() const;
    int GetRemainingSkipFrame() const { return budget_.GetRemaining(); }
    bool IsExhaustedSkipFrame() const { return budget_.IsExhausted(); }
    bool IsLastSkipFrame() const { return budget_.IsLastFrame(); }

    // AIBar-specific adaptation
    struct AIBarCacheResult {
        bool useCache = false;            // return value to external caller
        bool shouldForceUseCache = false; // Planner calls MarkFilterForceUseCache(true)
    };
    AIBarCacheResult CheckAndUpdateAIBarCacheStatus(bool intersectHwcDamage);

    // Per-node target rate (APS/App)
    bool IsNodeRateDriven() const;
    void SetNodeFilterApsRate(int32_t nodeApsRate);
    void SetNodeFilterAppRate(int32_t nodeAppRate);

    static void SetCurrentVsyncRefreshRate(uint32_t rate);
    static uint32_t GetCurrentVsyncRefreshRate();

    // fps → frames to skip between cache updates, against the realtime vsync rate;
    // 0 when the target rate is unset (<= 0), or the realtime vsync rate is unknown
    // or below the target rate. Shared by the filter cache and the shader cache paths.
    static int32_t CalCacheUpdateIntervalByRate(int32_t targetRate);
private:
    int CalApsCacheUpdateInterval(int cacheUpdateIntervalTmp, int32_t nodeTargetRate) const;
    void ResolveNodeFilterRate();
    bool IsGradientBlur() const;

    CacheIntervalPlan ResolveIntervalPlan(bool rotationChanged) const;

    const FilterCacheStagingParams* stagingParams_ = nullptr;
    const FilterCacheContext* cacheContext_ = nullptr;
    const RSFilter::FilterType* filterType_ = nullptr;

    bool isLargeArea_ = false;
    bool canSkipFrame_ = false;
    SkipFrameDecision skipFrameDecision_;

    CacheUpdateBudget budget_;
    bool pendingPurge_ = false;
    bool isAIBarInteractWithHWC_ = false;

    int nodeFilterApsRate_ = INVALID_FILTER_RATE;
    int nodeFilterAppRate_ = INVALID_FILTER_RATE;
    int nodeFilterRate_ = INVALID_FILTER_RATE;

    static std::atomic<uint32_t> currentVsyncRefreshRate_;
};

} // namespace Rosen
} // namespace OHOS

#endif // RENDER_SERVICE_BASE_FEATURE_FILTER_CACHE_MANAGER_RS_FILTER_SKIP_FRAME_CONTROLLER_H
