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

#include "feature/filter_cache_manager/rs_filter_cache_planner.h"
#include "rs_trace.h"

#if (defined(RS_ENABLE_GL) || defined(RS_ENABLE_VK))
#include "common/rs_occlusion_region.h"
#include "drawable/rs_effect_drawable_utils.h"
#include "feature/filter_cache_manager/rs_filter_cache_policy.h"
#include "gfx/performance/rs_perfmonitor_reporter.h"
#include "platform/common/rs_log.h"
#include "render/rs_drawing_filter.h"

namespace OHOS {
namespace Rosen {

namespace {
// Blur cache clear reason statistics; used to be reported by the RSFilterDrawable forwarding
// methods, now that the callers mark the planner directly the reporting lives here.
void RecordBlurCacheReason(const std::string& nodeName, RSFilter::FilterType filterType,
    BLUR_CLEAR_CACHE_REASON reason)
{
    RSPerfMonitorReporter::GetInstance().RecordBlurCacheReason(
        nodeName, reason, DrawableV2::RSEffectDrawableUtils::IsBlurFilterType(filterType));
}
} // namespace

RSFilterCachePlanner::RSFilterCachePlanner()
{
    skipFrameController_.BindContext(stagingParams_, cacheContext_, filterType_);
}

RSFilterCachePlanner::~RSFilterCachePlanner() {}

void RSFilterCachePlanner::RecordNodeInfos(NodeId nodeId, const std::string& nodeName)
{
    nodeId_ = nodeId;
    nodeName_ = nodeName;
}

void RSFilterCachePlanner::RecordFilterInfos(const std::shared_ptr<RSFilter>& rsFilter)
{
    auto filter = std::static_pointer_cast<RSDrawingFilter>(rsFilter);
    if (filter == nullptr) {
        return;
    }
    cacheContext_.filterHashChanged = cachedFilterHash_ != filter->Hash();
    if (cacheContext_.filterHashChanged) {
        cachedFilterHash_ = filter->Hash();
    }
    filter_ = filter;
    filterType_ = filter->GetFilterType();
    if (filterType_ == RSFilter::COMPOUND_EFFECT) {
        // NG filters report COMPOUND_EFFECT; take the legacy type from the NG filter.
        auto ngFilter = filter->GetNGRenderFilter();
        if (ngFilter != nullptr) {
            filterType_ = ToFilterType(ngFilter->GetType());
        }
    }
    cacheContext_.filterType = filterType_;
}

void RSFilterCachePlanner::MarkFilterRegionChanged()
{
    RecordBlurCacheReason(nodeName_, filterType_, BLUR_CLEAR_CACHE_REASON::BLUR_REGION_CHANGED);
    cacheContext_.filterRegionChanged = true;
}

void RSFilterCachePlanner::MarkFilterRegionIsLargeArea(int width, int height)
{
    if (skipFrameController_.IsLargeArea(width, height)) {
        RecordBlurCacheReason(nodeName_, filterType_, BLUR_CLEAR_CACHE_REASON::DIRTY_OVER_SIZE);
    }
}

void RSFilterCachePlanner::MarkFilterBelowDirty()
{
    RecordBlurCacheReason(nodeName_, filterType_, BLUR_CLEAR_CACHE_REASON::BLUR_CONTENT_CHANGED);
    cacheContext_.filterInteractWithDirty = true;
}

void RSFilterCachePlanner::MarkRotationChanged()
{
    RecordBlurCacheReason(nodeName_, filterType_, BLUR_CLEAR_CACHE_REASON::ROTATION_CHANGED);
    stagingParams_.rotationChanged = true;
}

void RSFilterCachePlanner::MarkFilterForceClearCache()
{
    RecordBlurCacheReason(nodeName_, filterType_, BLUR_CLEAR_CACHE_REASON::FORCE_CLEAR_CACHE);
    stagingParams_.forceClearCache = true;
}

void RSFilterCachePlanner::MarkForceClearCacheWithLastFrame()
{
    RecordBlurCacheReason(nodeName_, filterType_, BLUR_CLEAR_CACHE_REASON::SKIP_FRAME_NO_VSYNC);
    cacheContext_.forceClearCacheForLastFrame = true;
}

void RSFilterCachePlanner::MarkOffscreenAndCheckForceClearCache(NodeId offscreenCanvasNodeId)
{
    cacheContext_.offscreenNodeId = offscreenCanvasNodeId;
    if (cacheContext_.offscreenNodeId != lastOffscreenNodeId_ &&
        storeFeedback_.lastCacheType != FilterCacheType::NONE) {
        MarkFilterForceClearCache();
    }
}

void RSFilterCachePlanner::MarkFilterForceUseCache(bool forceUseCache)
{
    cacheContext_.forceUseCache = forceUseCache;
}

void RSFilterCachePlanner::MarkEffectNode()
{
    cacheContext_.isEffectNode = true;
}

bool RSFilterCachePlanner::IsFilterCacheValid() const
{
    return stagingParams_.isFilterCacheValid;
}

bool RSFilterCachePlanner::IsForceUseFilterCache() const
{
    return cacheContext_.forceUseCache;
}

bool RSFilterCachePlanner::IsForceClearFilterCache() const
{
    return stagingParams_.forceClearCache;
}

bool RSFilterCachePlanner::IsSkippingFrame() const
{
    return skipFrameController_.IsSkippingFrame();
}

bool RSFilterCachePlanner::IsPendingPurge() const
{
    return skipFrameController_.IsPendingPurge();
}

bool RSFilterCachePlanner::IsDrawLargeAreaBlur()
{
    RS_TRACE_NAME_FMT("IsDrawLargeAreaBlur nodeId[%llu] isLargeArea:%d canSkipFrame:%d"
        " remainingSkipFrame:%d filterInteractWithDirty:%d",
        nodeId_, skipFrameController_.IsFilterRegionLargeArea(), skipFrameController_.CanSkipFrame(),
        skipFrameController_.GetRemainingSkipFrame(), cacheContext_.filterInteractWithDirty);
    ROSEN_LOGD("IsDrawLargeAreaBlur isLargeArea:%{public}d canSkipFrame:%{public}d"
        " remainingSkipFrame:%{public}d filterInteractWithDirty:%{public}d",
        skipFrameController_.IsFilterRegionLargeArea(), skipFrameController_.CanSkipFrame(),
        skipFrameController_.GetRemainingSkipFrame(), cacheContext_.filterInteractWithDirty);
    if (skipFrameController_.IsFilterRegionLargeArea()) {
        if (!skipFrameController_.CanSkipFrame()) {
            return true;
        }
        return skipFrameController_.IsLastSkipFrame() && cacheContext_.filterInteractWithDirty;
    }
    return false;
}

bool RSFilterCachePlanner::IsDrawLargeAreaBlurPrecisely()
{
    RS_TRACE_NAME_FMT("IsDrawLargeAreaBlurPrecisely nodeId[%llu] isLargeArea:%d forceClearCache:%d"
        " canSkipFrame:%d filterHashChanged:%d filterInteractWithDirty:%d filterRegionChanged:%d"
        " remainingSkipFrame:%d lastCacheType:%d", nodeId_,
        skipFrameController_.IsFilterRegionLargeArea(), stagingParams_.forceClearCache,
        skipFrameController_.CanSkipFrame(), cacheContext_.filterHashChanged,
        cacheContext_.filterInteractWithDirty, cacheContext_.filterRegionChanged,
        skipFrameController_.GetRemainingSkipFrame(), storeFeedback_.lastCacheType);
    if (!skipFrameController_.IsFilterRegionLargeArea()) {
        return false;
    }
    if (stagingParams_.forceClearCache) {
        return true;
    }
    if (!skipFrameController_.CanSkipFrame() && !cacheContext_.filterHashChanged) {
        return true;
    }
    if (!cacheContext_.filterInteractWithDirty && !cacheContext_.filterHashChanged &&
        !cacheContext_.filterRegionChanged) {
        return false;
    }
    if (skipFrameController_.IsExhaustedSkipFrame()) {
        return true;
    }
    if (storeFeedback_.lastCacheType == FilterCacheType::FILTERED_SNAPSHOT &&
        cacheContext_.filterHashChanged) {
        return true;
    }
    return false;
}

bool RSFilterCachePlanner::MarkAIBarCacheStatus(bool intersectHwcDamage)
{
    if (cacheContext_.filterType != RSFilter::AIBAR) {
        return false;
    }
    auto result = skipFrameController_.CheckAndUpdateAIBarCacheStatus(intersectHwcDamage);
    if (result.shouldForceUseCache) {
        MarkFilterForceUseCache(true);
    }
    return result.useCache;
}

bool RSFilterCachePlanner::MarkAIBarForceReduceInterval(bool intersectHwcDamage)
{
    return intersectHwcDamage ? skipFrameController_.ReduceCacheUpdateInterval() :
        skipFrameController_.ReduceCacheUpdateInterval(true);
}

void RSFilterCachePlanner::SetNodeFilterApsRate(int32_t nodeApsRate)
{
    skipFrameController_.SetNodeFilterApsRate(nodeApsRate);
}

void RSFilterCachePlanner::SetNodeFilterAppRate(int32_t nodeAppRate)
{
    skipFrameController_.SetNodeFilterAppRate(nodeAppRate);
}

void RSFilterCachePlanner::ResolveCacheState(NodeId nodeId)
{
    RS_TRACE_NAME_FMT("RSFilterCachePlanner::ResolveCacheState nodeId[%llu] forceUseCache:%d,"
        "forceClearCache:%d, hashChanged:%d, regionChanged:%d, belowDirty:%d,"
        "lastCacheType:%d, remainingSkipFrame:%d, canSkip:%d, isLargeArea:%d, filterType:%d, pendingPurge:%d,"
        "forceClearCacheWithLastFrame:%d, rotationChanged:%d, offscreenNodeId:%llu", nodeId,
        cacheContext_.forceUseCache, stagingParams_.forceClearCache, cacheContext_.filterHashChanged,
        cacheContext_.filterRegionChanged, cacheContext_.filterInteractWithDirty,
        storeFeedback_.lastCacheType, skipFrameController_.GetRemainingSkipFrame(),
        skipFrameController_.CanSkipFrame(), skipFrameController_.IsFilterRegionLargeArea(),
        filterType_, skipFrameController_.IsPendingPurge(), cacheContext_.forceClearCacheForLastFrame,
        stagingParams_.rotationChanged, cacheContext_.offscreenNodeId);

    ROSEN_LOGD("RSFilterCachePlanner::ResolveCacheState, forceUseCache:%{public}d,"
        "forceClearCache:%{public}d, hashChanged:%{public}d, regionChanged:%{public}d, belowDirty:%{public}d,"
        "lastCacheType:%{public}hhu, remainingSkipFrame:%{public}d, canSkip:%{public}d, isLargeArea:%{public}d,"
        "filterType:%{public}d, pendingPurge:%{public}d,"
        "forceClearCacheWithLastFrame:%{public}d, rotationChanged:%{public}d,"
        "offscreenNodeId:%{public}" PRIu64,
        cacheContext_.forceUseCache, stagingParams_.forceClearCache,
        cacheContext_.filterHashChanged, cacheContext_.filterRegionChanged,
        cacheContext_.filterInteractWithDirty,
        storeFeedback_.lastCacheType, skipFrameController_.GetRemainingSkipFrame(),
        skipFrameController_.CanSkipFrame(), skipFrameController_.IsFilterRegionLargeArea(),
        filterType_, skipFrameController_.IsPendingPurge(), cacheContext_.forceClearCacheForLastFrame,
        stagingParams_.rotationChanged, cacheContext_.offscreenNodeId);

    // Resolve the per-frame cache policy: AIBar by filter type first, then large-area evidence.
    cacheContext_.cachePolicy = filterType_ == RSFilter::AIBAR ? FilterCachePolicy::AIBAR :
        (skipFrameController_.IsFilterRegionLargeArea() ? FilterCachePolicy::LARGE_AREA :
            FilterCachePolicy::DEFAULT);

    // Evaluate the skip decision with the selected policy (also refreshes the node rates
    // and prepares the policy interval for the budget planning).
    skipFrameController_.EvaluateSkipFrame(filter_);

    // if do not request NextVsync, close skip
    if (cacheContext_.forceClearCacheForLastFrame && !skipFrameController_.IsNodeRateDriven()) {
        skipFrameController_.ForceImmediateInterval();
    }

    cacheContext_.isSkipFrame = skipFrameController_.CanSkipFrame();

    FilterCacheState state = ComputeNextState();
    UpdateFlags(state.clearType, state.cacheValid);
}

FilterCacheState RSFilterCachePlanner::ComputeNextState() const
{
    // no valid cache
    if (storeFeedback_.lastCacheType == FilterCacheType::NONE) {
        return { FilterCacheType::BOTH, false };
    }
    // No need to invalidate cache if background image is not null or freezed
    if (cacheContext_.forceUseCache) {
        return { FilterCacheType::NONE, true };
    }
    // clear both two type cache: 1. force clear 2. filter region changed 3.skip-frame finished
    // 4. background changed and effectNode rotated will enable skip-frame, the last frame need to update.
    if (NeedClearBoth()) {
        return { FilterCacheType::BOTH, false };
    }

    // clear snapshot cache last frame and clear filtered cache current frame
    if (storeFeedback_.lastCacheType == FilterCacheType::FILTERED_SNAPSHOT &&
        cacheContext_.filterHashChanged) {
        return { FilterCacheType::FILTERED_SNAPSHOT, false };
    }

    // when blur filter changes, we need to clear filtered cache if it valid.
    return { cacheContext_.filterHashChanged ? FilterCacheType::FILTERED_SNAPSHOT :
        FilterCacheType::NONE, true };
}

bool RSFilterCachePlanner::NeedClearBoth() const
{
    return stagingParams_.forceClearCache ||
        (cacheContext_.filterRegionChanged && !stagingParams_.rotationChanged) ||
        skipFrameController_.IsPendingPurge() ||
        ((cacheContext_.filterInteractWithDirty || stagingParams_.rotationChanged) &&
            skipFrameController_.IsExhaustedSkipFrame());
}

void RSFilterCachePlanner::UpdateFlags(FilterClearType type, bool cacheValid)
{
    cacheContext_.clearType = type;
    stagingParams_.isFilterCacheValid = cacheValid;
    if (!cacheValid) {
        skipFrameController_.ResetIntervalOnCacheInvalid(stagingParams_.rotationChanged);
    } else {
        skipFrameController_.ReduceIntervalOnCacheInvalid();
    }
}

FilterCacheContext RSFilterCachePlanner::BuildCacheContext() const
{
    return cacheContext_;
}

void RSFilterCachePlanner::ApplyStoreFeedback(const StoreFeedback& storeFeedback)
{
    storeFeedback_ = storeFeedback;
}

void RSFilterCachePlanner::ResetStagingFlags()
{
    // save staging param value
    lastOffscreenNodeId_ = cacheContext_.offscreenNodeId;

    // stagingParams init
    cacheContext_.filterHashChanged = false;
    cacheContext_.forceClearCacheForLastFrame = false;
    cacheContext_.isEffectNode = false;
    cacheContext_.isSkipFrame = false;
    cacheContext_.clearType = FilterCacheType::BOTH;

    cacheContext_.filterRegionChanged = false;
    cacheContext_.filterInteractWithDirty = false;
    stagingParams_.rotationChanged = false;
    stagingParams_.forceClearCache = false;
    cacheContext_.forceUseCache = false;
    cacheContext_.isOccluded = false;

    skipFrameController_.ResetFilterRegionIsLargeArea();
    stagingParams_.isFilterCacheValid = false;
}

} // namespace Rosen
} // namespace OHOS

#endif
