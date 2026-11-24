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
#include "common/rs_optional_trace.h"
#include "effect/rs_render_filter_base.h"
#include "feature/filter_cache_manager/rs_filter_cache_policy.h"
#include "gfx/performance/rs_perfmonitor_reporter.h"
#include "platform/common/rs_log.h"
#include "platform/common/rs_system_properties.h"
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
        nodeName, reason, RSFilter::IsBlurFilterType(filterType));
}
} // namespace

RSFilterCachePlanner::RSFilterCachePlanner()
{
    skipFrameController_.BindContext(stagingParams_, cacheContext_, filterType_);
}

RSFilterCachePlanner::~RSFilterCachePlanner() = default;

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
    auto ngFilter = filter->GetNGRenderFilter();
    filterType_ = ngFilter != nullptr ? ToFilterType(ngFilter->GetType())
        : filter->GetFilterType();
    cacheContext_.cachePolicy = filter->GetCachePolicy();
    filter_ = filter;
}

void RSFilterCachePlanner::MarkFilterRegionChanged()
{
    RecordBlurCacheReason(nodeName_, filterType_,
        BLUR_CLEAR_CACHE_REASON::BLUR_REGION_CHANGED);
    cacheContext_.filterRegionChanged = true;
}

void RSFilterCachePlanner::MarkFilterRegionIsLargeArea(int width, int height)
{
    if (skipFrameController_.IsLargeArea(width, height)) {
        RecordBlurCacheReason(nodeName_, filterType_,
            BLUR_CLEAR_CACHE_REASON::DIRTY_OVER_SIZE);
    }
}

void RSFilterCachePlanner::MarkFilterBelowDirty()
{
    RecordBlurCacheReason(nodeName_, filterType_,
        BLUR_CLEAR_CACHE_REASON::BLUR_CONTENT_CHANGED);
    cacheContext_.filterBelowDirty = true;
}

void RSFilterCachePlanner::MarkRotationChanged()
{
    RecordBlurCacheReason(nodeName_, filterType_,
        BLUR_CLEAR_CACHE_REASON::ROTATION_CHANGED);
    stagingParams_.rotationChanged = true;
}

void RSFilterCachePlanner::MarkFilterForceClearCache()
{
    RecordBlurCacheReason(nodeName_, filterType_,
        BLUR_CLEAR_CACHE_REASON::FORCE_CLEAR_CACHE);
    stagingParams_.forceClearCache = true;
}

void RSFilterCachePlanner::MarkForceClearCacheWithLastFrame()
{
    RecordBlurCacheReason(nodeName_, filterType_,
        BLUR_CLEAR_CACHE_REASON::SKIP_FRAME_NO_VSYNC);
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

void RSFilterCachePlanner::SetNodeFilterApsRate(int32_t nodeApsRate)
{
    skipFrameController_.SetNodeFilterApsRate(nodeApsRate);
}

void RSFilterCachePlanner::SetNodeFilterAppRate(int32_t nodeAppRate)
{
    skipFrameController_.SetNodeFilterAppRate(nodeAppRate);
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
    const bool isLargeArea = skipFrameController_.IsFilterRegionLargeArea();
    const bool canSkipFrame = skipFrameController_.CanSkipFrame();
    if (!isLargeArea) {
        return false;
    }
    if (!canSkipFrame) {
        return true;
    }
    return skipFrameController_.IsLastSkipFrame() && cacheContext_.filterBelowDirty;
}

bool RSFilterCachePlanner::IsDrawLargeAreaBlurPrecisely()
{
    const bool isLargeArea = skipFrameController_.IsFilterRegionLargeArea();
    const bool canSkipFrame = skipFrameController_.CanSkipFrame();
    if (!isLargeArea) {
        return false;
    }
    if (stagingParams_.forceClearCache) {
        return true;
    }
    if (!canSkipFrame && !cacheContext_.filterHashChanged) {
        return true;
    }
    if (!cacheContext_.filterBelowDirty && !cacheContext_.filterHashChanged &&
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
    if (!IsAIBarFilter()) {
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
    if (!IsAIBarFilter()) {
        return false;
    }
    RS_OPTIONAL_TRACE_NAME_FMT("RSFilterCachePlanner::MarkAIBarForceReduceInterval nodeId[%llu] "
        "intersectHwcDamage:%d", nodeId_, intersectHwcDamage);
    return skipFrameController_.ReduceCacheUpdateInterval(!intersectHwcDamage);
}

void RSFilterCachePlanner::ResolveCacheState()
{
    if (filter_ != nullptr) {
        skipFrameController_.EvaluateSkipFrame(filter_);
    }
    RS_OPTIONAL_TRACE_NAME_FMT("RSFilterCachePlanner::ResolveCacheState nodeId[%llu] forceUseCache:%d,"
        "forceClearCache:%d, hashChanged:%d, regionChanged:%d, belowDirty:%d,"
        "lastCacheType:%d, remainingSkipFrame:%d, canSkip:%d, isLargeArea:%d, filterType:%d, pendingPurge:%d,"
        "forceClearCacheWithLastFrame:%d, rotationChanged:%d, offscreenNodeId:%llu", nodeId_,
        cacheContext_.forceUseCache, stagingParams_.forceClearCache, cacheContext_.filterHashChanged,
        cacheContext_.filterRegionChanged, cacheContext_.filterBelowDirty,
        storeFeedback_.lastCacheType, skipFrameController_.GetRemainingSkipFrame(),
        skipFrameController_.CanSkipFrame(), skipFrameController_.IsFilterRegionLargeArea(),
        filterType_, skipFrameController_.IsPendingPurge(), cacheContext_.forceClearCacheForLastFrame,
        stagingParams_.rotationChanged, cacheContext_.offscreenNodeId);
    if (cacheContext_.forceClearCacheForLastFrame && !skipFrameController_.IsNodeRateDriven()) {
        skipFrameController_.ForceImmediateInterval();
    }

    cacheContext_.isSkipFrame = skipFrameController_.CanSkipFrame() &&
        !cacheContext_.filterRegionChanged;

    auto nextState = ComputeNextState();
    switch (nextState) {
        case FilterCacheState::NO_CACHE:
            UpdateFlags(FilterClearType::BOTH, false);
            break;
        case FilterCacheState::USE_CACHE:
            UpdateFlags(cacheContext_.filterHashChanged ?
                FilterClearType::FILTERED_SNAPSHOT : FilterClearType::NONE, true);
            break;
        case FilterCacheState::FORCE_USE_CACHE:
            UpdateFlags(FilterClearType::NONE, true);
            break;
        case FilterCacheState::NEED_CLEAR_BOTH:
            UpdateFlags(FilterClearType::BOTH, false);
            break;
        case FilterCacheState::NEED_CLEAR_FILTERED:
            UpdateFlags(FilterClearType::FILTERED_SNAPSHOT, false);
            break;
    }
}

FilterCacheContext RSFilterCachePlanner::BuildCacheContext() const
{
    return cacheContext_;
}

void RSFilterCachePlanner::ApplyStoreFeedback(const StoreFeedback& feedback)
{
    storeFeedback_ = feedback;
}

void RSFilterCachePlanner::ResetStagingFlags()
{
    lastOffscreenNodeId_ = cacheContext_.offscreenNodeId;
    skipFrameController_.ResetFilterRegionIsLargeArea();
    const auto cachePolicy = cacheContext_.cachePolicy;
    stagingParams_ = {};
    cacheContext_ = {};
    cacheContext_.cachePolicy = cachePolicy;
    cacheContext_.clearType = FilterClearType::BOTH;
}

FilterCacheState RSFilterCachePlanner::ComputeNextState() const
{
    if (storeFeedback_.lastCacheType == FilterCacheType::NONE) {
        RS_OPTIONAL_TRACE_NAME_FMT("RSFilterCachePlanner::ComputeNextState:NONE. nodeId[%llu]", nodeId_);
        return FilterCacheState::NO_CACHE;
    }
    if (cacheContext_.forceUseCache) {
        return FilterCacheState::FORCE_USE_CACHE;
    }
    if (NeedClearBoth()) {
        return FilterCacheState::NEED_CLEAR_BOTH;
    }
    if (storeFeedback_.lastCacheType == FilterCacheType::FILTERED_SNAPSHOT &&
        cacheContext_.filterHashChanged) {
        return FilterCacheState::NEED_CLEAR_FILTERED;
    }
    return FilterCacheState::USE_CACHE;
}

bool RSFilterCachePlanner::NeedClearBoth() const
{
    if (stagingParams_.forceClearCache) {
        return true;
    }
    if (cacheContext_.filterRegionChanged && !stagingParams_.rotationChanged) {
        return true;
    }
    if (skipFrameController_.IsPendingPurge()) {
        return true;
    }
    if ((cacheContext_.filterBelowDirty || stagingParams_.rotationChanged) &&
        skipFrameController_.IsExhaustedSkipFrame()) {
        return true;
    }
    return false;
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

} // namespace Rosen
} // namespace OHOS

#endif
