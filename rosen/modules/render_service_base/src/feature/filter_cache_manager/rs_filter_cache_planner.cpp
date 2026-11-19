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
#include "feature/filter_cache_manager/rs_filter_cache_memory_controller.h"
#include "rs_trace.h"
#include "common/rs_occlusion_region.h"
#include "render/rs_filter.h"
#include "rs_profiler.h"

#if (defined(RS_ENABLE_GL) || defined(RS_ENABLE_VK))
#include "hpae_base/rs_hpae_base_data.h"
#include "hpae_base/rs_hpae_filter_cache_manager.h"
#include "src/image/SkImage_Base.h"

#include "common/rs_optional_trace.h"
#include "draw/canvas.h"
#include "draw/surface.h"
#include "drawable/rs_effect_drawable_utils.h"
#include "drawable/rs_property_drawable_utils.h"
#include "effect/rs_render_filter_base.h"
#include "gfx/performance/rs_perfmonitor_reporter.h"
#include "memory/rs_tag_tracker.h"
#include "platform/common/rs_log.h"
#include "platform/common/rs_system_properties.h"
#include "render/rs_drawing_filter.h"
#include "render/rs_high_performance_visual_engine.h"

#ifdef USE_M133_SKIA
#include "include/gpu/ganesh/GrBackendSurface.h"
#else
#include "include/gpu/GrBackendSurface.h"
#endif

namespace OHOS {
namespace Rosen {

namespace {
constexpr int AIBAR_CACHE_UPDATE_INTERVAL = 6;
constexpr int ROTATION_CACHE_UPDATE_INTERVAL = 1;

// Blur cache clear reason statistics; used to be reported by the RSFilterDrawable forwarding
// methods, now that the callers mark the planner directly the reporting lives here.
void RecordBlurCacheReason(const std::string& nodeName, RSFilter::FilterType filterType,
    BLUR_CLEAR_CACHE_REASON reason)
{
    RSPerfMonitorReporter::GetInstance().RecordBlurCacheReason(
        nodeName, reason, DrawableV2::RSEffectDrawableUtils::IsBlurFilterType(filterType));
}
} // namespace

std::atomic<uint32_t> RSFilterCachePlanner::currentVsyncRefreshRate_ = 0;

RSFilterCachePlanner::RSFilterCachePlanner() {}
RSFilterCachePlanner::~RSFilterCachePlanner() {}

bool RSFilterCachePlanner::IsForceUseFilterCache() const
{
    return context_.forceUseCache;
}

void RSFilterCachePlanner::MarkFilterForceUseCache(bool forceUseCache)
{
    context_.forceUseCache = forceUseCache;
}

bool RSFilterCachePlanner::IsForceClearFilterCache() const
{
    return stagingParams_.forceClearCache;
}

void RSFilterCachePlanner::MarkFilterForceClearCache()
{
    RecordBlurCacheReason(nodeName_, context_.filterType, BLUR_CLEAR_CACHE_REASON::FORCE_CLEAR_CACHE);
    stagingParams_.forceClearCache = true;
}

void RSFilterCachePlanner::RecordFilterInfos(const std::shared_ptr<RSFilter>& rsFilter)
{
    auto filter = std::static_pointer_cast<RSDrawingFilter>(rsFilter);
    if (filter == nullptr) {
        return;
    }
    context_.filterHashChanged = stagingCachedFilterHash_ != filter->Hash();
    if (context_.filterHashChanged) {
        stagingCachedFilterHash_ = filter->Hash();
    }
    context_.filterType = filter->GetFilterType();
    canSkipFrame_ = filter->CanSkipFrame();
}

void RSFilterCachePlanner::SetNodeInfo(NodeId nodeId, const std::string& nodeName)
{
    nodeId_ = nodeId;
    nodeName_ = nodeName;
}

void RSFilterCachePlanner::MarkFilterRegionChanged()
{
    RecordBlurCacheReason(nodeName_, context_.filterType, BLUR_CLEAR_CACHE_REASON::BLUR_REGION_CHANGED);
    context_.filterRegionChanged = true;
}

void RSFilterCachePlanner::MarkFilterRegionInteractWithDirty()
{
    RecordBlurCacheReason(nodeName_, context_.filterType, BLUR_CLEAR_CACHE_REASON::BLUR_CONTENT_CHANGED);
    context_.filterInteractWithDirty = true;
}

void RSFilterCachePlanner::MarkForceClearCacheWithLastFrame()
{
    RecordBlurCacheReason(nodeName_, context_.filterType, BLUR_CLEAR_CACHE_REASON::SKIP_FRAME_NO_VSYNC);
    context_.forceClearCacheForLastFrame = true;
}

void RSFilterCachePlanner::MarkFilterRegionIsLargeArea()
{
    RecordBlurCacheReason(nodeName_, context_.filterType, BLUR_CLEAR_CACHE_REASON::DIRTY_OVER_SIZE);
    stagingIsLargeArea_ = true;
}

void RSFilterCachePlanner::MarkInForegroundFilterAndCheckNeedForceClearCache(NodeId offscreenCanvasNodeId)
{
    context_.offscreenNodeId = offscreenCanvasNodeId;
    if (context_.offscreenNodeId != lastOffscreenNodeId_ && storeFeedback_.lastCacheType != FilterCacheType::NONE) {
        MarkFilterForceClearCache();
    }
}

void RSFilterCachePlanner::SetCurrentVsyncRefreshRate(uint32_t rate)
{
    currentVsyncRefreshRate_.store(rate, std::memory_order_relaxed);
}

uint32_t RSFilterCachePlanner::GetCurrentVsyncRefreshRate()
{
    return currentVsyncRefreshRate_.load(std::memory_order_relaxed);
}

void RSFilterCachePlanner::UpdateFlags(FilterCacheType type, bool cacheValid)
{
    context_.clearType = type;
    stagingParams_.isFilterCacheValid = cacheValid;
    int cacheUpdateInterval_tmp = RSSystemProperties::GetFilterCacheUpdateInterval();
    // blockade gradient blur when aps skip-frame
    bool isGradientBlur = context_.filterType == RSFilter::LINEAR_GRADIENT_BLUR;
    cacheUpdateInterval_tmp = (nodeFilterRate_ > 0 && !isGradientBlur) ?
        CalApsCacheUpdateInterval(cacheUpdateInterval_tmp, nodeFilterRate_) : cacheUpdateInterval_tmp;
    if (!cacheValid) {
        if (stagingParams_.rotationChanged) {
            cacheUpdateInterval_ = ROTATION_CACHE_UPDATE_INTERVAL;
        } else if (context_.filterType == RSFilter::AIBAR) {
            cacheUpdateInterval_ = AIBAR_CACHE_UPDATE_INTERVAL;
        } else {
            cacheUpdateInterval_ = ((stagingIsLargeArea_ && canSkipFrame_) ||
                (nodeFilterRate_ > 0 && !isGradientBlur)) ? cacheUpdateInterval_tmp : 0;
        }
        pendingPurge_ = false;
        return;
    }
    if (stagingIsAIBarInteractWithHWC_ || context_.filterInteractWithDirty ||
        stagingParams_.rotationChanged || (nodeFilterRate_ > 0 && !isGradientBlur)) {
        ReduceCacheUpdateInterval();
    }
    stagingIsAIBarInteractWithHWC_ = false;
    RS_TRACE_NAME_FMT(
        "UpdateFlags::cacheUpdateInterval_tmp:%d, cacheUpdateInterval_:%d, nodeFilterRate_:%d, cacheValid:%d",
        cacheUpdateInterval_tmp, cacheUpdateInterval_, nodeFilterRate_, cacheValid);
}

int RSFilterCachePlanner::CalApsCacheUpdateInterval(int cacheUpdateInterval_tmp, int32_t nodeTargetRate)
{
    int32_t realtimeRate = RSFilterCachePlanner::GetCurrentVsyncRefreshRate();
    RS_TRACE_NAME_FMT("CalApsCacheUpdateInterval realtimeRate:%d", realtimeRate);
    if (realtimeRate < nodeTargetRate) {
        cacheUpdateInterval_tmp = 0;
    } else {
        cacheUpdateInterval_tmp = (realtimeRate + nodeTargetRate - 1)/nodeTargetRate - 1;
    }
    return cacheUpdateInterval_tmp;
}

bool RSFilterCachePlanner::ReduceCacheUpdateInterval()
{
    if (cacheUpdateInterval_ <= 0) {
        return false;
    }

    RS_TRACE_NAME_FMT("ReduceCacheUpdateInterval cacheUpdateInterval_:%d", cacheUpdateInterval_);
    cacheUpdateInterval_--;
    pendingPurge_ = true;
    return true;
}

bool RSFilterCachePlanner::ReduceCacheUpdateIntervalIfPendingPurge()
{
    if (cacheUpdateInterval_ <= 0) {
        return false;
    }

    if (pendingPurge_) {
        cacheUpdateInterval_--;
    }
    return true;
}

bool RSFilterCachePlanner::CheckAndUpdateAIBarCacheStatus(bool intersectHwcDamage)
{
    if (context_.filterType != RSFilter::AIBAR) {
        return false;
    }
    // should mark stagingIsAIBarInteractWithHWC_ once intersectHwcDamage is true
    // or pendingPurge_ is true (which means AIBar has been intersected with damage during cache consuming)
    if (intersectHwcDamage || pendingPurge_) {
        stagingIsAIBarInteractWithHWC_ = true;
    }
    RS_OPTIONAL_TRACE_NAME_FMT("RSFilterCachePlanner::CheckAndUpdateAIBarCacheStatus \
        cacheUpdateInterval_:%d forceClearCacheForLastFrame_:%d",
        cacheUpdateInterval_, context_.forceClearCacheForLastFrame);
    if (cacheUpdateInterval_ == 0 || context_.forceClearCacheForLastFrame) {
        return false;
    } else {
        MarkFilterForceUseCache(true);
        return true;
    }
}

void RSFilterCachePlanner::MarkEffectNode()
{
    context_.isEffectNode  = true;
}

bool RSFilterCachePlanner::IsFilterCacheValid() const
{
    return stagingParams_.isFilterCacheValid;
}

void RSFilterCachePlanner::OnSyncStagingParams()
{
    // save staging param value
    lastOffscreenNodeId_ = context_.offscreenNodeId;
    lastStagingFilterInteractWithDirty_ = context_.filterInteractWithDirty;

    // stagingParams init
    context_.filterHashChanged = false;
    context_.forceClearCacheForLastFrame = false;
    context_.isEffectNode = false;
    context_.isSkipFrame = false;
    context_.clearType = FilterCacheType::BOTH;

    context_.filterRegionChanged = false;
    context_.filterInteractWithDirty = false;
    stagingParams_.rotationChanged = false;
    stagingParams_.forceClearCache = false;
    context_.forceUseCache = false;
    context_.isOccluded = false;

    stagingIsLargeArea_ = false;
    stagingParams_.isFilterCacheValid = false;

    debugEnabled_ = false;
}

void RSFilterCachePlanner::MarkNeedClearFilterCache(NodeId nodeId)
{
    RS_TRACE_NAME_FMT("RSFilterCachePlanner::MarkNeedClearFilterCache nodeId[%llu] forceUseCache_:%d,"
        "forceClearCache_:%d, hashChanged:%d, regionChanged_:%d, belowDirty_:%d,"
        "lastCacheType:%d, cacheUpdateInterval_:%d, canSkip:%d, isLargeArea:%d, filterType:%d, pendingPurge_:%d,"
        "forceClearCacheWithLastFrame:%d, rotationChanged:%d, offscreenNodeId:%llu", nodeId,
        context_.forceUseCache, stagingParams_.forceClearCache, context_.filterHashChanged,
        context_.filterRegionChanged, context_.filterInteractWithDirty,
        storeFeedback_.lastCacheType, cacheUpdateInterval_, canSkipFrame_, stagingIsLargeArea_,
        context_.filterType, pendingPurge_, context_.forceClearCacheForLastFrame,
        stagingParams_.rotationChanged, context_.offscreenNodeId);

    ROSEN_LOGD("RSFilterCachePlanner::MarkNeedClearFilterCache, forceUseCache_:%{public}d,"
        "forceClearCache_:%{public}d, hashChanged:%{public}d, regionChanged_:%{public}d, belowDirty_:%{public}d,"
        "lastCacheType:%{public}hhu, cacheUpdateInterval_:%{public}d, canSkip:%{public}d, isLargeArea:%{public}d,"
        "filterType_:%{public}d, pendingPurge_:%{public}d,"
        "forceClearCacheWithLastFrame:%{public}d, rotationChanged:%{public}d,"
        "offscreenNodeId:%{public}" PRIu64,
        context_.forceUseCache, stagingParams_.forceClearCache,
        context_.filterHashChanged, context_.filterRegionChanged,
        context_.filterInteractWithDirty,
        storeFeedback_.lastCacheType, cacheUpdateInterval_, canSkipFrame_, stagingIsLargeArea_,
        context_.filterType, pendingPurge_, context_.forceClearCacheForLastFrame,
        stagingParams_.rotationChanged, context_.offscreenNodeId);

    nodeFilterRate_ = nodeFilterAppRate_ != INVALID_FILTER_RATE ? nodeFilterAppRate_ : nodeFilterApsRate_;

    // if do not request NextVsync, close skip
    if (context_.forceClearCacheForLastFrame) {
        if (nodeFilterRate_ <= 0) {
            cacheUpdateInterval_ = 0;
        }
    }

    context_.isSkipFrame = stagingIsLargeArea_ && canSkipFrame_ && !context_.filterRegionChanged;

    // no valid cache
    if (storeFeedback_.lastCacheType == FilterCacheType::NONE) {
        UpdateFlags(FilterCacheType::BOTH, false);
        return;
    }
    // No need to invalidate cache if background image is not null or freezed
    if (context_.forceUseCache) {
        UpdateFlags(FilterCacheType::NONE, true);
        return;
    }

    // clear both two type cache: 1. force clear 2. filter region changed 3.skip-frame finished
    // 4. background changed and effectNode rotated will enable skip-frame, the last frame need to update.
    if (stagingParams_.forceClearCache ||
        (context_.filterRegionChanged && !stagingParams_.rotationChanged) || NeedPendingPurge() ||
        ((context_.filterInteractWithDirty || stagingParams_.rotationChanged) &&
            cacheUpdateInterval_ <= 0)) {
        UpdateFlags(FilterCacheType::BOTH, false);
        return;
    }

    // clear snapshot cache last frame and clear filtered cache current frame
    if (storeFeedback_.lastCacheType == FilterCacheType::FILTERED_SNAPSHOT && context_.filterHashChanged) {
        UpdateFlags(FilterCacheType::FILTERED_SNAPSHOT, false);
        return;
    }

    // when blur filter changes, we need to clear filtered cache if it valid.
    UpdateFlags(context_.filterHashChanged ?
        FilterCacheType::FILTERED_SNAPSHOT : FilterCacheType::NONE, true);
}

bool RSFilterCachePlanner::NeedPendingPurge() const
{
    if (nodeFilterRate_ > 0) {
        return false;
    }
    return !context_.filterInteractWithDirty && pendingPurge_;
}

bool RSFilterCachePlanner::IsSkippingFrame() const
{
    return (context_.filterInteractWithDirty || stagingParams_.rotationChanged) &&
        cacheUpdateInterval_ > 0;
}

void RSFilterCachePlanner::MarkRotationChanged()
{
    RecordBlurCacheReason(nodeName_, context_.filterType, BLUR_CLEAR_CACHE_REASON::ROTATION_CHANGED);
    stagingParams_.rotationChanged = true;
}

void RSFilterCachePlanner::MarkNodeIsOccluded(bool isOccluded)
{
    RecordBlurCacheReason(nodeName_, context_.filterType, BLUR_CLEAR_CACHE_REASON::NODE_IS_OCCLUDED);
    context_.isOccluded = isOccluded;
}

bool RSFilterCachePlanner::WouldDrawLargeAreaBlur()
{
    RS_TRACE_NAME_FMT("wouldDrawLargeAreaBlur nodeId[%llu] stagingIsLargeArea:%d canSkipFrame:%d"
        " stagingUpdateInterval:%d stagingFilterInteractWithDirty:%d",
        nodeId_, stagingIsLargeArea_, canSkipFrame_, cacheUpdateInterval_,
        context_.filterInteractWithDirty);
    ROSEN_LOGD("wouldDrawLargeAreaBlur stagingIsLargeArea:%{public}d canSkipFrame:%{public}d"
        " stagingUpdateInterval:%{public}d stagingFilterInteractWithDirty:%{public}d",
        stagingIsLargeArea_, canSkipFrame_, cacheUpdateInterval_, context_.filterInteractWithDirty);
    if (stagingIsLargeArea_) {
        if (!canSkipFrame_) {
            return true;
        }
        return cacheUpdateInterval_ == 1 && context_.filterInteractWithDirty;
    }
    return false;
}

bool RSFilterCachePlanner::WouldDrawLargeAreaBlurPrecisely()
{
    RS_TRACE_NAME_FMT("wouldDrawLargeAreaBlurPrecisely nodeId[%llu] stagingIsLargeArea:%d stagingForceClearCache:%d"
        " canSkipFrame:%d stagingFilterHashChanged:%d stagingFilterInteractWithDirty:%d stagingFilterRegionChanged:%d"
        " stagingUpdateInterval:%d stagingLastCacheType:%d", nodeId_, stagingIsLargeArea_,
        stagingParams_.forceClearCache, canSkipFrame_, context_.filterHashChanged,
        context_.filterInteractWithDirty, context_.filterRegionChanged,
        cacheUpdateInterval_, storeFeedback_.lastCacheType);
    if (!stagingIsLargeArea_) {
        return false;
    }
    if (stagingParams_.forceClearCache) {
        return true;
    }
    if (!canSkipFrame_ && !context_.filterHashChanged) {
        return true;
    }
    if (!context_.filterInteractWithDirty && !context_.filterHashChanged &&
        !context_.filterRegionChanged) {
        return false;
    }
    if (cacheUpdateInterval_ == 0) {
        return true;
    }
    if (storeFeedback_.lastCacheType == FilterCacheType::FILTERED_SNAPSHOT && context_.filterHashChanged) {
        return true;
    }
    return false;
}

} // namespace Rosen
} // namespace OHOS

#endif
