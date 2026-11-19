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

#include "feature/filter_cache_manager/rs_filter_skip_frame_controller.h"

#if (defined(RS_ENABLE_GL) || defined(RS_ENABLE_VK))
#include "common/rs_optional_trace.h"
#include "platform/common/rs_system_properties.h"
#include "render/rs_drawing_filter.h"
#include "rs_trace.h"

namespace OHOS {
namespace Rosen {

std::atomic<uint32_t> RSFilterSkipFrameController::currentVsyncRefreshRate_ = 0;

RSFilterSkipFrameController::RSFilterSkipFrameController() = default;

RSFilterSkipFrameController::~RSFilterSkipFrameController() = default;

void RSFilterSkipFrameController::BindContext(const FilterCacheStagingParams& stagingParams,
    const FilterCacheContext& cacheContext, const RSFilter::FilterType& filterType)
{
    stagingParams_ = &stagingParams;
    cacheContext_ = &cacheContext;
    filterType_ = &filterType;
}

bool RSFilterSkipFrameController::IsLargeArea(int width, int height)
{
    static const auto threshold = RSSystemProperties::GetFilterCacheSizeThreshold();
    isLargeArea_ = width > threshold && height > threshold;
    return isLargeArea_;
}

void RSFilterSkipFrameController::EvaluateSkipFrame(const std::shared_ptr<RSDrawingFilter>& filter)
{
    ResolveNodeFilterRate();
    if (filter == nullptr) {
        canSkipFrame_ = false;
        skipFrameDecision_ = SkipFrameDecision();
        return;
    }
    SkipFrameEvidence evidence = { isLargeArea_, cacheContext_->filterRegionChanged };
    skipFrameDecision_ = RSFilterCahcePolicyRegistry::Instance()
        .Get(cacheContext_->cachePolicy).EvaluateSkipFrame(evidence);
    // Merge the filter capability into the decision; CanSkipFrame() exposes the merged
    // result to the planner. The capability gates only the skip the policy claimed (the
    // large-area rule); policy-owned fixed intervals (e.g. AIBar) survive on purpose.
    canSkipFrame_ = filter->CanSkipFrame() && skipFrameDecision_.canSkip;
    if (!filter->CanSkipFrame() && skipFrameDecision_.canSkip) {
        skipFrameDecision_.skipInterval = 0;
    }
}

void RSFilterSkipFrameController::ResetIntervalOnCacheInvalid(bool rotationChanged)
{
    ResolveNodeFilterRate();
    CacheIntervalPlan plan = ResolveIntervalPlan(rotationChanged);
    budget_.Set(plan.source, plan.frames);
    pendingPurge_ = false;
}

void RSFilterSkipFrameController::ReduceIntervalOnCacheInvalid()
{
    ResolveNodeFilterRate();
    if (isAIBarInteractWithHWC_ || cacheContext_->filterInteractWithDirty ||
        stagingParams_->rotationChanged || (nodeFilterRate_ > 0 && !IsGradientBlur())) {
        ReduceCacheUpdateInterval();
    }
    isAIBarInteractWithHWC_ = false;
}

bool RSFilterSkipFrameController::ReduceCacheUpdateInterval(bool needCheckPendingPurge)
{
    if (budget_.IsExhausted()) {
        return false;
    }

    if (needCheckPendingPurge) {
        if (pendingPurge_) {
            budget_.Tick();
        }
        return true;
    }

    RS_TRACE_NAME_FMT("ReduceCacheUpdateInterval remaining:%d", budget_.GetRemaining());
    budget_.Tick();
    pendingPurge_ = true;
    return true;
}

void RSFilterSkipFrameController::ForceImmediateInterval()
{
    budget_.ForceExhaust();
}

bool RSFilterSkipFrameController::IsSkippingFrame() const
{
    return (cacheContext_->filterInteractWithDirty || stagingParams_->rotationChanged) &&
        budget_.HasRemaining();
}

bool RSFilterSkipFrameController::IsPendingPurge() const
{
    if (nodeFilterRate_ > 0) {
        return false;
    }
    return !cacheContext_->filterInteractWithDirty && pendingPurge_;
}

RSFilterSkipFrameController::AIBarCacheResult RSFilterSkipFrameController::CheckAndUpdateAIBarCacheStatus(
    bool intersectHwcDamage)
{
    // mark once HWC damage intersects, or a previous cache consume left a pending purge
    // (AIBar has been intersected with damage during cache consuming)
    if (intersectHwcDamage || pendingPurge_) {
        isAIBarInteractWithHWC_ = true;
    }
    RS_OPTIONAL_TRACE_NAME_FMT("RSFilterSkipFrameController::CheckAndUpdateAIBarCacheStatus \
        remaining:%d forceClearCacheForLastFrame:%d",
        budget_.GetRemaining(), cacheContext_->forceClearCacheForLastFrame);
    AIBarCacheResult result;
    if (budget_.IsExhausted() || cacheContext_->forceClearCacheForLastFrame) {
        result.useCache = false;
    } else {
        result.useCache = true;
        result.shouldForceUseCache = true;
    }
    return result;
}

bool RSFilterSkipFrameController::IsNodeRateDriven() const
{
    return nodeFilterRate_ > 0;
}

void RSFilterSkipFrameController::SetNodeFilterApsRate(int32_t nodeApsRate)
{
    nodeFilterApsRate_ = nodeApsRate;
}

void RSFilterSkipFrameController::SetNodeFilterAppRate(int32_t nodeAppRate)
{
    nodeFilterAppRate_ = nodeAppRate;
}

void RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(uint32_t rate)
{
    currentVsyncRefreshRate_.store(rate, std::memory_order_relaxed);
}

uint32_t RSFilterSkipFrameController::GetCurrentVsyncRefreshRate()
{
    return currentVsyncRefreshRate_.load(std::memory_order_relaxed);
}

int RSFilterSkipFrameController::CalApsCacheUpdateInterval(
    int cacheUpdateIntervalTmp, int32_t nodeTargetRate) const
{
    int32_t realtimeRate = RSFilterSkipFrameController::GetCurrentVsyncRefreshRate();
    RS_TRACE_NAME_FMT("CalApsCacheUpdateInterval realtimeRate:%d", realtimeRate);
    if (realtimeRate < nodeTargetRate) {
        cacheUpdateIntervalTmp = 0;
    } else {
        cacheUpdateIntervalTmp = (realtimeRate + nodeTargetRate - 1) / nodeTargetRate - 1;
    }
    return cacheUpdateIntervalTmp;
}

void RSFilterSkipFrameController::ResolveNodeFilterRate()
{
    nodeFilterRate_ = nodeFilterAppRate_ != INVALID_FILTER_RATE ? nodeFilterAppRate_ : nodeFilterApsRate_;
}

bool RSFilterSkipFrameController::IsGradientBlur() const
{
    return *filterType_ == RSFilter::LINEAR_GRADIENT_BLUR;
}

CacheIntervalPlan RSFilterSkipFrameController::ResolveIntervalPlan(bool rotationChanged) const
{
    if (rotationChanged) {
        return { CacheIntervalSource::ROTATION, ROTATION_CACHE_UPDATE_INTERVAL };
    }
    if (nodeFilterRate_ > 0 && !IsGradientBlur()) {
        return { CacheIntervalSource::NODE_RATE,
            CalApsCacheUpdateInterval(RSSystemProperties::GetFilterCacheUpdateInterval(), nodeFilterRate_) };
    }
    return { CacheIntervalSource::FILTER_POLICY, skipFrameDecision_.skipInterval };
}
} // namespace Rosen
} // namespace OHOS

#endif
