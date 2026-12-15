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

#include "common/rs_optional_trace.h"
#include "platform/common/rs_log.h"
#include "platform/common/rs_system_properties.h"
#include "render/rs_drawing_filter.h"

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
    // Cached once: the threshold is immutable for the process lifetime
    static const auto threshold = RSSystemProperties::GetFilterCacheSizeThreshold();
    isLargeArea_ = width > threshold && height > threshold;
    return isLargeArea_;
}

void RSFilterSkipFrameController::EvaluateSkipFrame(const std::shared_ptr<RSDrawingFilter>& filter)
{
    skipFrameDecision_ = RSFilterCachePolicyRegistry::Instance()
        .Get(cacheContext_->cachePolicy)
        .EvaluateSkipFrame(SkipFrameEvidence(isLargeArea_, cacheContext_->filterRegionChanged));
    RS_OPTIONAL_TRACE_NAME_FMT("EvaluateSkipFrame skipDecision: %s", skipFrameDecision_.reason.c_str());
    canSkipFrame_ = filter != nullptr && filter->CanSkipFrame() && skipFrameDecision_.canSkip;
}

void RSFilterSkipFrameController::ResetIntervalOnCacheInvalid(bool rotationChanged)
{
    pendingPurge_ = false;
    // The cache is rebuilt this frame, so a previous HWC interaction no longer
    // applies to the refreshed interval.
    isAIBarInteractWithHWC_ = false;
    auto plan = ResolveIntervalPlan(rotationChanged);
    RS_OPTIONAL_TRACE_NAME_FMT("RSFilterSkipFrameController::ResetIntervalOnCacheInvalid source:%d frames:%d",
        static_cast<int>(plan.source), plan.frames);
    budget_.Set(plan.source, plan.frames);
}

void RSFilterSkipFrameController::ReduceIntervalOnCacheValid()
{
    RS_OPTIONAL_TRACE_NAME_FMT("RSFilterSkipFrameController::ReduceIntervalOnCacheValid "
        "isAIBarInteractWithHWC:%d filterBelowDirty:%d rotationChanged:%d IsNodeRateDriven:%d",
        isAIBarInteractWithHWC_, cacheContext_->filterBelowDirty, stagingParams_->rotationChanged,
        IsNodeRateDriven());
    if (isAIBarInteractWithHWC_ || cacheContext_->filterBelowDirty ||
        stagingParams_->rotationChanged || IsNodeRateDriven()) {
        ReduceCacheUpdateInterval();
    }
    isAIBarInteractWithHWC_ = false;
}

bool RSFilterSkipFrameController::ReduceCacheUpdateInterval(bool needCheckPendingPurge)
{
    RS_OPTIONAL_TRACE_NAME_FMT("RSFilterSkipFrameController::ReduceCacheUpdateInterval remaining:%d "
        "needCheckPendingPurge:%d pendingPurge:%d", budget_.GetRemaining(), needCheckPendingPurge, pendingPurge_);
    if (!budget_.HasRemaining()) {
        return false;
    }
    if (needCheckPendingPurge && !pendingPurge_) {
        // Consumption is not guaranteed without HWC damage, so the interval is
        // left untouched; still report success because the caller uses false to
        // mean "cache must be refreshed", not "interval was decremented".
        return true;
    }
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
    return (cacheContext_->filterBelowDirty || stagingParams_->rotationChanged) &&
        budget_.HasRemaining();
}

bool RSFilterSkipFrameController::IsPendingPurge() const
{
    if (IsNodeRateDriven()) {
        return false;
    }
    return !cacheContext_->filterBelowDirty && pendingPurge_;
}

RSFilterSkipFrameController::AIBarCacheResult RSFilterSkipFrameController::CheckAndUpdateAIBarCacheStatus(
    bool intersectHwcDamage)
{
    if (intersectHwcDamage || pendingPurge_) {
        isAIBarInteractWithHWC_ = true;
    }
    RS_OPTIONAL_TRACE_NAME_FMT("RSFilterSkipFrameController::CheckAndUpdateAIBarCacheStatus "
        "remaining:%d forceClearCacheForLastFrame:%d",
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
    return nodeFilterRate_ > 0 && !IsGradientBlur();
}

void RSFilterSkipFrameController::SetNodeFilterApsRate(int32_t nodeApsRate)
{
    nodeFilterApsRate_ = nodeApsRate;
    ResolveNodeFilterRate();
}

void RSFilterSkipFrameController::SetNodeFilterAppRate(int32_t nodeAppRate)
{
    nodeFilterAppRate_ = nodeAppRate;
    ResolveNodeFilterRate();
}

void RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(uint32_t rate)
{
    currentVsyncRefreshRate_.store(rate, std::memory_order_relaxed);
}

uint32_t RSFilterSkipFrameController::GetCurrentVsyncRefreshRate()
{
    return currentVsyncRefreshRate_.load(std::memory_order_relaxed);
}

int32_t RSFilterSkipFrameController::CalCacheUpdateIntervalByRate(int32_t targetRate)
{
    if (targetRate <= 0) {
        return 0;
    }
    // 64-bit math: the vsync rate is a uint32_t global, so the int32 sum could overflow.
    const int64_t realtimeRate = static_cast<int64_t>(currentVsyncRefreshRate_.load(std::memory_order_relaxed));
    const int64_t rate = static_cast<int64_t>(targetRate);
    if (realtimeRate < rate) {
        return 0;
    }
    const int64_t interval = (realtimeRate + rate - 1) / rate - 1;
    return static_cast<int32_t>(interval > INT32_MAX ? INT32_MAX : interval);
}

int RSFilterSkipFrameController::CalApsCacheUpdateInterval(int cacheUpdateIntervalTmp, int32_t nodeTargetRate) const
{
    [[maybe_unused]] const uint32_t realtimeRate = RSFilterSkipFrameController::GetCurrentVsyncRefreshRate();
    RS_TRACE_NAME_FMT("CalApsCacheUpdateInterval realtimeRate:%u", realtimeRate);
    return CalCacheUpdateIntervalByRate(nodeTargetRate);
}

void RSFilterSkipFrameController::ResolveNodeFilterRate()
{
    nodeFilterRate_ = nodeFilterAppRate_ != INVALID_FILTER_RATE ? nodeFilterAppRate_ : nodeFilterApsRate_;
}

bool RSFilterSkipFrameController::IsGradientBlur() const
{
    return filterType_ != nullptr && *filterType_ == RSFilter::LINEAR_GRADIENT_BLUR;
}

CacheIntervalPlan RSFilterSkipFrameController::ResolveIntervalPlan(bool rotationChanged) const
{
    if (rotationChanged) {
        return { CacheIntervalSource::ROTATION, ROTATION_CACHE_UPDATE_INTERVAL };
    }
    // Per-node target rate (APS/App) outranks the filter policy, Gradient blur is exempt from rate-driven scheduling.
    if (IsNodeRateDriven()) {
        return { CacheIntervalSource::NODE_RATE,
            CalApsCacheUpdateInterval(RSSystemProperties::GetFilterCacheUpdateInterval(), nodeFilterRate_) };
    }
    // A filter that cannot skip frames must not receive a non-zero interval,
    // otherwise the cache would be reused (stale) until the budget runs out
    // instead of being rebuilt every frame while the region below is dirty.
    return { CacheIntervalSource::FILTER_POLICY,
        canSkipFrame_ ? skipFrameDecision_.skipInterval : 0 };
}

} // namespace Rosen
} // namespace OHOS
