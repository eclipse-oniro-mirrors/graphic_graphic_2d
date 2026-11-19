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

#include "feature/filter_cache_manager/rs_filter_cache_policy.h"

#if (defined(RS_ENABLE_GL) || defined(RS_ENABLE_VK))
#include "effect/rs_render_property_tag.h"
#include "platform/common/rs_system_properties.h"

namespace OHOS {
namespace Rosen {

// NG filters report COMPOUND_EFFECT as their drawing-filter type; only the effect types
// below are mapped to the legacy filter types the cache planning understands.
RSFilter::FilterType ToFilterType(RSNGEffectType type)
{
    switch (type) {
        case RSNGEffectType::BLUR:
            return RSFilter::BLUR;
        case RSNGEffectType::MATERIAL_BLUR:
            return RSFilter::MATERIAL;
        case RSNGEffectType::FROSTED_GLASS:
            return RSFilter::FROSTED_GLASS;
        case RSNGEffectType::FROSTED_GLASS_BLUR:
            return RSFilter::FROSTED_GLASS_BLUR;
        case RSNGEffectType::AIBAR:
            return RSFilter::AIBAR;
        default:
            return RSFilter::NONE;
    }
}

namespace {
// Retention rule shared by the default and large-area policies: effect nodes and skip
// frames hold the snapshot only when the filter itself changed, otherwise the snapshot
// is held while the filter changed or no valid cache exists yet.
RenderReuseDecision EvaluateDefaultRetention(const RenderReuseEvidence& evidence)
{
    RenderReuseDecision decision;
    const FilterCacheContext& cacheContext = evidence.cacheContext;
    if (cacheContext.isEffectNode || cacheContext.isSkipFrame) {
        decision.holdSnapshotAfterClear = cacheContext.filterHashChanged;
        return decision;
    }
    decision.holdSnapshotAfterClear =
        cacheContext.filterHashChanged || evidence.cacheType == FilterCacheType::NONE;
    return decision;
}

class DefaultCachePolicy final : public IFilterCachePolicy {
public:
    // Normal filters never skip; EvaluateSkipFrame keeps the interface default.
    RenderReuseDecision EvaluateRetention(const RenderReuseEvidence& evidence) const override
    {
        return EvaluateDefaultRetention(evidence);
    }
};

class LargeAreaCachePolicy final : public IFilterCachePolicy {
public:
    SkipFrameDecision EvaluateSkipFrame(const SkipFrameEvidence& evidence) const override
    {
        // Large-area blur with a stable filter region can skip frames; the interval comes
        // from the system filter cache interval, the filter capability is merged by the
        // skip-frame controller.
        SkipFrameDecision decision;
        decision.canSkip = evidence.isLargeArea && !evidence.isFilterRegionChanged;
        decision.skipInterval = RSSystemProperties::GetFilterCacheUpdateInterval();
        decision.reason = "large area";
        return decision;
    }

    // Large-area blurs only alter the skip decision; retention follows the default rules.
    RenderReuseDecision EvaluateRetention(const RenderReuseEvidence& evidence) const override
    {
        return EvaluateDefaultRetention(evidence);
    }
};

class AIBarCachePolicy final : public IFilterCachePolicy {
public:
    // AIBar reuses its cache through forced use with the fixed AIBAR interval,
    // it never marks the frame as skippable.
    SkipFrameDecision EvaluateSkipFrame(const SkipFrameEvidence&) const override
    {
        return {false, AIBAR_CACHE_UPDATE_INTERVAL, "aibar interval"};
    }

    // AIBar holds the filtered snapshot until the last-vsync frame forces a full update,
    // and never force-updates through hpae.
    RenderReuseDecision EvaluateRetention(const RenderReuseEvidence& evidence) const override
    {
        const FilterCacheContext& cacheContext = evidence.cacheContext;
        RenderReuseDecision decision;
        decision.suppressHpaeForceUpdate = true;
        if (cacheContext.isEffectNode || cacheContext.isSkipFrame) {
            decision.holdSnapshotAfterClear = cacheContext.filterHashChanged;
            return decision;
        }
        decision.holdSnapshotAfterClear = EvaluateDefaultRetention(evidence).holdSnapshotAfterClear &&
            cacheContext.forceClearCacheForLastFrame;
        return decision;
    }
};
} // namespace

RSFilterCahcePolicyRegistry& RSFilterCahcePolicyRegistry::Instance()
{
    static RSFilterCahcePolicyRegistry instance;
    return instance;
}

RSFilterCahcePolicyRegistry::RSFilterCahcePolicyRegistry()
{
    defaultPolicy_ = std::make_shared<DefaultCachePolicy>();
    policies_[FilterCachePolicy::DEFAULT] = defaultPolicy_;
    policies_[FilterCachePolicy::LARGE_AREA] = std::make_shared<LargeAreaCachePolicy>();
    policies_[FilterCachePolicy::AIBAR] = std::make_shared<AIBarCachePolicy>();
}

const IFilterCachePolicy& RSFilterCahcePolicyRegistry::Get(FilterCachePolicyType policyType) const
{
    auto it = policies_.find(policyType);
    if (it == policies_.end() || it->second == nullptr) {
        return *defaultPolicy_;
    }
    return *it->second;
}
} // namespace Rosen
} // namespace OHOS

#endif
