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

#include "effect/rs_render_property_tag.h"
#include "platform/common/rs_system_properties.h"

namespace OHOS {
namespace Rosen {
namespace {

// Default policy: no opinion on any facet.
class DefaultCachePolicy final : public IFilterCachePolicy {
};

// Blur-family filters (blur / material / frosted glass): skip on large areas
// when the region is stable. Whether the filter's own parameters allow skipping
// is decided by the filter (see RSNGRenderFilterCacheTraits); this policy
// only owns the scheduling heuristics.
class LargeAreaCachePolicy final : public IFilterCachePolicy {
public:
    SkipFrameDecision EvaluateSkipFrame(const SkipFrameEvidence& evidence) const override
    {
        if (!evidence.isLargeArea || evidence.isFilterRegionChanged) {
            return {false, 0, "LargeArea:NoSkip"};
        }
        return {true, RSSystemProperties::GetFilterCacheUpdateInterval(), "LargeArea:Skip"};
    }
};

// AIBar: fixed skip interval.
class AIBarCachePolicy final : public IFilterCachePolicy {
public:
    SkipFrameDecision EvaluateSkipFrame(const SkipFrameEvidence&) const override
    {
        return {false, AIBAR_CACHE_UPDATE_INTERVAL, "AIBar:Skip"};
    }

    RenderReuseDecision EvaluateRetention(const RenderReuseEvidence& evidence) const override
    {
        RenderReuseDecision decision;
        decision.suppressHpaeForceUpdate = true;
        decision.holdSnapshotAfterClear = evidence.cacheContext.forceClearCacheForLastFrame;
        return decision;
    }
};
} // namespace

RSFilter::FilterType ToFilterType(RSNGEffectType type)
{
    switch (type) {
        case RSNGEffectType::BLUR:
            return RSFilter::BLUR;
        case RSNGEffectType::MATERIAL_BLUR:
        case RSNGEffectType::MATERIAL:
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

RSFilterCachePolicyRegistry::RSFilterCachePolicyRegistry()
{
    defaultPolicy_ = std::make_shared<DefaultCachePolicy>();
    policies_[FilterCachePolicyType::DEFAULT] = defaultPolicy_;
    policies_[FilterCachePolicyType::LARGE_AREA] = std::make_shared<LargeAreaCachePolicy>();
    policies_[FilterCachePolicyType::AIBAR] = std::make_shared<AIBarCachePolicy>();
}

RSFilterCachePolicyRegistry& RSFilterCachePolicyRegistry::Instance()
{
    static RSFilterCachePolicyRegistry instance;
    return instance;
}

const IFilterCachePolicy& RSFilterCachePolicyRegistry::Get(FilterCachePolicyType policyType) const
{
    auto it = policies_.find(policyType);
    return it == policies_.end() ? *defaultPolicy_ : *it->second;
}

} // namespace Rosen
} // namespace OHOS
