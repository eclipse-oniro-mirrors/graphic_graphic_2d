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

#ifndef RENDER_SERVICE_BASE_FEATURE_FILTER_CACHE_MANAGER_RS_FILTER_CACHE_POLICY_H
#define RENDER_SERVICE_BASE_FEATURE_FILTER_CACHE_MANAGER_RS_FILTER_CACHE_POLICY_H

#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>

#include "feature/filter_cache_manager/rs_filter_cache_params.h"
#include "render/rs_filter.h"

namespace OHOS {
namespace Rosen {

// NG effect types live in effect/rs_render_property_tag.h; forward declaration
// keeps this header free of the NG-layer include.
enum class RSNGEffectType : int16_t;

// NG filters report COMPOUND_EFFECT through the legacy FilterType, so the real
// NG head type must be mapped back to the filter family it belongs to. The
// cache policy itself is never looked up by type: filters declare it (see
// FilterCachePolicyType and the blur/AIBar generation points).
RSB_EXPORT RSFilter::FilterType ToFilterType(RSNGEffectType type);

// ------------------------------ Unified policy interface ------------------------------ //
// Stateless and shared per FilterType. A policy overrides only the facets it cares about.
class RSB_EXPORT IFilterCachePolicy {
public:
    virtual ~IFilterCachePolicy() = default;

    // Staging: generate the skip-frame budget.
    virtual SkipFrameDecision EvaluateSkipFrame(const SkipFrameEvidence& evidence) const
    {
        (void)evidence;
        return {false, 0, "default: no skip"};
    }

    // Render: retention / HPAE behaviour.
    // The default encodes normal (non-AIBAR) behaviour: do not suppress the
    // HPAE force update, and hold the snapshot after clear.
    virtual RenderReuseDecision EvaluateRetention(const RenderReuseEvidence& evidence) const
    {
        (void)evidence;
        RenderReuseDecision decision;
        decision.holdSnapshotAfterClear = true;
        return decision;
    }
};

// ------------------------------ Policy registry ------------------------------ //
// Init-once, read-only after construction, so it is safe to share between the
// main thread and the render thread. Keyed by the policy profile the filter
// declared (see FilterCachePolicyType), not by FilterType.
class RSB_EXPORT RSFilterCachePolicyRegistry final {
public:
    static RSFilterCachePolicyRegistry& Instance();

    // Return the policy registered for the profile, or the default policy.
    const IFilterCachePolicy& Get(FilterCachePolicyType policyType) const;

private:
    RSFilterCachePolicyRegistry();
    ~RSFilterCachePolicyRegistry() = default;
    RSFilterCachePolicyRegistry(const RSFilterCachePolicyRegistry&) = delete;
    RSFilterCachePolicyRegistry& operator=(const RSFilterCachePolicyRegistry&) = delete;

    std::unordered_map<FilterCachePolicyType, std::shared_ptr<IFilterCachePolicy>> policies_;
    std::shared_ptr<IFilterCachePolicy> defaultPolicy_;
};

} // namespace Rosen
} // namespace OHOS

#endif // RENDER_SERVICE_BASE_FEATURE_FILTER_CACHE_MANAGER_RS_FILTER_CACHE_POLICY_H
