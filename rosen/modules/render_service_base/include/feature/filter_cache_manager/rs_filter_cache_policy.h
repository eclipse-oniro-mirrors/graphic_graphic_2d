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

#ifndef RENDER_SERVICE_BASE_RENDER_RS_FILTER_CACHE_POLICY_H
#define RENDER_SERVICE_BASE_RENDER_RS_FILTER_CACHE_POLICY_H

#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>

#include "feature/filter_cache_manager/rs_filter_cache_params.h"
#include "render/rs_filter.h"

namespace OHOS {
namespace Rosen {

enum class RSNGEffectType : int16_t;

RSB_EXPORT RSFilter::FilterType ToFilterType(RSNGEffectType type);

// Cache policy abstraction of the filter cache, selected per frame by Select() with the
// filter type and the large-area evidence. One method answers whether the filter cache
// of this node can be skipped this frame (planning side), the other answers whether the
// snapshot cache should be retained after the per-frame clear (render side). Policies
// are stateless and shared, so all methods must stay thread-safe (pure functions).
class RSB_EXPORT IFilterCachePolicy {
public:
    virtual ~IFilterCachePolicy() = default;

    // Whether the filter cache of this node can be skipped this frame.
    virtual SkipFrameDecision EvaluateSkipFrame(const SkipFrameEvidence& evidence) const
    {
        (void)evidence;
        return {false, 0, "default: no skip"};
    }

    // Whether the render thread should hold the snapshot cache after the per-frame clear.
    virtual RenderReuseDecision EvaluateRetention(const RenderReuseEvidence& evidence) const
    {
        (void)evidence;
        RenderReuseDecision decision;
        decision.holdSnapshotAfterClear = true;
        return decision;
    }
};

// ------------------------------ Policy registry ------------------------------ //
class RSB_EXPORT RSFilterCachePolicyRegistry final {
public:
    static RSFilterCachePolicyRegistry& Instance();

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

#endif // RENDER_SERVICE_BASE_RENDER_RS_FILTER_CACHE_POLICY_H
