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

#ifndef RENDER_SERVICE_BASE_EFFECT_RS_RENDER_FILTER_CACHE_TRAITS_H
#define RENDER_SERVICE_BASE_EFFECT_RS_RENDER_FILTER_CACHE_TRAITS_H

// Per-filter-type facets of NG render filters.
//
// RSNGRenderFilterCacheTraits answers the two type-level questions the
// cache pipeline asks a filter; each facet has its own consumer and lifecycle:
//
// - CanSkipFrame(filter): "given THIS filter's current parameters, may the
// current frame be skipped?" A runtime predicate, evaluated per frame by
// the skip-frame path. To make a new type skippable, specialize here and
// evaluate the filter's own parameters (client switch, blur radius, ...).
// The scheduling policy (large area, region change, interval) stays in
// FilterCachePolicy; the controller only combines the two booleans, so no
// filter parameter ever crosses the filter boundary.
//
// - cachePolicy: "which cache-scheduling profile owns this type?" A
// compile-time declaration, asked once when the NG filter is attached to
// its drawing-filter wrapper. Blur-family types declare LARGE_AREA so the
// policy travels with the filter itself instead of being looked up by
// type at planning time.
//
// A specialization replaces the whole primary template, so it must state both
// facets explicitly (defaults: not skippable, DEFAULT policy). The primary
// template lives in effect/rs_render_filter_base.h.

#include "common/rs_optional_trace.h"
#include "effect/rs_render_filter_base.h"

namespace OHOS {
namespace Rosen {

// Filter-local capability threshold (pixels): below this a blur is cheap enough
// that skipping frames is not worth the visual cost.
constexpr float SKIP_FRAME_BLUR_THRESHOLD = 25.0.f;

template<>
struct RSNGRenderFilterCacheTraits<RSNGEffectType::BLUR> {
    static constexpr FilterCachePolicyType cachePolicy = FilterCachePolicyType::LARGE_AREA;
    static bool CanSkipFrame(const RSNGRenderBlurFilter& filter)
    {
        auto radiusX = filter.Getter<BlurRadiusXRenderTag>()->Get();
        auto radiusY = filter.Getter<BlurRadiusYRenderTag>()->Get();
        return radiusX > SKIP_FRAME_BLUR_THRESHOLD || radiusY > SKIP_FRAME_BLUR_THRESHOLD;
    }
};

template<>
struct RSNGRenderFilterCacheTraits<RSNGEffectType::MATERIAL_BLUR> {
    static constexpr FilterCachePolicyType cachePolicy = FilterCachePolicyType::LARGE_AREA;
    static bool CanSkipFrame(const RSNGRenderMaterialBlurFilter& filter)
    {
        auto radius = filter.Getter<MaterialBlurRadiusRenderTag>()->Get();
        return radius > SKIP_FRAME_BLUR_THRESHOLD;
    }
};

template<>
struct RSNGRenderFilterCacheTraits<RSNGEffectType::FROSTED_GLASS_BLUR> {
    static constexpr FilterCachePolicyType cachePolicy = FilterCachePolicyType::LARGE_AREA;
    static bool CanSkipFrame(const RSNGRenderFrostedGlassBlurFilter& filter)
    {
        auto enabled = filter.Getter<FrostedGlassBlurSkipFrameEnableRenderTag>()->Get();
        auto blurRadius = filter.Getter<FrostedGlassBlurRadiusRenderTag>()->Get();
        RS_OPTIONAL_TRACE_NAME_FMT("FROSTED_GLASS_BLUR client set skip = %d", static_cast<int>(enabled));
        return enabled && blurRadius > SKIP_FRAME_BLUR_THRESHOLD;
    }
};

template<>
struct RSNGRenderFilterCacheTraits<RSNGEffectType::FROSTED_GLASS> {
    static constexpr FilterCachePolicyType cachePolicy = FilterCachePolicyType::LARGE_AREA;
    static bool CanSkipFrame(const RSNGRenderFrostedGlassFilter& filter)
    {
        bool enabled = filter.Getter<FrostedGlassSkipFrameEnableRenderTag>()->Get();
        auto blurParams = filter.Getter<FrostedGlassBlurParamsRenderTag>()->Get();
        RS_OPTIONAL_TRACE_NAME_FMT("FROSTED_GLASS client set skip = %d", static_cast<int>(enabled));
        return enabled && (blurParams[0] > SKIP_FRAME_BLUR_THRESHOLD ||
            blurParams[0] * blurParams[1] > SKIP_FRAME_BLUR_THRESHOLD);
    }
};

} // namespace Rosen
} // namespace OHOS

#endif // RENDER_SERVICE_BASE_EFFECT_RS_RENDER_FILTER_CACHE_TRAITS_H