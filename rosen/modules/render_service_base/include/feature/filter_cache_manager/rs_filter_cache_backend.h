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

#ifndef RENDER_SERVICE_BASE_FEATURE_FILTER_CACHE_MANAGER_RS_FILTER_CACHE_BACKEND_H
#define RENDER_SERVICE_BASE_FEATURE_FILTER_CACHE_MANAGER_RS_FILTER_CACHE_BACKEND_H

#include "common/rs_common_def.h"
#include "common/rs_rect.h"
#include "feature/filter_cache_manager/rs_filter_cache_params.h"
#include "pipeline/rs_paint_filter_canvas.h"
#include "render/rs_filter.h"

namespace OHOS {
namespace Rosen {

class RSDrawingFilter;

// Allows RSFilterCacheManager to work with any backend implementation,
// enabling mocking in unit tests and future backend substitution.
class IFilterCacheBackend {
public:
    virtual ~IFilterCacheBackend() = default;

    // Draw the filter using the backend. Returns 0 on success, non-zero on failure.
    virtual int DrawFilter(RSPaintFilterCanvas& canvas, const std::shared_ptr<RSFilter>& filter,
        bool shouldClearFilteredCache) = 0;

    // Reset the backend's cache to match the given snapshot / filtered snapshot / region.
    virtual void ResetFilterCache(std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> cachedSnapshot,
        std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> cachedFilteredSnapshot,
        RectI snapshotRegion) = 0;

    // Invalidate (clear) the backend's cache for the given type.
    virtual void InvalidateFilterCache(FilterClearType clearType) = 0;

    // Query the backend's cached data.
    virtual std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> GetCachedSnapshot() const = 0;
    virtual std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> GetCachedFilteredSnapshot() const = 0;
    virtual RectI GetSnapshotRegion() const = 0;

    // Whether the blur content changed in the last draw.
    virtual bool BlurContentChanged() const = 0;

    // Whether the backend is using a cached image.
    virtual bool UseCacheImage() const = 0;
};

} // namespace Rosen
} // namespace OHOS

#endif // RENDER_SERVICE_BASE_FEATURE_FILTER_CACHE_MANAGER_RS_FILTER_CACHE_BACKEND_H