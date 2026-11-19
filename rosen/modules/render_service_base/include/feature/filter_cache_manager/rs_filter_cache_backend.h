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

#include <memory>

#include "common/rs_common_def.h"
#include "common/rs_rect.h"
#include "pipeline/rs_paint_filter_canvas.h"

namespace OHOS {
namespace Rosen {
class RSFilter;

// Backend abstraction used by RSFilterCacheManager (dependency inversion):
// the cache manager depends only on this interface, while concrete backends
// (e.g. HpaeFilterCacheBackend) own their own cache state and exchange
// snapshots with the cache manager via ResetFilterCache()/GetCached*().
class IFilterCacheBackend {
public:
    virtual ~IFilterCacheBackend() = default;

    virtual void ResetFilterCache(std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> cachedSnapshot,
        std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> cachedFilteredSnapshot, RectI snapshotRegion) = 0;

    virtual int DrawFilter(RSPaintFilterCanvas& canvas, const std::shared_ptr<RSFilter>& filter,
        bool shouldClearFilteredCache) = 0;

    virtual std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> GetCachedSnapshot() const = 0;
    virtual std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> GetCachedFilteredSnapshot() const = 0;
    virtual RectI GetSnapshotRegion() const = 0;

    virtual bool BlurContentChanged() = 0;
    virtual bool UseCacheImage() const = 0;

    virtual void InvalidateFilterCache(FilterCacheType clearType) = 0;
};
} // namespace Rosen
} // namespace OHOS

#endif // RENDER_SERVICE_BASE_FEATURE_FILTER_CACHE_MANAGER_RS_FILTER_CACHE_BACKEND_H
