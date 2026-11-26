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

#ifndef RENDER_SERVICE_BASE_INCLUDE_HPAE_FILTER_CACHE_BACKEND_H
#define RENDER_SERVICE_BASE_INCLUDE_HPAE_FILTER_CACHE_BACKEND_H

#include "common/rs_macros.h"
#include "feature/filter_cache_manager/rs_filter_cache_backend.h"
#include "hpae_base/rs_hpae_filter_cache_manager.h"

namespace OHOS {
namespace Rosen {

// IFilterCacheBackend implementation that delegates to an RSHpaeFilterCacheManager.
class RSB_EXPORT HpaeFilterCacheBackend final : public IFilterCacheBackend {
public:
    HpaeFilterCacheBackend() = default;
    ~HpaeFilterCacheBackend() override = default;
    HpaeFilterCacheBackend(const HpaeFilterCacheBackend&) = delete;
    HpaeFilterCacheBackend(HpaeFilterCacheBackend&&) = delete;
    HpaeFilterCacheBackend& operator=(const HpaeFilterCacheBackend&) = delete;
    HpaeFilterCacheBackend& operator=(HpaeFilterCacheBackend&&) = delete;

    void ResetFilterCache(std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> cachedSnapshot,
        std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> cachedFilteredSnapshot,
        RectI snapshotRegion) override
    {
        hpaeCacheManager_.ResetFilterCache(
            std::move(cachedSnapshot), std::move(cachedFilteredSnapshot), snapshotRegion);
    }

    int DrawFilter(RSPaintFilterCanvas& canvas, const std::shared_ptr<RSFilter>& filter,
        bool shouldClearFilteredCache) override
    {
        return hpaeCacheManager_.DrawFilter(canvas, filter, shouldClearFilteredCache);
    }

    std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> GetCachedSnapshot() const override
    {
        return hpaeCacheManager_.GetCachedSnapshot();
    }

    std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> GetCachedFilteredSnapshot() const override
    {
        return hpaeCacheManager_.GetCachedFilteredSnapshot();
    }

    RectI GetSnapshotRegion() const override
    {
        return hpaeCacheManager_.GetSnapshotRegion();
    }

    bool BlurContentChanged() override
    {
        return hpaeCacheManager_.BlurContentChanged();
    }

    bool UseCacheImage() const override
    {
        return hpaeCacheManager_.UseCacheImage();
    }

    void InvalidateFilterCache(FilterClearType clearType) override
    {
        hpaeCacheManager_.InvalidateFilterCache(clearType);
    }

private:
    RSHpaeFilterCacheManager hpaeCacheManager_;
};

} // namespace Rosen
} // namespace OHOS

#endif // RENDER_SERVICE_BASE_INCLUDE_HPAE_FILTER_CACHE_BACKEND_H
