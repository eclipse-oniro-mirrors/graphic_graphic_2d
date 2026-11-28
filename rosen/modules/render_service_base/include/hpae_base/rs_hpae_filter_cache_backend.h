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

#include "feature/filter_cache_manager/rs_filter_cache_backend.h"
#include "hpae_base/rs_hpae_filter_cache_manager.h"

namespace OHOS {
namespace Rosen {

// Adapter that wraps RSHpaeFilterCacheManager to implement IFilterCacheBackend.
// This allows RSFilterCacheManager to depend on the interface rather than the
// concrete HPAE class, enabling test mocking and future backend substitution.
class HpaeFilterCacheBackend : public IFilterCacheBackend {
public:
    explicit HpaeFilterCacheBackend(std::shared_ptr<RSHpaeFilterCacheManager> hpaeManager)
        : hpaeManager_(std::move(hpaeManager)) {}

    int DrawFilter(RSPaintFilterCanvas& canvas, const std::shared_ptr<RSFilter>& filter,
        bool shouldClearFilteredCache) override
    {
        return hpaeManager_->DrawFilter(canvas, filter, shouldClearFilteredCache);
    }

    void ResetFilterCache(std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> cachedSnapshot,
        std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> cachedFilteredSnapshot,
        RectI snapshotRegion) override
    {
        hpaeManager_->ResetFilterCache(std::move(cachedSnapshot),
            std::move(cachedFilteredSnapshot), snapshotRegion);
    }

    void InvalidateFilterCache(FilterClearType clearType) override
    {
        hpaeManager_->InvalidateFilterCache(clearType);
    }

    std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> GetCachedSnapshot() const override
    {
        return hpaeManager_->GetCachedSnapshot();
    }

    std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> GetCachedFilteredSnapshot() const override
    {
        return hpaeManager_->GetCachedFilteredSnapshot();
    }

    RectI GetSnapshotRegion() const override
    {
        return hpaeManager_->GetSnapshotRegion();
    }

    bool BlurContentChanged() const override
    {
        return hpaeManager_->BlurContentChanged();
    }

    bool UseCacheImage() const override
    {
        return hpaeManager_->UseCacheImage();
    }

    // Provide access to the underlying manager for callers that still need it.
    std::shared_ptr<RSHpaeFilterCacheManager> GetHpaeManager() const { return hpaeManager_; }

private:
    std::shared_ptr<RSHpaeFilterCacheManager> hpaeManager_;
};

} // namespace Rosen
} // namespace OHOS

#endif // RENDER_SERVICE_BASE_INCLUDE_HPAE_FILTER_CACHE_BACKEND_H
