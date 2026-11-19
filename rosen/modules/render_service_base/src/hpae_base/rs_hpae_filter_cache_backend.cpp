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

#include "hpae_base/rs_hpae_filter_cache_backend.h"

namespace OHOS {
namespace Rosen {

void HpaeFilterCacheBackend::ResetFilterCache(
    std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> cachedSnapshot,
    std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> cachedFilteredSnapshot, RectI snapshotRegion)
{
    hpaeCacheManager_.ResetFilterCache(
        std::move(cachedSnapshot), std::move(cachedFilteredSnapshot), snapshotRegion);
}

int HpaeFilterCacheBackend::DrawFilter(
    RSPaintFilterCanvas& canvas, const std::shared_ptr<RSFilter>& filter, bool shouldClearFilteredCache)
{
    return hpaeCacheManager_.DrawFilter(canvas, filter, shouldClearFilteredCache);
}

std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> HpaeFilterCacheBackend::GetCachedSnapshot() const
{
    return hpaeCacheManager_.GetCachedSnapshot();
}

std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> HpaeFilterCacheBackend::GetCachedFilteredSnapshot() const
{
    return hpaeCacheManager_.GetCachedFilteredSnapshot();
}

RectI HpaeFilterCacheBackend::GetSnapshotRegion() const
{
    return hpaeCacheManager_.GetSnapshotRegion();
}

bool HpaeFilterCacheBackend::BlurContentChanged()
{
    return hpaeCacheManager_.BlurContentChanged();
}

bool HpaeFilterCacheBackend::UseCacheImage() const
{
    return hpaeCacheManager_.UseCacheImage();
}

void HpaeFilterCacheBackend::InvalidateFilterCache(FilterCacheType clearType)
{
    hpaeCacheManager_.InvalidateFilterCache(clearType);
}
} // namespace Rosen
} // namespace OHOS
