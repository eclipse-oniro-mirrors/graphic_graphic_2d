/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#ifndef RENDER_SERVICE_BASE_PROPERTY_RS_FILTER_CACHE_MANAGER_H
#define RENDER_SERVICE_BASE_PROPERTY_RS_FILTER_CACHE_MANAGER_H

#include <atomic>
#if (defined(RS_ENABLE_GL) || defined(RS_ENABLE_VK))
#include <condition_variable>

#include "common/rs_macros.h"
#include "common/rs_rect.h"
#include "feature/filter_cache_manager/rs_filter_cache_params.h"
#include "pipeline/rs_paint_filter_canvas.h"
#include "render/rs_filter.h"
#include "utils/rect.h"

namespace OHOS {
namespace Rosen {
class RSDrawingFilter;
class IFilterCacheBackend;
// Note: we don't care about if the filter will be applied to background or foreground, the caller should take care of
// this. This means if both background and foreground need to apply filter, the caller should create two
// RSFilterCacheManager, pass the correct dirty region, and call the DrawFilter() in correct order.
// Warn: Using filter cache in multi-thread environment may cause GPU memory leak or invalid textures.
// Note: the manager does not depend on RSFilterCachePlanner; all data exchange with the planning side
// goes through FilterCacheContext (in) and StoreFeedback (out).
class RSB_EXPORT RSFilterCacheManager final {
public:
    RSFilterCacheManager();
    ~RSFilterCacheManager();
    RSFilterCacheManager(const RSFilterCacheManager&) = delete;
    RSFilterCacheManager(const RSFilterCacheManager&&) = delete;
    RSFilterCacheManager& operator=(const RSFilterCacheManager&) = delete;
    RSFilterCacheManager& operator=(const RSFilterCacheManager&&) = delete;

    // ------------------------------ Render public API ------------------------------ //
    void DrawFilter(RSPaintFilterCanvas& canvas, const std::shared_ptr<RSDrawingFilter>& filter,
        NodeId nodeId, bool manuallyHandleFilterCache = false, bool shouldClearFilteredCache = true,
        const std::optional<Drawing::RectI>& srcRect = std::nullopt,
        const std::optional<Drawing::RectI>& dstRect = std::nullopt);

    const std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> GeneratedCachedEffectData(
        RSPaintFilterCanvas& canvas, const std::shared_ptr<RSDrawingFilter>& filter, NodeId filterId,
        const std::optional<Drawing::RectI>& srcRect = std::nullopt,
        const std::optional<Drawing::RectI>& dstRect = std::nullopt);

    void CompactFilterCache();
    FilterCacheType GetCachedType() const;
    const RectI& GetCachedImageRegion() const;
    bool IsFilterCacheValidForOcclusion();
    bool IsFilterCacheValidForPartialRender() const;
    bool IsFilterCacheMemExceedThreshold() const;

    inline bool IsCacheValid() const
    {
        return cachedSnapshot_ != nullptr || cachedFilteredSnapshot_ != nullptr;
    }

    void ResetFilterCache(std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> cachedSnapshot,
        std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> cachedFilteredSnapshot, RectI snapshotRegion,
        bool isHpaeCachedFilteredSnapshot = false);
    void InvalidateFilterCache(FilterCacheType clearType = FilterCacheType::BOTH);
    bool DrawFilterUsingHpae(RSPaintFilterCanvas& paintFilterCanvas, const std::shared_ptr<RSFilter>& filter,
            IFilterCacheBackend* cacheBackend, NodeId nodeId);

    // ------------------------------ Sync API ------------------------------ // 
    void ApplyCacheContext(const FilterCacheContext& cacheContext);
    StoreFeedback BuildStoreFeedback();

    // ------------------------------ Static Config ------------------------------ // 
    static void SetFilterInvalid(bool invalidFilter);
    static bool GetFilterInvalid();
    static void SetFrameTimestamp(int64_t timestamp) { frameTimestamp_ = timestamp; }
    static int64_t GetFrameTimestamp() { return frameTimestamp_; }
    static void SetEffectMergeEnabledByCCM(bool ccmEnable);
    static bool IsEffectMergeEnabled();
    static void SetFilterCacheEnabledByCCM(bool ccmEnable);
    static bool IsFilterCacheEnabled();

    std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> GetCachedSnapshot() const { return cachedSnapshot_; }
    std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> GetCachedFilteredSnapshot() const {
        return cachedFilteredSnapshot_;
    }
    RectI GetSnapshotRegion() const { return snapshotRegion_; }
    bool LastHpaeClearCache() const;
    bool ClearCacheAfterDrawing() const { return renderClearFilteredCacheAfterDrawing_; }

private:
    void TakeSnapshot(RSPaintFilterCanvas& canvas, const std::shared_ptr<RSDrawingFilter>& filter,
        const Drawing::RectI& srcRect, NodeId filterId = INVALID_NODEID);
    void GenerateFilteredSnapshot(
        RSPaintFilterCanvas& canvas, const std::shared_ptr<RSDrawingFilter>& filter, const Drawing::RectI& dstRect);
    bool DrawFilterWithoutSnapshot(RSPaintFilterCanvas& canvas, const std::shared_ptr<RSDrawingFilter>& filter,
        const Drawing::RectI& dst, bool shouldClearFilteredCache);
    void DrawCachedFilteredSnapshot(RSPaintFilterCanvas& canvas, const Drawing::RectI& dstRect,
        const std::shared_ptr<RSDrawingFilter>& filter) const;
    bool CanDiscardCanvas(RSPaintFilterCanvas& canvas, const Drawing::RectI& dstRect) const;
    std::tuple<Drawing::RectI, Drawing::RectI> ValidateParams(RSPaintFilterCanvas& canvas,
        const std::optional<Drawing::RectI>& srcRect, const std::optional<Drawing::RectI>& dstRect);
    std::shared_ptr<Drawing::Surface> CreateOffscreenSurface(Drawing::Surface* surface,
        const Drawing::RectI& offscreenRect, const std::shared_ptr<RSDrawingFilter>& filter) const;
    std::string GetCacheState() const;
    void ClearFilterCache();
    void ReplaceCachedEffectData(std::shared_ptr<Drawing::Image> image, const Drawing::RectI& rect,
        int64_t timestamp, std::shared_ptr<RSPaintFilterCanvas::CachedEffectData>& targetCache,
        std::shared_ptr<IGECacheProvider> cacheProvider = nullptr);

    bool ForceUpadateCacheByHpae();

    // Decided by the selected cache policy with the render-side evidence.
    bool ShouldHoldSnapshotAfterClear() const;

    std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> cachedSnapshot_ = nullptr;
    std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> cachedFilteredSnapshot_ = nullptr;
    RectI snapshotRegion_; // Note: in device coordinate.
    std::unique_ptr<IFilterCacheBackend> cacheBackend_;
    bool isHpaeCachedFilteredSnapshot_ = false;
    bool snapshotNeedUpdate_ = false;
    bool takeNewSnapshot_ = false;

    // clear one of snapshot cache and filtered cache after drawing
    // All renderXXX variables should be read & written by render_thread or OnSync() function
    bool renderClearFilteredCacheAfterDrawing_ = false;
    // whether to hold the snapshot cache after the per-frame clear, set in ClearFilterCache()
    bool holdSnapshotAfterClear_ = false;

    // Cross-phase state
    FilterCacheContext cacheContext_;
    // Render -> staging feedback, reported by BuildStoreFeedback
    StoreFeedback storeFeedback_;

    static int64_t frameTimestamp_;
    static inline std::atomic_bool filterInvalid_ = false; // Used to notify render thread need to clear gpu memory.
    static std::atomic<bool> ccmEffectMergeEnable_;
    static std::atomic<bool> filterCacheEnabled_;
};
} // namespace Rosen
} // namespace OHOS
#endif

#endif // RENDER_SERVICE_BASE_PROPERTY_RS_FILTER_CACHE_MANAGER_H
