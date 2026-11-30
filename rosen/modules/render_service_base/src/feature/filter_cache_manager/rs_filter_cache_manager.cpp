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

#include "feature/filter_cache_manager/rs_filter_cache_manager.h"
#include "rs_trace.h"
#include "common/rs_occlusion_region.h"
#include "render/rs_filter.h"
#include "rs_profiler.h"

#if (defined(RS_ENABLE_GL) || defined(RS_ENABLE_VK))
#include "hpae_base/rs_hpae_base_data.h"
#include "hpae_base/rs_hpae_filter_cache_backend.h"
#include "hpae_base/rs_hpae_filter_cache_manager.h"
#include "src/image/SkImage_Base.h"

#include "common/rs_optional_trace.h"
#include "draw/canvas.h"
#include "draw/surface.h"
#include "drawable/rs_property_drawable_utils.h"
#include "effect/rs_render_filter_base.h"
#include "memory/rs_tag_tracker.h"
#include "platform/common/rs_log.h"
#include "platform/common/rs_system_properties.h"
#include "render/rs_drawing_filter.h"
#include "feature/filter_cache_manager/rs_filter_cache_memory_controller.h"
#include "render/rs_high_performance_visual_engine.h"

#ifdef USE_M133_SKIA
#include "include/gpu/ganesh/GrBackendSurface.h"
#else
#include "include/gpu/GrBackendSurface.h"
#endif

namespace OHOS {
namespace Rosen {

int64_t RSFilterCacheManager::frameTimestamp_ = 0;

std::atomic<bool> RSFilterCacheManager::ccmEffectMergeEnable_ = RSSystemProperties::GetEffectMergeEnabled();
void RSFilterCacheManager::SetEffectMergeEnabledByCCM(bool ccmEnable)
{
    ccmEffectMergeEnable_.store(ccmEnable);
}
bool RSFilterCacheManager::IsEffectMergeEnabled()
{
    return ccmEffectMergeEnable_.load() && RSSystemProperties::GetEffectMergeEnabled();
}
std::atomic<bool> RSFilterCacheManager::filterCacheEnabled_ =
    RSSystemProperties::GetFilterCacheEnabled() && RSUniRenderJudgement::IsUniRender();
void RSFilterCacheManager::SetFilterInvalid(bool invalidFilter)
{
    filterInvalid_ = invalidFilter;
}
bool RSFilterCacheManager::GetFilterInvalid()
{
    return filterInvalid_;
}
void RSFilterCacheManager::SetFilterCacheEnabledByCCM(bool ccmEnable)
{
    filterCacheEnabled_.store(
        ccmEnable && RSSystemProperties::GetFilterCacheEnabled() && RSUniRenderJudgement::IsUniRender());
}
bool RSFilterCacheManager::IsFilterCacheEnabled()
{
    return filterCacheEnabled_.load();
}

RSFilterCacheManager::RSFilterCacheManager()
{
    auto hpaeManager = std::make_shared<RSHpaeFilterCacheManager>();
    backend_ = std::make_unique<HpaeFilterCacheBackend>(std::move(hpaeManager));
}

RSFilterCacheManager::~RSFilterCacheManager()
{
    InvalidateFilterCache(FilterClearType::BOTH, "manager destroyed");
}

void RSFilterCacheManager::DrawFilter(RSPaintFilterCanvas& canvas, const std::shared_ptr<RSDrawingFilter>& filter,
    NodeId nodeId, bool manuallyHandleFilterCache, bool shouldClearFilteredCache,
    const std::optional<Drawing::RectI>& srcRect,
    const std::optional<Drawing::RectI>& dstRect)
{
    const bool rsGPUMeasure = RS_PROFILER_IS_GPU_MEASURE_MODE();
    if (rsGPUMeasure) {
        ClearFilterCache();
    }

    takeNewSnapshot_ = false;
    RS_OPTIONAL_TRACE_FUNC();
#if defined(ROSEN_OHOS)
    if (nodeId != 0 && DrawFilterUsingHpae(canvas, filter, nodeId)) {
        return;
    }
#endif

    const auto& [src, dst] = ValidateParams(canvas, srcRect, dstRect);
    bool needNewSnapshotAndSrcIsEmpty = (!IsCacheValid() && src.IsEmpty());
    if (needNewSnapshotAndSrcIsEmpty || dst.IsEmpty()) {
        return;
    }

    RS_TRACE_NAME_FMT("RSFilterCacheManager::DrawFilter status: %s", GetCacheState().c_str());
#ifdef RS_ENABLE_GPU
    RSTagTracker tag = filter->GetFilterType() == RSFilter::FilterType::MATERIAL ?
        RSTagTracker(canvas.GetGPUContext(), RSTagTracker::TAGTYPE::TAG_FILTER_MATERIAL_CACHE) :
        RSTagTracker(canvas.GetGPUContext(), RSTagTracker::TAGTYPE::TAG_FILTER_CACHE);
    RSTagTracker tagTracker(canvas.GetGPUContext(), RSTagTracker::SOURCETYPE::SOURCE_FILTERCACHEENABLEVMA, nodeId);
#endif
    if (!IsCacheValid()) {
        if (HveFilter::GetHveFilter().HasValidFilterNode(canvas, nodeId)) {
            TakeSnapshot(canvas, filter, src, nodeId);
        } else {
            TakeSnapshot(canvas, filter, src);
        }
    }
    if (cachedFilteredSnapshot_ == nullptr || cachedFilteredSnapshot_->cachedImage_ == nullptr) {
        bool drawWithoutSnapshotSuccess =
            manuallyHandleFilterCache ? DrawFilterWithoutSnapshot(canvas, filter, dst, shouldClearFilteredCache) :
            DrawFilterWithoutSnapshot(canvas, filter, dst, holdSnapshotAfterClear_);
        if (drawWithoutSnapshotSuccess) {
            return;
        }
        GenerateFilteredSnapshot(canvas, filter, dst);
    }
    DrawCachedFilteredSnapshot(canvas, dst, filter);
}

const std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> RSFilterCacheManager::GeneratedCachedEffectData(
    RSPaintFilterCanvas& canvas, const std::shared_ptr<RSDrawingFilter>& filter, NodeId filterId,
    const std::optional<Drawing::RectI>& srcRect, const std::optional<Drawing::RectI>& dstRect)
{
    takeNewSnapshot_ = false;
    RS_OPTIONAL_TRACE_FUNC();
    const auto& [src, dst] = ValidateParams(canvas, srcRect, dstRect);
    bool needNewSnapshotAndSrcIsEmpty = ((!IsCacheValid() || snapshotNeedUpdate_) && src.IsEmpty());
    if (needNewSnapshotAndSrcIsEmpty || dst.IsEmpty()) {
        return nullptr;
    }
    RS_TRACE_NAME_FMT("RSFilterCacheManager::GeneratedCachedEffectData status: %s", GetCacheState().c_str());
#ifdef RS_ENABLE_GPU
    RSTagTracker tagTrackerCache(canvas.GetGPUContext(), RSTagTracker::TAGTYPE::TAG_FILTER_CACHE);
#endif
    if (!IsCacheValid()) {
        if (HveFilter::GetHveFilter().HasValidFilterNode(canvas, filterId)) {
            TakeSnapshot(canvas, filter, src, filterId);
        } else {
            TakeSnapshot(canvas, filter, src);
        }
    } else if (snapshotNeedUpdate_) {
        if (canvas.GetSurface()) {
            RS_TRACE_NAME_FMT("ForceTakeSnapshot: %s", src.ToString().c_str());
            auto snapshot = canvas.GetSurface()->GetImageSnapshot(src, false);
            filter->PreProcess(snapshot);
            ReplaceCachedEffectData(std::move(snapshot), src,
                GetFrameTimestamp(), cachedSnapshot_);
            InvalidateFilterCache(FilterClearType::FILTERED_SNAPSHOT, "snapshot refreshed");
        }
    }
    bool suppressHpaeForceUpdate = RSFilterCachePolicyRegistry::Instance().Get(cacheContext_.cachePolicy)
                                    .EvaluateRetention(RenderReuseEvidence(cacheContext_, GetCachedType()))
                                    .suppressHpaeForceUpdate;
    // snapshotNeedUpdate_ is used to notify update snapshot for next frame
    // if GetBlurContentChanged(), snapshot should be task again
    snapshotNeedUpdate_ = RSHpaeBaseData::GetInstance().GetBlurContentChanged() &&
        !cacheContext_.forceUseCache && !suppressHpaeForceUpdate;

    if (cachedFilteredSnapshot_ == nullptr || cachedFilteredSnapshot_->cachedImage_ == nullptr) {
        GenerateFilteredSnapshot(canvas, filter, dst);
    }

    // Keep a reference to the cached image, since CompactCache may invalidate it.
    auto cachedFilteredSnapshot = cachedFilteredSnapshot_;
    return cachedFilteredSnapshot;
}

void RSFilterCacheManager::CompactFilterCache()
{
    if (ForceUpadateCacheByHpae()) {
        RS_TRACE_NAME("blur content changed");
        holdSnapshotAfterClear_ = true;
    }

    InvalidateFilterCache(holdSnapshotAfterClear_ ?
        FilterClearType::FILTERED_SNAPSHOT : FilterClearType::SNAPSHOT,
        holdSnapshotAfterClear_ ? "compact after draw, hold snapshot" : "compact after draw");
}

FilterCacheType RSFilterCacheManager::GetCachedType() const
{
    if (cachedSnapshot_ != nullptr) {
        return FilterCacheType::SNAPSHOT;
    }

    if (cachedFilteredSnapshot_ != nullptr) {
        return FilterCacheType::FILTERED_SNAPSHOT;
    }
    return FilterCacheType::NONE;
}

const RectI& RSFilterCacheManager::GetCachedImageRegion() const
{
    static const auto emptyRect = RectI();
    return IsCacheValid() ? snapshotRegion_ : emptyRect;
}

bool RSFilterCacheManager::IsFilterCacheValidForOcclusion()
{
    auto cacheType = GetCachedType();
    RS_OPTIONAL_TRACE_NAME_FMT("RSFilterCacheManager::IsFilterCacheValidForOcclusion cacheType:%d clearType_:%d"
        " offscreenNodeId_: %" PRIu64,
        cacheType, cacheContext_.clearType, cacheContext_.offscreenNodeId);
    ROSEN_LOGD("RSFilterCacheManager::IsFilterCacheValidForOcclusion cacheType:%{public}d clearType_:%{public}d"
        " offscreenNodeId_: %{public}" PRIu64,
        static_cast<int>(cacheType), static_cast<int>(cacheContext_.clearType), cacheContext_.offscreenNodeId);
    return cacheType != FilterCacheType::NONE && cacheContext_.offscreenNodeId == INVALID_NODEID;
}

bool RSFilterCacheManager::IsFilterCacheValidForPartialRender() const
{
    auto cacheType = GetCachedType();
    RS_OPTIONAL_TRACE_NAME_FMT("RSFilterCacheManager::IsFilterCacheValidForPartialRender"
        " cacheType:%d clearType_:%d", cacheType, cacheContext_.clearType);
    ROSEN_LOGD("RSFilterCacheManager::IsFilterCacheValidForPartialRender cacheType:%{public}d"
        " clearType_:%{public}d", static_cast<int>(cacheType), static_cast<int>(cacheContext_.clearType));
    return cacheType == FilterCacheType::FILTERED_SNAPSHOT;
}

bool RSFilterCacheManager::IsFilterCacheMemExceedThreshold() const
{
    return RSFilterCacheMemoryController::Instance().IsFilterCacheMemExceedThreshold();
}

void RSFilterCacheManager::ResetFilterCache(std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> cachedSnapshot,
    std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> cachedFilteredSnapshot, RectI snapshotRegion,
    bool isHpaeCachedFilteredSnapshot)
{
    // using filter results from HPAE
    // Update cachedSnapshot and cachedFilteredSnapshot only if their images are valid (not null)
    if (cachedSnapshot && cachedSnapshot->cachedImage_) {
        ReplaceCachedEffectData(cachedSnapshot->cachedImage_, cachedSnapshot->cachedRect_,
            cachedSnapshot->timestamp_, cachedSnapshot_);
    } else {
        InvalidateFilterCache(FilterClearType::SNAPSHOT, "hpae snapshot invalid");
    }
    if (cachedFilteredSnapshot && cachedFilteredSnapshot->cachedImage_) {
        ReplaceCachedEffectData(
            cachedFilteredSnapshot->cachedImage_, cachedFilteredSnapshot->cachedRect_,
            cachedFilteredSnapshot->timestamp_, cachedFilteredSnapshot_);
        isHpaeCachedFilteredSnapshot_ = isHpaeCachedFilteredSnapshot;
    } else {
        InvalidateFilterCache(FilterClearType::FILTERED_SNAPSHOT, "hpae filtered snapshot invalid");
        isHpaeCachedFilteredSnapshot_ = false;
    }
    snapshotRegion_ = snapshotRegion;
}

void RSFilterCacheManager::InvalidateFilterCache(FilterClearType clearType, const std::string& reason)
{
    if (backend_) {
        backend_->InvalidateFilterCache(clearType);
    }

    auto invalidateCache = [](std::shared_ptr<RSPaintFilterCanvas::CachedEffectData>& cache) {
        if (cache) {
            RSFilterCacheMemoryController::Instance().ReduceFilterCacheMem(
                static_cast<int64_t>(cache->cachedRect_.GetHeight()) * cache->cachedRect_.GetWidth());
            cache.reset();
        }
    };

    switch (clearType) {
        case FilterClearType::BOTH:
            RS_OPTIONAL_TRACE_NAME_FMT("RSFilterCacheManager::InvalidateFilterCache BOTH reason:%s", reason.c_str());
            invalidateCache(cachedSnapshot_);
            invalidateCache(cachedFilteredSnapshot_);
            break;
        case FilterClearType::SNAPSHOT:
            RS_OPTIONAL_TRACE_NAME_FMT("RSFilterCacheManager::InvalidateFilterCache SNAPSHOT reason:%s",
                reason.c_str());
            invalidateCache(cachedSnapshot_);
            break;
        case FilterClearType::FILTERED_SNAPSHOT:
            RS_OPTIONAL_TRACE_NAME_FMT("RSFilterCacheManager::InvalidateFilterCache FILTERED_SNAPSHOT reason:%s",
                reason.c_str());
            invalidateCache(cachedFilteredSnapshot_);
            break;
        default:
            break;
    }
}

bool RSFilterCacheManager::ForceUpadateCacheByHpae()
{
    if (cacheContext_.filterBelowDirty) {
        // if filter hash is changed, return false to use original rule
        return false;
    }

    if (cacheContext_.forceUseCache) {
        // don't change the cache rules by forceUseCache_ or policy
        return false;
    }

    if (RSFilterCachePolicyRegistry::Instance().Get(cacheContext_.cachePolicy)
        .EvaluateRetention(RenderReuseEvidence(cacheContext_, GetCachedType())).suppressHpaeForceUpdate) {
        return false;
    }

    return RSHpaeBaseData::GetInstance().GetBlurContentChanged();
}

bool RSFilterCacheManager::DrawFilterUsingHpae(RSPaintFilterCanvas& paintFilterCanvas,
    const std::shared_ptr<RSFilter>& filter, NodeId nodeId)
{
    if (!backend_) {
        return false;
    }

    if (!RSHpaeBaseData::GetInstance().GetHasHpaeBlurNode() ||
        nodeId != RSHpaeBaseData::GetInstance().GetBlurNodeId()) {
        return false;
    }

    backend_->ResetFilterCache(cachedSnapshot_,
        cachedFilteredSnapshot_, snapshotRegion_);
    if (0 == backend_->DrawFilter(paintFilterCanvas, filter, holdSnapshotAfterClear_)) {
        ResetFilterCache(backend_->GetCachedSnapshot(),
            backend_->GetCachedFilteredSnapshot(), backend_->GetSnapshotRegion(), true);
        RSHpaeBaseData::GetInstance().SetBlurContentChanged(backend_->BlurContentChanged());
        storeFeedback_.lastHpaeClearCache = !backend_->UseCacheImage();
        return true;
    } else {
        backend_->InvalidateFilterCache(FilterClearType::BOTH);
    }

    return false;
}

// ------------------------------ Sync API ------------------------------ //

void RSFilterCacheManager::ApplyCacheContext(const FilterCacheContext& cacheContext)
{
    cacheContext_ = cacheContext;
    ClearFilterCache();
}

StoreFeedback RSFilterCacheManager::BuildStoreFeedback()
{
    StoreFeedback feedback = storeFeedback_;
    storeFeedback_.lastHpaeClearCache = false;
    return feedback;
}

void RSFilterCacheManager::TakeSnapshot(RSPaintFilterCanvas& canvas,
    const std::shared_ptr<RSDrawingFilter>& filter, const Drawing::RectI& srcRect, NodeId filterId)
{
    auto drawingSurface = canvas.GetSurface();
    if (drawingSurface == nullptr) {
        return;
    }
    RS_OPTIONAL_TRACE_FUNC();

    // shrink the srcRect by 1px to avoid edge artifacts.
    Drawing::RectI snapshotIBounds = srcRect;

    RS_TRACE_NAME_FMT("RSFilterCacheManager::TakeSnapshot surface wh: [%d, %d], snapshotIBounds: %s",
        drawingSurface->Width(), drawingSurface->Height(), snapshotIBounds.ToString().c_str());
    std::shared_ptr<Drawing::Image> snapshot = (filterId == INVALID_NODEID) ?
        drawingSurface->GetImageSnapshot(snapshotIBounds, false) :
        HveFilter::GetHveFilter().SampleLayer(canvas, srcRect, filterId);
    if (snapshot == nullptr) {
        ROSEN_LOGD("RSFilterCacheManager::TakeSnapshot failed to make an image snapshot.");
        return;
    }
    if (RSSystemProperties::GetImageGpuResourceCacheEnable(snapshot->GetWidth(), snapshot->GetHeight())) {
        ROSEN_LOGD("TakeSnapshot cache image resource(width:%{public}d, height:%{public}d).", snapshot->GetWidth(),
            snapshot->GetHeight());
        snapshot->HintCacheGpuResource();
    }
    filter->PreProcess(snapshot);

    // Update the cache state.
    takeNewSnapshot_ = true;
    snapshotRegion_ = RectI(srcRect.GetLeft(), srcRect.GetTop(), srcRect.GetWidth(), srcRect.GetHeight());
    ReplaceCachedEffectData(std::move(snapshot), snapshotIBounds,
        GetFrameTimestamp(), cachedSnapshot_);
}

void RSFilterCacheManager::GenerateFilteredSnapshot(RSPaintFilterCanvas& canvas,
    const std::shared_ptr<RSDrawingFilter>& filter, const Drawing::RectI& dstRect)
{
    auto surface = canvas.GetSurface();
    if (surface == nullptr || cachedSnapshot_ == nullptr || cachedSnapshot_->cachedImage_ == nullptr) {
        return;
    }
    // The cache type has been validated, so filterRegion_ and cachedImage_ should be valid. There is no need to check
    // them again.
    RS_OPTIONAL_TRACE_FUNC();

    // planning yan for LINEAR_GRADIENT_BLUR

    // Create an offscreen canvas with the same size as the filter region.
    auto offscreenRect = dstRect;
    std::shared_ptr<Drawing::Surface> offscreenSurface = CreateOffscreenSurface(surface, offscreenRect, filter);
    if (offscreenSurface == nullptr) {
        RS_LOGD("RSFilterCacheManager::GenerateFilteredSnapshot offscreenSurface is nullptr");
        return;
    }
    RSPaintFilterCanvas offscreenCanvas(offscreenSurface.get());

    // Src rect and dst rect, with origin at (0, 0).
    auto src = Drawing::Rect(0, 0, cachedSnapshot_->cachedRect_.GetWidth(), cachedSnapshot_->cachedRect_.GetHeight());
    auto dst = Drawing::Rect(0, 0, offscreenRect.GetWidth(), offscreenRect.GetHeight());

    // Draw the cached snapshot on the offscreen canvas, apply the filter, and post-process.
    filter->DrawImageRect(offscreenCanvas, cachedSnapshot_->cachedImage_, src, dst,
        { false, true, cachedSnapshot_->geCacheProvider_.get() });
    filter->PostProcess(offscreenCanvas);

    // Update the cache state with the filtered snapshot.
    auto filteredSnapshot = offscreenSurface->GetImageSnapshot();
    if (filteredSnapshot == nullptr) {
        ROSEN_LOGE("RSFilterCacheManager::GenerateFilteredSnapshot failed to get filteredSnapshot.");
        return;
    }
    if (RSSystemProperties::GetImageGpuResourceCacheEnable(filteredSnapshot->GetWidth(),
        filteredSnapshot->GetHeight())) {
        ROSEN_LOGD("GenerateFilteredSnapshot cache image resource(width:%{public}d, height:%{public}d).",
            filteredSnapshot->GetWidth(), filteredSnapshot->GetHeight());
        filteredSnapshot->HintCacheGpuResource();
    }
    if (RSSystemProperties::GetRecordingEnabled()) {
        if (filteredSnapshot->IsTextureBacked()) {
            RS_LOGI("RSFilterCacheManager::GenerateFilteredSnapshot cachedImage from texture to raster image");
            filteredSnapshot = filteredSnapshot->MakeRasterImage();
        }
    }
    ReplaceCachedEffectData(
        std::move(filteredSnapshot), offscreenRect, cachedSnapshot_->timestamp_,
        cachedFilteredSnapshot_, cachedSnapshot_->geCacheProvider_);
    isHpaeCachedFilteredSnapshot_ = false;
}

bool RSFilterCacheManager::DrawFilterWithoutSnapshot(RSPaintFilterCanvas& canvas,
    const std::shared_ptr<RSDrawingFilter>& filter, const Drawing::RectI& dst,
    bool shouldClearFilteredCache)
{
    if (!RSSystemProperties::GetDrawFilterWithoutSnapshotEnabled() || !shouldClearFilteredCache ||
        cachedSnapshot_ == nullptr || cachedSnapshot_->cachedImage_ == nullptr) {
        return false;
    }
    RS_OPTIONAL_TRACE_FUNC();

    // Reuse code from RSEffectDrawableUtils::DrawFilter() when cache manager is not available
    auto clipIBounds = dst;
    Drawing::AutoCanvasRestore acr(canvas, true);
    canvas.ResetMatrix();
    Drawing::Rect srcRect = Drawing::Rect(0, 0, cachedSnapshot_->cachedImage_->GetWidth(),
            cachedSnapshot_->cachedImage_->GetHeight());
    Drawing::Rect dstRect = clipIBounds;
    RS_OPTIONAL_TRACE_NAME_FMT("DrawFilterWithoutSnapshot srcRect:%s, dstRect:%s",
        srcRect.ToString().c_str(), dstRect.ToString().c_str());
    ROSEN_LOGD("DrawFilterWithoutSnapshot srcRect:%{public}s, dstRect:%{public}s",
        srcRect.ToString().c_str(), dstRect.ToString().c_str());
    bool discardCanvas = CanDiscardCanvas(canvas, dst);
    filter->DrawImageRect(canvas, cachedSnapshot_->cachedImage_, srcRect, dstRect, { discardCanvas, false });
    filter->PostProcess(canvas);
    return true;
}

void RSFilterCacheManager::DrawCachedFilteredSnapshot(RSPaintFilterCanvas& canvas, const Drawing::RectI& dstRect,
    const std::shared_ptr<RSDrawingFilter>& filter) const
{
    if (cachedFilteredSnapshot_ == nullptr || cachedFilteredSnapshot_->cachedImage_ == nullptr) {
        return;
    }
    RS_OPTIONAL_TRACE_FUNC();

    // Draw in device coordinates.
    Drawing::AutoCanvasRestore autoRestore(canvas, true);
    canvas.ResetMatrix();

    // The cache type and parameters has been validated, dstRect must be subset of cachedFilteredSnapshot_->cachedRect_.
    Drawing::Rect dst = {dstRect.GetLeft(), dstRect.GetTop(), dstRect.GetRight(), dstRect.GetBottom()};
    Drawing::Rect src = {dstRect.GetLeft(), dstRect.GetTop(), dstRect.GetRight(), dstRect.GetBottom()};
    src.Offset(-cachedFilteredSnapshot_->cachedRect_.GetLeft(), -cachedFilteredSnapshot_->cachedRect_.GetTop());
    if (isHpaeCachedFilteredSnapshot_) {
        auto cacheRect = cachedFilteredSnapshot_->cachedRect_;
        int32_t left = src.GetLeft() * cacheRect.GetWidth() / canvas.GetWidth();
        int32_t top = src.GetTop() * cacheRect.GetHeight() / canvas.GetHeight();
        int32_t width = src.GetWidth() * cacheRect.GetWidth() / canvas.GetWidth();
        int32_t height = src.GetHeight() * cacheRect.GetHeight() / canvas.GetHeight();
        src = Drawing::Rect(left, top, left + width, top + height);
    }
    RS_OPTIONAL_TRACE_NAME_FMT("DrawCachedFilteredSnapshot cachedRect_:%s, src:%s, dst:%s",
        cachedFilteredSnapshot_->cachedRect_.ToString().c_str(), src.ToString().c_str(), dst.ToString().c_str());
    Drawing::Brush brush;
    brush.SetAntiAlias(true);
    canvas.AttachBrush(brush);
    if (CanDiscardCanvas(canvas, dstRect) && brush.GetColor().GetAlphaF() == 1.0 && filter &&
        filter->GetFilterType() == RSFilter::MATERIAL) {
        canvas.Discard();
    }
    canvas.DrawImageRect(*cachedFilteredSnapshot_->cachedImage_, src, dst, Drawing::SamplingOptions(),
        Drawing::SrcRectConstraint::FAST_SRC_RECT_CONSTRAINT);
    canvas.DetachBrush();
}

bool RSFilterCacheManager::CanDiscardCanvas(RSPaintFilterCanvas& canvas, const Drawing::RectI& dstRect) const
{
    /* Check that drawing will be in full canvas and no issues with clip */
    return (RSSystemProperties::GetDiscardCanvasBeforeFilterEnabled() && canvas.IsClipRect() &&
        canvas.GetDeviceClipBounds() == dstRect && canvas.GetWidth() == dstRect.GetWidth() &&
        canvas.GetHeight() == dstRect.GetHeight() && dstRect.GetLeft() == 0 && dstRect.GetTop() == 0 &&
        canvas.GetAlpha() == 1.0 && !canvas.HasOffscreenLayer());
}

std::tuple<Drawing::RectI, Drawing::RectI> RSFilterCacheManager::ValidateParams(
    RSPaintFilterCanvas& canvas, const std::optional<Drawing::RectI>& srcRect,
    const std::optional<Drawing::RectI>& dstRect)
{
    Drawing::RectI src;
    Drawing::RectI dst;
    auto surface = canvas.GetSurface();
    Drawing::RectI deviceRect = surface != nullptr ? Drawing::RectI(0, 0, surface->Width(), surface->Height()) :
 	         Drawing::RectI(0, 0, canvas.GetImageInfo().GetWidth(), canvas.GetImageInfo().GetHeight());
    if (!srcRect.has_value()) {
        src = canvas.GetRoundInDeviceClipBounds();
    } else {
        src = srcRect.value();
        src.Intersect(deviceRect);
    }
    if (!dstRect.has_value()) {
        dst = src;
    } else {
        dst = dstRect.value();
        dst.Intersect(deviceRect);
    }
    RS_OPTIONAL_TRACE_NAME_FMT("RSFilterCacheManager::ValidateParams src:%s, dst:%s",
        src.ToString().c_str(), dst.ToString().c_str());
    return { src, dst };
}

std::shared_ptr<Drawing::Surface> RSFilterCacheManager::CreateOffscreenSurface(
    Drawing::Surface* surface, const Drawing::RectI& offscreenRect,
    const std::shared_ptr<RSDrawingFilter>& filter) const
{
    // HDR FIX FORMAT
    if (ROSEN_LNE(surface->GetHdrScale(), 1.0f) &&
        surface->GetImageInfo().GetColorType() == Drawing::ColorType::COLORTYPE_RGBA_1010102 && filter) {
        auto ngFilter = filter->GetNGRenderFilter();
        if (ngFilter && ngFilter->ContainsType(RSNGEffectType::FROSTED_GLASS)) {
            auto info = Drawing::ImageInfo(offscreenRect.GetWidth(), offscreenRect.GetHeight(),
                Drawing::ColorType::COLORTYPE_RGBA_F16, surface->GetImageInfo().GetAlphaType(),
                surface->GetImageInfo().GetColorSpace());
            return surface->MakeSurface(info);
        }
    }
    return surface->MakeSurface(offscreenRect.GetWidth(), offscreenRect.GetHeight());
}

std::string RSFilterCacheManager::GetCacheState() const
{
    if (cachedFilteredSnapshot_ != nullptr) {
        return "Filtered image found in cache. Reusing cached result." +
            cachedFilteredSnapshot_->GetInfo();
    } else if (cachedSnapshot_ != nullptr) {
        return "Snapshot found in cache. Generating filtered image using cached data." +
            cachedSnapshot_->GetInfo();
    } else {
        return "No valid cache found.";
    }
}

bool RSFilterCacheManager::ShouldHoldSnapshotAfterClear() const
{
    // EffectNode / SkipFrame overrides: hold snapshot only if hash changed
    if (cacheContext_.isEffectNode || cacheContext_.isSkipFrame) {
        return cacheContext_.filterHashChanged;
    }
    // Generate case: hold snapshot when hash changed or no cache remains
    bool isSaveSnapshot = cacheContext_.filterHashChanged || GetCachedType() == FilterCacheType::NONE;
    bool holdSnapshotAfterClear = RSFilterCachePolicyRegistry::Instance().Get(cacheContext_.cachePolicy)
                                    .EvaluateRetention(RenderReuseEvidence(cacheContext_, GetCachedType()))
                                    .holdSnapshotAfterClear;
    return holdSnapshotAfterClear && isSaveSnapshot;
}

void RSFilterCacheManager::ClearFilterCache()
{
    // 1. clear memory when region changed and is not the first time occured.
    bool needClearMemoryForGpu = cacheContext_.filterRegionChanged && GetCachedType() != FilterCacheType::NONE;
    const bool rsGPUMeasure = RS_PROFILER_IS_GPU_MEASURE_MODE();
    if (IsFilterCacheMemExceedThreshold() || rsGPUMeasure) {
        InvalidateFilterCache(FilterClearType::BOTH, "filter cache memory exceed threshold");
    } else {
        InvalidateFilterCache(cacheContext_.clearType, "frame context clearType");
    }
    // 2. clear memory when region changed without skip frame.
    needClearMemoryForGpu = needClearMemoryForGpu && GetCachedType() == FilterCacheType::NONE;
    if (needClearMemoryForGpu) {
        SetFilterInvalid(true);
    }

    holdSnapshotAfterClear_ = ShouldHoldSnapshotAfterClear();
    storeFeedback_.lastCacheType = holdSnapshotAfterClear_ ?
        FilterCacheType::SNAPSHOT : FilterCacheType::FILTERED_SNAPSHOT;
    if (rsGPUMeasure) {
        holdSnapshotAfterClear_ = false;
        storeFeedback_.lastCacheType = FilterCacheType::NONE;
    }
    RS_TRACE_NAME_FMT("RSFilterCacheManager::ClearFilterCache, clearType:%d,"
        " lastCacheType:%d needClearMemoryForGpu:%d holdSnapshotAfterClear:%d",
        cacheContext_.clearType, storeFeedback_.lastCacheType, needClearMemoryForGpu, holdSnapshotAfterClear_);
    ROSEN_LOGD("RSFilterCacheManager::ClearFilterCache, clearType:%{public}d, lastCacheType:%{public}d "
        "needClearMemoryForGpu:%{public}d holdSnapshotAfterClear:%{public}d",
        static_cast<int>(cacheContext_.clearType), static_cast<int>(storeFeedback_.lastCacheType),
        needClearMemoryForGpu, holdSnapshotAfterClear_);
}

void RSFilterCacheManager::ReplaceCachedEffectData(std::shared_ptr<Drawing::Image> image, const Drawing::RectI& rect,
    int64_t timestamp, std::shared_ptr<RSPaintFilterCanvas::CachedEffectData>& targetCache,
    std::shared_ptr<IGECacheProvider> cacheProvider)
{
    int64_t oldMem = targetCache ? (static_cast<int64_t>(targetCache->cachedRect_.GetHeight()) *
        targetCache->cachedRect_.GetWidth()) : 0;
    int64_t newMem = static_cast<int64_t>(rect.GetHeight()) * rect.GetWidth();
    if (cacheProvider) {
        targetCache = std::make_shared<RSPaintFilterCanvas::CachedEffectData>(std::move(image), rect, cacheProvider);
    } else {
        targetCache = std::make_shared<RSPaintFilterCanvas::CachedEffectData>(std::move(image), rect);
    }
    RSFilterCacheMemoryController::Instance().ReplaceFilterCacheMem(oldMem, newMem);
    targetCache->timestamp_ = timestamp;
}

} // namespace Rosen
} // namespace OHOS
#endif
