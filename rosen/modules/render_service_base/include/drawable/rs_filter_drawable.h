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

#ifndef RENDER_SERVICE_BASE_DRAWABLE_RS_FILTER_DRAWABLE_H
#define RENDER_SERVICE_BASE_DRAWABLE_RS_FILTER_DRAWABLE_H

#include <memory>
#include <optional>
#include <string>

#include "common/rs_common_def.h"
#include "common/rs_rect.h"
#include "drawable/rs_drawable.h"
#include "feature/filter_cache_manager/rs_filter_cache_manager.h"
#include "feature/filter_cache_manager/rs_filter_cache_planner.h"
#include "modifier_ng/rs_modifier_ng_type.h"
#include "property/rs_properties_def.h"
#include "render/rs_filter.h"

namespace OHOS::Rosen {
class RSRenderNode;
class RSFilter;
class RSFilterCacheManager;
namespace DrawableV2 {
class RSFilterDrawable : public RSDrawable {
public:
    RSFilterDrawable();
    ~RSFilterDrawable() override = default;

    virtual bool IsForeground() const
    {
        return false;
    }
    bool OnUpdate(const RSRenderNode& node) override;
    void OnSync() override;
    void OnDraw(Drawing::Canvas* canvas, const Drawing::Rect* rect) const override;
    size_t GetStructSize() const override
    {
        return sizeof(*this);
    }
    size_t GetMemorySize() const override
    {
        return GetStructSize() + GetOwnedHeapSize();
    }

    // -------------------- special adapter -------------------- //
    // all of them are called from the main thread.
    void SetBlurIntersectWithDRM(bool IsIntersectWithDRM, bool isDark);
    bool GetEnableEDR() const override
    {
        return enableEDREffect_;
    }

    // -------------------- render rect -------------------- //
    void UpdateFilterRectInfo(const RectF& bound, const std::shared_ptr<RSFilter>& filter);
    RectF GetStagingRelativeRect(EffectRectType type, const RectF& defaultValue) const; // called from the main thread.
    RectF GetRenderRelativeRect(EffectRectType type, const RectF& defaultValue) const; // called from the render thread.

    // -------------------- dirty rect -------------------- //
    virtual void CalVisibleRect(
        const Drawing::Matrix& absMatrix, const std::optional<RectI>& clipRect, const RectF& defaultRelativeRect);
    RectI GetVisibleTotalRegion(const RectI& defaultValue) const;
    RectI GetVisibleSnapshotRegion(const RectI& defaultValue) const;
    RectI GetVisibleDrawRegion(const RectI& defaultValue) const;
    RectI GetLastVisibleSnapshotRegion(const RectI& defaultValue) const;
    RectI GetLastVisibleDrawRegion(const RectI& defaultValue) const;

    // -------------------- filter cache -------------------- //
    // Staging-side cache planner (null when filter cache is disabled).
    // All staging Mark*/Is* APIs live on RSFilterCachePlanner directly;
    // callers on the main thread should go through this accessor.
    RSFilterCachePlanner* GetCachePlanner() const
    {
        return cachePlanner_.get();
    }

    // Render-side cache manager (null when filter cache is disabled).
    // All render-phase cache APIs live on RSFilterCacheManager directly;
    // callers on the render thread should go through this accessor.
    RSFilterCacheManager* GetCacheManager() const
    {
        return cacheManager_.get();
    }

protected:
    virtual std::shared_ptr<RSFilter> GetFilter(const RSRenderNode& node) const = 0;
    virtual bool RenderWithDRM(Drawing::Canvas* canvas, const Drawing::Rect* rect) const = 0;
    virtual void CalcFilterRects(Drawing::Canvas* canvas, const Drawing::Rect* rect,
        Drawing::RectI& snapshotRect, Drawing::RectI& drawRect) const;
    virtual void RenderFilter(Drawing::Canvas* canvas, const Drawing::Rect* rect,
        const Drawing::RectI& snapshotRect, const Drawing::RectI& drawRect) const;
    virtual void SetFilterGeometry(Drawing::Canvas* canvas, const Drawing::Rect* rect,
        const Drawing::RectI& snapshotRect, const Drawing::RectI& drawRect) const;
    virtual Drawing::RectI GetAbsRenderEffectRect(const Drawing::Canvas& canvas, EffectRectType type,
        const RectF& bound, const Drawing::RectI& clipBound) const;

    void CheckAndEnableEDR(const std::shared_ptr<RSFilter>& filter);
    // CPU heap owned by this drawable, excluding GPU-backed filter caches and the
    // filters/paths that are shared with RSProperties.
    size_t GetOwnedHeapSize() const;

    bool needSync_ = false;

    NodeId stagingScreenNodeId_ = INVALID_NODEID;
    NodeId stagingNodeId_ = INVALID_NODEID;
    std::string stagingNodeName_ = "invalid0";
    std::shared_ptr<RSFilter> stagingFilter_;
    NodeId renderScreenNodeId_ = INVALID_NODEID;
    NodeId renderNodeId_ = INVALID_NODEID;
    std::string renderNodeName_ = "invalid0";
    std::shared_ptr<RSFilter> renderFilter_;
    // -------------------- special adapter -------------------- //
    bool stagingIntersectWithDRM_ = false;
    bool stagingIsDarkColorMode_ = false;
    bool renderIntersectWithDRM_ = false;
    bool renderIsDarkColorMode_ = false;
    bool enableEDREffect_ = false;
    // -------------------- render rect -------------------- //
    struct FilterRectInfo {
        RectF snapshotRect_;
        RectF drawRect_;
    };
    static RectF GetRelativeRect(
        const std::unique_ptr<FilterRectInfo>& rectInfo, EffectRectType type, const RectF& defaultValue);
    std::unique_ptr<FilterRectInfo> stagingRelativeRectInfo_;
    std::unique_ptr<FilterRectInfo> renderRelativeRectInfo_;
    // -------------------- dirty rect -------------------- //
    struct FilterVisibleRectInfo {
        RectI snapshotRect_;
        RectI totalRect_;
        RectI drawRect_;
    };
    std::unique_ptr<FilterVisibleRectInfo> stagingVisibleRectInfo_;
    std::unique_ptr<FilterVisibleRectInfo> lastStagingVisibleRectInfo_;
    // -------------------- filter cache  -------------------- //
    std::unique_ptr<RSFilterCachePlanner> cachePlanner_;
    std::unique_ptr<RSFilterCacheManager> cacheManager_;

private:
    virtual RectF GetSnapshotBound(const RectF& bound) const;
    virtual RectF GetDrawBound(const RectF& bound) const;
    virtual Drawing::RectI GetClipBound(const Drawing::Canvas& canvas) const;
    virtual void OnFilterUpdated(const RSRenderNode& node, const std::shared_ptr<RSFilter>& filter) {}
    void ReportBlur(const Drawing::Rect* rect, int64_t startBlurTime) const;
};

// BACKGROUND_FILTER slot (RSEffectRenderNode uses RSBackgroundEffectDrawable instead, see
// RSBackgroundFilterDrawable::OnGenerate). Also owns the behind-window blur path: when the
// surface node has no background filter but needs behind-window blur, OnDraw dispatches to
// DrawBehindWindow instead of the common filter drawing.
class RSBackgroundFilterDrawable : public RSFilterDrawable {
public:
    RSBackgroundFilterDrawable() = default;
    ~RSBackgroundFilterDrawable() override = default;

    static RSDrawable::Ptr OnGenerate(const RSRenderNode& node);
    bool OnUpdate(const RSRenderNode& node) override;
    void OnSync() override;
    void OnDraw(Drawing::Canvas* canvas, const Drawing::Rect* rect) const override;
    void SetDrawBehindWindowRegion(RectI region);
    void RemovePixelStretch();
    bool FuzePixelStretch(const RSRenderNode& node);
    size_t GetStructSize() const override
    {
        return sizeof(*this);
    }
protected:
    std::shared_ptr<RSFilter> GetFilter(const RSRenderNode& node) const override;
    bool RenderWithDRM(Drawing::Canvas* canvas, const Drawing::Rect* rect) const override;

private:
    void OnFilterUpdated(const RSRenderNode& node, const std::shared_ptr<RSFilter>& filter) override;
    Drawing::RectI GetAbsRenderEffectRect(const Drawing::Canvas& canvas, EffectRectType type,
        const RectF& bound, const Drawing::RectI& clipBound) const override;

    static std::shared_ptr<RSFilter> GetBehindWindowFilter(const RSRenderNode& node);
    template<typename T>
    static bool GetBehindWindowFilterProperty(const RSRenderNode& node, ModifierNG::RSPropertyType type, T& property);
    // Behind-window path of OnDraw: skip window freeze capture and drawing cache, clip to rect
    // and draw the background effect clipped to the surface device bounds.
    void DrawBehindWindow(Drawing::Canvas* canvas, const Drawing::Rect* rect) const;

    bool stagingNeedDrawBehindWindow_ = false;
    RectI stagingDrawBehindWindowRegion_;
    bool needDrawBehindWindow_ = false;
    RectI drawBehindWindowRegion_;
};

// BACKGROUND_FILTER slot variant for RSEffectRenderNode (effect merging path).
class RSBackgroundEffectDrawable : public RSFilterDrawable {
public:
    RSBackgroundEffectDrawable() = default;
    ~RSBackgroundEffectDrawable() override = default;
    size_t GetStructSize() const override
    {
        return sizeof(*this);
    }
protected:
    std::shared_ptr<RSFilter> GetFilter(const RSRenderNode& node) const override;
    bool RenderWithDRM(Drawing::Canvas* canvas, const Drawing::Rect* rect) const override;
    void RenderFilter(Drawing::Canvas* canvas, const Drawing::Rect* rect,
        const Drawing::RectI& snapshotRect, const Drawing::RectI& drawRect) const override;
    void SetFilterGeometry(Drawing::Canvas* canvas, const Drawing::Rect* rect,
        const Drawing::RectI& snapshotRect, const Drawing::RectI& drawRect) const override;

private:
    Drawing::RectI GetClipBound(const Drawing::Canvas& canvas) const override;
};

// MATERIAL_FILTER slot.
class RSMaterialFilterDrawable : public RSFilterDrawable {
public:
    RSMaterialFilterDrawable() = default;
    ~RSMaterialFilterDrawable() override = default;

    static RSDrawable::Ptr OnGenerate(const RSRenderNode& node);
    bool OnUpdate(const RSRenderNode& node) override;
    void OnSync() override;
    void OnDraw(Drawing::Canvas* canvas, const Drawing::Rect* rect) const override;
    size_t GetStructSize() const override
    {
        return sizeof(*this);
    }
protected:
    std::shared_ptr<RSFilter> GetFilter(const RSRenderNode& node) const override;
    bool RenderWithDRM(Drawing::Canvas* canvas, const Drawing::Rect* rect) const override;

private:
    Drawing::RectI GetClipBound(const Drawing::Canvas& canvas) const override;
    void OnFilterUpdated(const RSRenderNode& node, const std::shared_ptr<RSFilter>& filter) override;

    bool stagingEmptyShape_ = false;
    std::shared_ptr<Drawing::Path> stagingClipPath_;
    bool emptyShape_ = false;
    std::shared_ptr<Drawing::Path> clipPath_;
};

// COMPOSITING_FILTER slot.
class RSCompositingFilterDrawable : public RSFilterDrawable {
public:
    RSCompositingFilterDrawable() = default;
    ~RSCompositingFilterDrawable() override = default;

    static RSDrawable::Ptr OnGenerate(const RSRenderNode& node);
    size_t GetStructSize() const override
    {
        return sizeof(*this);
    }
    bool IsForeground() const override
    {
        return true;
    }

protected:
    std::shared_ptr<RSFilter> GetFilter(const RSRenderNode& node) const override;
    bool RenderWithDRM(Drawing::Canvas* canvas, const Drawing::Rect* rect) const override;
    void OnFilterUpdated(const RSRenderNode& node, const std::shared_ptr<RSFilter>& filter) override;
    Drawing::RectI GetAbsRenderEffectRect(const Drawing::Canvas& canvas, EffectRectType type,
        const RectF& bound, const Drawing::RectI& clipBound) const override;
};

// Coverage filter drawable: pixel stretch is currently the only effect on this slot.
class RSCoverageFilterDrawable : public RSFilterDrawable {
public:
    RSCoverageFilterDrawable() = default;
    ~RSCoverageFilterDrawable() override = default;

    static RSDrawable::Ptr OnGenerate(const RSRenderNode& node);

    // Main thread (Prepare / Fuze): set and query whether another filter path (currently pixel stretch Fuze)
    // takes over drawing this coverage effect for the current frame.
    void SetFusedSkip(bool skip)
    {
        stagingSkipDraw_ = skip;
    }
    bool IsFusedSkip() const
    {
        return stagingSkipDraw_;
    }

    void OnSync() override;
    void OnDraw(Drawing::Canvas* canvas, const Drawing::Rect* rect) const override;
    size_t GetStructSize() const override
    {
        return sizeof(*this);
    }

protected:
    std::shared_ptr<RSFilter> GetFilter(const RSRenderNode& node) const override;
    bool RenderWithDRM(Drawing::Canvas* canvas, const Drawing::Rect* rect) const override;
    void CalcFilterRects(Drawing::Canvas* canvas, const Drawing::Rect* rect,
        Drawing::RectI& snapshotRect, Drawing::RectI& drawRect) const override;

private:
    void OnFilterUpdated(const RSRenderNode& node, const std::shared_ptr<RSFilter>& filter) override;

    bool skipDraw_ = false;        // render thread: synced state read by OnDraw()
    bool stagingSkipDraw_ = false; // main thread: current-frame staging state
    RectF boundsRect_;
    RectF stagingBoundsRect_;
};
} // namespace DrawableV2
} // namespace OHOS::Rosen
#endif // RENDER_SERVICE_BASE_DRAWABLE_RS_FILTER_DRAWABLE_H
