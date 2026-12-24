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

#include "feature/layer/rs_layer_cache_manager.h"
#include <algorithm>
#include "pipeline/rs_canvas_render_node.h"
#include "pipeline/rs_paint_filter_canvas.h"
#include "params/rs_render_params.h"
#include "rs_trace.h"
#include "common/rs_optional_trace.h"
#include "common/rs_common_def.h"
#ifdef SUBTREE_PARALLEL_ENABLE
#include "drawable/rs_canvas_render_node_drawable.h"
#include "drawable/rs_surface_render_node_drawable.h"
#include "feature_cfg/feature_param/performance_feature/subtree_parallel_param.h"
#include "rs_parallel_manager.h"
#endif

namespace OHOS {
namespace Rosen {

// GPUMEMORY
constexpr float LAYER_CACHE_GPU_MEMORY_THRESHOLD = 200; // 200MB
constexpr float LAYER_CACHE_SIZE_THRESHOLD = 40; // 40MB
constexpr int PER_PIXEL_SIZE = 4; // 1 pixel = 4 bytes

// LAYERDFX
constexpr int32_t BORDER_WIDTH = 6;
constexpr int32_t MARGIN = 20;
constexpr float RECT_PEN_ALPHA = 0.2f;

#ifdef SUBTREE_PARALLEL_ENABLE
// A single node group is not worth parallelizing; too small a weight means the parallel
// overhead out weight the benifit
constexpr size_t NODE_GROUP_MIN_NUM = 2;
constexpr uint32_t NODE_GROUP_MIN_WEIGHT = 10;
#endif

RSLayerCacheManager::RSLayerCacheManager() = default;

RSLayerCacheManager& RSLayerCacheManager::Instance()
{
    static RSLayerCacheManager instance;
    return instance;
}

#ifdef SUBTREE_PARALLEL_ENABLE
void RSLayerCacheManager::Init()
{
    RSRenderParams::SetCacheChangedCallback(
        [](bool isCacheChanged) { RSLayerCacheManagerBase::SetCacheChanged(isCacheChanged); });
}

void RSLayerCacheManager::SyncRenderGroupTree(RSRenderGroupTreeProducer& stagingTree)
{
    renderGroupTree_.SyncFrom(stagingTree);
}
#endif

void RSLayerCacheManager::LayerCacheRegionDfx(
    std::shared_ptr<DrawableV2::RSRenderNodeDrawableAdapter> drawable, RSPaintFilterCanvas& canvas)
{
    if (!RSSystemProperties::GetLayerDebugEnabled()) {
        return;
    }
    if (std::find(layerDrawables_.begin(), layerDrawables_.end(), drawable) == layerDrawables_.end()) {
        return;
    }

    auto layerRect = drawable->GetRenderParams()->GetBounds();

    Drawing::Brush brush;
    brush.SetColor(Drawing::Color(0x8090EE90)); // green
    brush.SetAntiAlias(true);
    brush.SetAlphaF(RECT_PEN_ALPHA);
    std::shared_ptr<Drawing::Typeface> typeFace = nullptr;
    std::string position = "pos:[" + layerRect.ToString() + "]";

    RS_OPTIONAL_TRACE_NAME_FMT("Drawable LayerCacheRegion, id: %" PRId64 ", %s", drawable->GetId(), position.c_str());
    // font size 24
    std::shared_ptr<Drawing::TextBlob> textBlob =
        Drawing::TextBlob::MakeFromString(position.c_str(), Drawing::Font(typeFace, 24.0f, 0.6f, 0.0f));
    canvas.AttachBrush(brush);
    canvas.DrawRect(layerRect);
    canvas.DetachBrush();
    canvas.AttachBrush(Drawing::Brush());
    canvas.DrawTextBlob(textBlob.get(), layerRect.GetLeft() + BORDER_WIDTH,
        layerRect.GetTop() + MARGIN);
    canvas.DetachBrush();
}

bool RSLayerCacheManager::ShouldEnableLayerCache(
    std::shared_ptr<DrawableV2::RSCanvasRenderNodeDrawable> drawable, float& gpuMemMB, float& totalLayerCacheMB)
{
    auto& params = drawable->GetRenderParams();

    // totalLayerCacheMB > LAYER_CACHE_SIZE_THRESHOLD is not mandatory. You can cancel it when adding a scenario.
    bool shouldDisisableLayerCache = (gpuMemMB + totalLayerCacheMB) > LAYER_CACHE_GPU_MEMORY_THRESHOLD ||
                                     totalLayerCacheMB > LAYER_CACHE_SIZE_THRESHOLD;
    if (shouldDisisableLayerCache) {
        return false;
    }

    Drawing::Rect bounds = params->GetFrameRect();
    auto width = static_cast<float>(bounds.GetWidth());
    auto height = static_cast<float>(bounds.GetHeight());
    totalLayerCacheMB += static_cast<float>(width * height * PER_PIXEL_SIZE) / (1024.f * 1024.f);

    shouldDisisableLayerCache = (gpuMemMB + totalLayerCacheMB) > LAYER_CACHE_GPU_MEMORY_THRESHOLD ||
                                totalLayerCacheMB > LAYER_CACHE_SIZE_THRESHOLD;
    if (shouldDisisableLayerCache) {
        return false;
    }
    return true;
}

void RSLayerCacheManager::TryPrepareLayerCache(
    std::shared_ptr<DrawableV2::RSCanvasRenderNodeDrawable> drawable, RSPaintFilterCanvas& canvas)
{
    if (drawable == nullptr) {
        return;
    }
    if (UNLIKELY(!drawable->isDrawingCacheEnabled_)) {
        return;
    }

    if (!(drawable->ShouldPaint() || (canvas.GetUICapture() && drawable->IsUiRangeCaptureEndNode()))) {
        drawable->SetDrawSkipType(DrawableV2::DrawSkipType::SHOULD_NOT_PAINT);
        return;
    }
    const auto& params = drawable->GetRenderParams();
    if (params == nullptr) {
        drawable->SetDrawSkipType(DrawableV2::DrawSkipType::RENDER_PARAMS_NULL);
        return;
    }
    Drawing::GPUResourceTag::SetCurrentNodeId(drawable->GetId());

    float hdrBrightness = canvas.GetHDRBrightness();
    canvas.SetHDRBrightness(params->GetHDRBrightness());

    DrawableV2::RSRenderNodeSingleDrawableLocker singleLocker(drawable.get());
    if (UNLIKELY(!singleLocker.IsLocked())) {
        singleLocker.DrawableOnDrawMultiAccessEventReport(__func__);
        if (RSSystemProperties::GetSingleDrawableLockerEnabled()) {
            drawable->SetDrawSkipType(DrawableV2::DrawSkipType::MULTI_ACCESS);
            canvas.SetHDRBrightness(hdrBrightness);
            return;
        }
    }
    if (params->GetHDRStatus() == HdrStatus::HDR_EFFECT) {
        canvas.ConvertToType(
            Drawing::ColorType::COLORTYPE_RGBA_F16, Drawing::ALPHATYPE_PREMUL, Drawing::ColorSpace::CreateSRGB());
    }
    RS_OPTIONAL_TRACE_NAME_FMT("TryPrepareLayerCache is GenerateCacheIfNeed, id: %" PRId64 "", drawable->GetId());
    drawable->GenerateCacheIfNeed(canvas, *params);
    canvas.SetHDRBrightness(hdrBrightness);
}

void RSLayerCacheManager::HandleLayerDrawables(RSPaintFilterCanvas& canvas)
{
#ifdef SUBTREE_PARALLEL_ENABLE
    // Consume the dirty flag once at frame boundary: updates arriving after this point belong to
    // the next frame and must not be cleared by this frame's reset.
    const bool hasCacheChanged = TakeCacheChanged();
    const bool nodeGroupPloicyEnabled = SubtreeParallelParam::GetNodeGroupPolicyEnabled();
#endif
    if (!canvas.GetGPUContext()) {
        layerDrawables_.clear();
#ifdef SUBTREE_PARALLEL_ENABLE
        renderGroupTree_.Clear();
#endif
        return;
    }
#ifdef SUBTREE_PARALLEL_ENABLE
    if (UNLIKELY(nodeGroupPloicyEnabled) && hasCacheChanged) {
        GenerateLayerCacheParallel(canvas);
    } else {
        if (!nodeGroupPloicyEnabled) {
            RS_OPTIONAL_TRACE_NAME_FMT("", "NO NodeGroupParallel, reason NodeGroupParallel disable");
        } else {
            RS_OPTIONAL_TRACE_NAME_FMT("", "NO NodeGroupParallel, reason NoCache need update");
        }
        // No cache changed: discard uncollected roots_ (render-thread state) to avoid
        // stale nodes accumulating; stagingRoots_ is main-thread state, leave it alone
        renderGroupTree_.Clear();
        GenerateLayerCacheSync(canvas);
    }
#else
    GenerateLayerCacheSync(canvas);
#endif
}

#ifdef SUBTREE_PARALLEL_ENABLE
RSRenderGroupTreeConsumer::RSCavansRenderNodeDrawableVec RSRenderGroupTreeConsumer::CollectUpdateSurfaceNodes()
{
    RS_OPTINAL_TRACE_NAME_FMT("CollectUpdateSurfaceNodes: roots:%zu", roots_.size());
    static constexpr size_t DEFAULT_RESERVE_SIZE = 20;
    RSCavansRenderNodeDrawableVec results;
    results.reserve(DEFAULT_RESERVE_SIZE);
    for (const auto& root : roots_) {
        CollectUpdateSurfaceNodesRecursive(root, nullptr, results);
    }
    Clear();
    return results;
}

void RSRenderGroupTreeConsumer::CollectUpdateSurfaceNodesRecursive(
    const std::shared_ptr<RSRenderGroupTreeElement>& elem,
    RSRenderNode::SharedPtr ancestorSurface,
    RSCavansRenderNodeDrawableVec& results)
{
    if (!elem || !elem->node) {
        return;
    }
    auto nodeType = elem->node->GetType();
    // surface node: record as ancestor and recurse into children
    if (nodeType == RSRenderNodeType::SURFACE_NODE) {
        ancestorSurface = elem->node;
        for (const auto& child : elem->children) {
            CollectUpdateSurfaceNodesRecursive(child, ancestorSurface, results);
        }
        return;
    }

    // Only canvas nodes take part in parallel cache update; guard the cast below
    if (nodeType != RSRenderNodeType::CANVAS_NODE) {
        return;
    }
    
    // canvas node: need ancestor surface to provide drawRegion
    if (!ancestorSurface) {
        return;
    }
    auto drawable = std::static_pointer_cast<DrawableV2::RSCanvasRenderNodeDrawable>(
        elem->node->GetRenderDrawable());
    auto parentNode = elem->parentNode.lock();
    if (!drawable || !parentDrawable) {
        return;
    }
    auto parentNodeDrawable = parentNode->GetREnderDrawable();
    if (!parentDrawable) {
        return;
    }
    auto shouldUpdateCacheSurface = drawable->ShouldUpdateCacheSurface();
    const auto& layerParams = drawable->GetRenderParams();
    const auto& parentLayerParams = parentDrawable->GetRenderParams();
    if (layerParams == nullptr || parentLayerParams == nullptr) {
        drawable->ResetParallelUpdateSurface();
        return;
    }
    auto absDrawRect = parentLayerParams->GetAbsDrawRect();
    auto surfaceDrawable = std::static_pointer_cast<DrawableV2::RSSurfaceRenderNodeDrawable>(
        ancestorSurface->GetRenderDrawable());
    if (!surfaceDrawable) {
        drawable->ResetParallelUpdateSurface();
        return;
    }
    bool parentQuickReject = !surfaceDrawable->IsIntersectWithDrawRegion(absDrawRect);
    auto selfAbsDrawRect = layerParams->GetAbsDrawRect();
    bool selfQuickReject = !surfaceDrawable->IsIntersectWithDrawRegion(selfAbsDrawRect);
    if (shouldUpdateCacheSurface
        && ((parentLayerParams->GetDrawingCacheChanged() || !parentQuickReject)
            && (layerParams->GetDrawingCacheChanged() || !selfQuickReject))) {
        results.push_back(drawable);
    } else {
        drawable->ResetParallelUpdateSurface();
        for (const auto& child : elem->children) {
            CollectUpdateSurfaceNodesRecursive(child, ancestorSurface, results);
        }
    }
}

void RSLayerCacheManager::GenerateLayerCacheParallel(RSPaintFilterCanvas& canvas)
{
    // Phase 0: Collect canvas drawables from renderGroupTree_ using ShouldUpdateCacheSurface predicate
    layerDrawables_.clear();
    renderGroupDrawables_ = renderGroupTree_.CollectUpdateSurfaceNodes();
    if (renderGroupDrawables_.empty()) {
        RS_OPTIONAL_TRACE_NAME_FMT("", "NO NodeGroupParallel, reason Not exist NodeGroup");
        return;
    }
    const size_t nodeGroupNum = renderGroupDrawables_.size();
    uint32_t maxNodeGroupWeight = 0;
    for (const auto& drawable : renderGroupDrawables_) {
        const RSRenderParams* params = drawable ? drawable->GetRenderParams().get() : nullptr;
        const uint32_t weight = (params != nullptr) ? params->GetRepaintBoundaryWeight() : 1;
        maxNodeGroupWeight = std::max(maxNodeGroupWeight, weight);
    }
    if (nodeGroupNum < NODE_GROUP_MIN_NUM || maxNodeGroupWeight < NODE_GROUP_MIN_WEIGHT) {
        RS_OPTIONAL_TRACE_NAME_FMT("", "NO NodeGroupParallel, reason: %s, nodeGroupNum:%zu, maxNodeGroupWeight:%u"
        nodeGroupNum < NODE_GROUP_MIN_NUM ? "nodeGroupNum not enough" : "maxNodeGroupWeight not enough",
        nodeGroupNum, maxNodeGroupWeight);
        // Not enough drawables for parallel; reset flags to avoid stale isParallelUpdateSurface_
        for (auto& drawable : renderGroupDrawables_) {
            drawable->ResetParallelUpdateSurface();
        }
        renderGroupDrawables_.clear();
        return;
    }
    RS_OPTIONAL_TRACE_NAME_FMT("NodeGroupParallel: nodeGroupNum:%zu maxNodeGroupWeight:%u",
        nodeGroupNum, maxNodeGroupWeight);
    // Phase 1: Prepare cache surfaces for drawables
    auto ensureSurfaceReady = [](RSPaintFilterCanvas& canvas,
        std::vector<std::shared_ptr<DrawableV2::RSCanvasRenderNodeDrawable>>& group) -> bool {
        group.erase(
            std::remove_if(group.begin(), group.end(),
                [&canvas](const auto& drawable) {
                    return !drawable->EnsureSurfaceReady(canvas);
                }),
            group.end());
        return !group.empty();
    };
    // Phase 2: Wait for FFRT tasks to finish and reset
    auto waitFinish = [this, &canvas]() {
        // Phase 2.1: Wait for FFRT tasks to finish
        RSParallelManager::Singleton().WaitUntilNodeGroupTaskFinish(canvas);
        // Phase 2.2: Reset parallel flags and clear drawable list
        for (auto& drawable : renderGroupDrawables_) {
            drawable->ResetParallelUpdateSurface();
        }
        renderGroupDrawables_.clear();
    };
    // CreateCurrentThreadCanvas -> ensureSurfaceReady -> submitParallelTask
    RSParallelManager::Singleton().OnNodeGroupDraw(canvas,
        std::move(ensureSurfaceReady),
        std::move(waitFinish),
        renderGroupDrawables_);
}
#endif

void RSLayerCacheManager::GenerateLayerCacheSync(RSPaintFilterCanvas& canvas)
{
    size_t gpuMemBytes = 0;
    canvas.GetGPUContext()->GetResourceCacheUsage(nullptr, &gpuMemBytes);

    float gpuMemMB = static_cast<float>(gpuMemBytes) / (1024.f * 1024.f);
    float totalLayerCacheMB = 0;
    for (auto& drawableAdapter : layerDrawables_) {
        auto drawablePtr = std::static_pointer_cast<DrawableV2::RSCanvasRenderNodeDrawable>(drawableAdapter);

        bool isSuggestedOpinc = !drawablePtr->GetRenderParams() || drawablePtr->GetRenderParams()->OpincIsSuggest();
        RS_OPTIONAL_TRACE_NAME_FMT(
            "LayerDrawable TryPrepareLayerCache, isOpinc:%d, id: %" PRId64 "", isSuggestedOpinc, drawablePtr->GetId());
        if (isSuggestedOpinc) {
            continue;
        }

        if (ShouldEnableLayerCache(drawablePtr, gpuMemMB, totalLayerCacheMB)) {
            RS_OPTIONAL_TRACE_NAME("No cache drawing in advance.");
        } else {
            drawablePtr->GetRenderParams()->SetDrawingCacheType(RSDrawingCacheType::DISABLED_CACHE);
        }
    }
    layerDrawables_.clear();
}
} // namespace Rosen
} // namespace OHOS