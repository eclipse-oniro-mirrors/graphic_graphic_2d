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

#ifndef RENDER_SERVICE_BASE_RENDER_RS_LAYER_CACHE_MANAGER_BASE_H
#define RENDER_SERVICE_BASE_RENDER_RS_LAYER_CACHE_MANAGER_BASE_H
#include <atomic>
#include <unordered_map>
#include <vector>

#include "pipeline/rs_render_node.h"

namespace OHOS {
namespace Rosen {

typedef struct LayerParams {
    bool isUnSupportLayer = false; // default support layer
} LayerParams;

class RSB_EXPORT RSLayerCacheManagerBase {
public:
    virtual ~RSLayerCacheManagerBase() = default;
    static bool IsNodeUnSupportLayer(std::shared_ptr<RSRenderNode> node);
    static bool IsNodeUnSupportLayer(RSRenderNode& node);
    static void SetLayerParamsIsUnSupportLayer(RSRenderNode& node, bool isUnSupportLayer);
    static bool CheckNodeUnSupportLayer(RSRenderNode& node);

#ifdef SUBTREE_PARALLEL_ENABLE
    // Written during params Sync stage, read/reset on render thread; frame order makes
    // relaxed atomics sufficient (worst case: one frame delay of parallel path).
    static void SetCacheChanged(bool isCacheChanged)
    {
        if (isCacheChanged) {
            // Atomic store of a constant is idempotent: concurrent producers cannot lose an
            // update, and a racing TakeCacheChanged() only decides which frame consumes it.
            // Note: std::atomic<bool> has no fetch_or, so store(true) is used here.
            hasCacheChanged_.store(true, std::memory_order_relaxed);
        }
    }
    // Consume the flag exactly once per frame; changes arriving after this point are kept for next frame.
    static bool TakeCacheChanged() { return hasCacheChanged_.exchange(false, std::memory_order_relaxed); }
#endif

    static std::vector<std::shared_ptr<DrawableV2::RSRenderNodeDrawableAdapter>> layerDrawables_;
#ifdef SUBTREE_PARALLEL_ENABLE
    static std::atomic<bool> hasCacheChanged_;
#endif
};
} // namespace Rosen
} // namespace OHOS
#endif // RENDER_SERVICE_BASE_RENDER_RS_LAYER_CACHE_MANAGER_BASE_H
