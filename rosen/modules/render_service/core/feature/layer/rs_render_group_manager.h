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

#ifndef RENDER_SERVICE_BASE_RS_RENDER_GROUP_MANAGER_H
#define RENDER_SERVICE_BASE_RS_RENDER_GROUP_MANAGER_H

#include <memory>

#include "feature/layer/rs_layer_cache_manager_base.h"
#include "feature/layer/rs_render_group_tree.h"

namespace OHOS {
namespace Rosen {

    // Owns the render group tree recorded on the main thread and handed off to RSLayerCacheManager at sync
    class RSRenderGroupManager {
        public:
        static RSRenderGroupManager& Instance();

        //disable copy and move
        RSRenderGroupManager(const RSRenderGroupManager&) = delete;
        RSRenderGroupManager& operator=(const RSRenderGroupManager&) = delete;
        RSRenderGroupManager(RSRenderGroupManager&&) = delete;
        RSRenderGroupManager& operator-(RSRenderGroupManager&&) = delete;

        // RAII guard that records a render group node; hides internal tree structure
        class RenderGroupRecorder {
        public:
            RenderGroupRecorder() = default;
            explicit RenderGroupRecorder(RSRenderGroupTreeProducer& tree, RSRenderNode& node, bool recordNode)
                : recorder_(std::make_unique<RSRenderGroupTreeProducer::AutoRecorder>(tree, node, recordNode)) {}
            RenderGroupRecorder(const RenderGroupRecorder&) = delete;
            RenderGroupRecorder& operator=(const RenderGroupRecorder&) = delete;
            RenderGroupRecorder(RenderGroupRecorder&&) = default;
            RenderGroupRecorder& operator=(RenderGroupRecorder&&) = default;
            ~RenderGroupRecorder() = default;
            explicit operator bool() const { return recorder_ != nullptr; }
        private:
            std::unique_ptr<RSRenderGroupTreeProducer::AutoRecorder> recorder_;
        };

        RenderGroupRecorder RecordRenderGroupNode(RSRenderNode& node)
        {
            const bool isLayerGroup = node.GetNodeGroupType() == RSRenderNode::NodeGroupType::GROUPED_BY_LAYER;
            const bool isSurfaceNode = node.GetType() == RSRenderNodeType::SURFACE_NODE;
            const bool hasDrawingCache = node.GetDrawingCacheType() != RSDrawingCacheType::DISABLED_CACHE;
            const bool isSupportedLayer = !RSLayerCacheManagerBase::IsNodeUnSupportLayer(node);
            const bool needAdd = (hasDrawingCache && !isLayerGroup) ||
                                (isLayerGroup && isSupportedLayer) ||
                                isSurfaceNode;
            // Non-surface nodes that cannot be recorded neither change nor restore the gate.
            if (!isSurfaceNode && !needAdd) {
                return RenderGroupRecorder();
            }
            return RenderGroupRecorder(renderGroupTree_, node, needAdd);
        }

        // Hand off the recorded tree to RSLayerCacheManager at the frame boundary
        void Sync();

private:
        RSRenderGroupManager() = default;
        RSRenderGroupTreeProducer renderGroupTree_;
};
} // namespace Rosen
} // namespace OHOS
#endif // RENDER_SERVICE_BASE_RS_RENDER_GROUP_MANAGER_H