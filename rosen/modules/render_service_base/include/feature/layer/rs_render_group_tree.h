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

#ifndef RENDER_SERVICE_BASE_FEATURE_LAYER_RS_RENDER_GROUP_TREE_H
#define RENDER_SERVICE_BASE_FEATURE_LAYER_RS_RENDER_GROUP_TREE_H

#include <algorithm>
#include <cstddef>
#include <memory>
#include <vector>

#include "drawable/rs_render_node_drawable_adapter.h"
#include "pipeline/rs_render_node.h"
#include "pipeline/rs_surface_render_node.h"

namespace OHOS {
namespace Rosen {

namespace DrawableV2 {
class RSCanvasRenderNodeDrawable;
}

// Element shared by the producer tree (build on the main thread) and the consumer tree
// (traversed on the render thread after the frame-boundary handoff)
struct RSRenderGroupTreeElement {
    std::shared_ptr<DrawableV2::RSRenderNodeDrawableAdapter> node;
    // Only the parent render node is kept; its drawable is fetched lazily when needed
    RSRenderNode::WeakPtr parentNode;
    std::weak_ptr<RSRenderGroupTreeElement> parent;
    std::vector<std::shared_ptr<RSRenderGroupTreeElement>> children;

    inline RSRenderGroupTreeElement(std::shared_ptr<DrawableV2::RSRenderNodeDrawableAdapter> n,
        RSRenderNode::WeakPtr pn,
        const std::shared_ptr<RSRenderGroupTreeElement>& p)
        : node(std::move(n)), parentNode(std::move(pn)), parent(p) {}
};

// Producer side: records the render group three on the main thread during the prepare stage
class RSRenderGroupTreeProducer {
public:
    class AutoRecorder {
    public:
        // A surface node owns the recording gate of its subtree: LEASH_WINDOW disables recording
        // for the surface itself and all its descendants. The gate can only be narrowed inside a
        // subtree (a nested surface never re-enables recording disabled by an ancestor).
        // recordNode: whether the node is eligible for recording; the effective decision is
        //             recordNode && gate, and the gate is restored when the subtree scope exits.
        inline AutoRecorder(RSRenderGroupTreeProducer& tree, RSRenderNode& node, bool recordNode)
            : tree_(tree), node_(node), savedNeedRecord_(tree.needRecordRenderNode_)
        {
            if (node_.GetType() == RSRenderNodeType::SURFACE_NODE) {
                const auto& surfaceNode = static_cast<RSSurfaceRenderNode&>(node_);
                tree_.needRecordRenderNode_ = tree_.needRecordRenderNode_ &&
                    (surfaceNode.GetLastFrameUifirstCacheType() != MultiThreadCacheType::LEASH_WINDOW);
            }
            recorded_ = recordNode && tree_.needRecordRenderNode_;
            if (recorded_) {
                tree_.Push(node_);
            }
        }

        inline ~AutoRecorder()
        {
            if (recorded_) {
                tree_.Pop();
            }
            tree_.needRecordRenderNode_ = savedNeedRecord_;
        }

        AutoRecorder() = delete;
        AutoRecorder(const AutoRecorder&) = delete;
        AutoRecorder(AutoRecorder&&) = delete;
        AutoRecorder& operator=(const AutoRecorder&) = delete;
        AutoRecorder& operator=(AutoRecorder&&) = delete;

    private:
        RSRenderGroupTreeProducer& tree_;
        RSRenderNode& node_;
        bool savedNeedRecord_ = true;
        bool recorded_ = false;
    };

private:
    friend class RSRenderGroupTreeConsumer;

    void Push(RSRenderNode& node)
    {
        auto elem = std::make_shared<RSRenderGroupTreeElement>(
            node.GetRenderDrawable(), node.GetParent(), current_);
        if (current_) {
            current_->children.push_back(elem);
        } else {
            stagingRoots_.push_back(elem);
        }
        current_ = elem;
    }

    void Pop()
    {
        if (current_) {
            current_ = current_->parent.lock();
        }
    }

    // Thread ownership: stagingRoots_ / current_ are owned by the main thread (prepare stage).
    // The staing roots are drained by the cosumer at the frame-boundary handoff
    std::vector<std::shared_ptr<RSRenderGroupTreeElement>> stagingRoots_;
    std::shared_ptr<RSRenderGroupTreeElement> current_;
    bool needRecordRenderNode_ = true;
};

// Consumer side
class RSRenderGroupTreeConsumer {
public:
    inline bool IsEmpty() const { return roots_.empty(); }

    // Hand off the staged roots recorded on the main thread (producer) to this render thread
    // consumer tree at the frame boundary
    inline void SyncFrom(RSRenderGroupTreeProducer& producer)
    {
        roots_ = std::move(producer.stagingRoots_);
        producer.stagingRoots_.clear();
    }

    inline void Clear()
    {
        roots_.clear();
    }

private:
    friend class RSLayerCacheManager;
    using RSCanvasRenderNodeDrawableVec = std::vector<std::shared_ptr<DrawableV2::RSCanvasRenderNodeDrawable>>;
    // Implementation in rs_layer_cache_manager.cpp (render_service layer)
    // to avoid reverse dependency from base to upper layer drawables.
    // All collected nodes are canvas drawables (surface/other types act as context only).
    RSCanvasRenderNodeDrawableVec CollectUpdateSurfaceNodes();
    void CollectUpdateSurfaceNodesRecursive(
        const std::shared_ptr<RSRenderGroupTreeElement>& elem,
        std::shared_ptr<DrawableV2::RSRenderNodeDrawableAdapter> ancestorSurface,
        RSCanvasRenderNodeDrawableVec& results);

    std::vector<std::shared_ptr<RSRenderGroupTreeElement>> roots_;
};

} // namespace Rosen
} // namespace OHOS
#endif // RENDER_SERVICE_BASE_FEATURE_LAYER_RS_RENDER_GROUP_TREE_H