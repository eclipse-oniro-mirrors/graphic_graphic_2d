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
#ifndef RENDER_SERVICE_BASE_MEMORY_RS_NODE_MEMORY_SNAPSHOT_COLLECTOR_H
#define RENDER_SERVICE_BASE_MEMORY_RS_NODE_MEMORY_SNAPSHOT_COLLECTOR_H

#include <memory>
#include <string>

#include "common/rs_macros.h"
#include "memory/rs_node_memory_info.h"

namespace OHOS {
namespace Rosen {

class RSRenderNode;

/**
 * @brief Collects node-level memory snapshots by DFS-traversing the RS node tree.
 *
 * Reuses the traversal pattern from RSRenderNode::DumpTree (depth protection,
 * weak_ptr lock). The resulting RSNodeMemoryInfo tree is a temporary object
 * that is formatted and discarded after the dump completes.
 */
class RSB_EXPORT RSNodeMemorySnapshotCollector {
public:
    enum class DumpDimension {
        SELF_ONLY,     // only the target node itself
        SUBTREE,       // target node + all descendants recursively
        WITH_POINTERS, // target node + pointer-member-level details
    };

    RSNodeMemoryInfo Collect(const std::shared_ptr<RSRenderNode>& root, DumpDimension dimension);

    std::string FormatAsText(const RSNodeMemoryInfo& info) const;
    std::string FormatAsJson(const RSNodeMemoryInfo& info) const;

private:
    void CollectRecursive(const std::shared_ptr<RSRenderNode>& node,
                          RSNodeMemoryInfo& info, int32_t depth);

    void FormatTextRecursive(const RSNodeMemoryInfo& info, int32_t indent,
                             std::string& out) const;
    void FormatTextNodeSummary(const RSNodeMemoryInfo& info, const std::string& pad,
                               std::string& out) const;
    void FormatTextModifiers(const RSNodeMemoryInfo& info, const std::string& pad,
                             std::string& out) const;
    void FormatTextProperties(const RSNodeMemoryInfo& info, const std::string& pad,
                              std::string& out) const;
    void FormatTextDrawables(const RSNodeMemoryInfo& info, const std::string& pad,
                             std::string& out) const;
    void FormatTextPointerDetails(const RSNodeMemoryInfo& info, const std::string& pad,
                                  std::string& out) const;

    void FormatJsonRecursive(const RSNodeMemoryInfo& info, int32_t indent,
                             std::string& out) const;
    void FormatJsonDetails(const RSNodeMemoryInfo& info, const std::string& pad,
                           std::string& out) const;

    static constexpr int32_t MAX_DEPTH = 256; // consistent with DumpTree
};

} // namespace Rosen
} // namespace OHOS

#endif // RENDER_SERVICE_BASE_MEMORY_RS_NODE_MEMORY_SNAPSHOT_COLLECTOR_H
