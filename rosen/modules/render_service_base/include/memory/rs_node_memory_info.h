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
#ifndef RENDER_SERVICE_BASE_MEMORY_RS_NODE_MEMORY_INFO_H
#define RENDER_SERVICE_BASE_MEMORY_RS_NODE_MEMORY_INFO_H

#include <cstdint>
#include <string>
#include <vector>

#include "common/rs_common_def.h"

namespace OHOS {
namespace Rosen {

/**
 * @brief Detailed memory breakdown for RSProperties.
 *
 * RSPropertiesMemoryInfo is a temporary object created during a dump to hold
 * the per-member memory breakdown of an RSProperties instance. It is NOT a
 * member of RSProperties and does not increase resident memory.
 */
struct RSPropertiesMemoryInfo {
    size_t totalSize = 0;           // sizeof(RSProperties) + all heap pointed-to objects
    size_t structSize = 0;          // sizeof(RSProperties) itself
    uintptr_t structAddr = 0;       // address of the RSProperties object

    // === Per-category breakdown ===
    size_t geometrySize = 0;        // boundsGeo_, clipPath_, drawRegion_, clipRRect_
    size_t appearanceSize = 0;      // border_, outline_, mask_, renderSDFShape_
    size_t filterSize = 0;          // backgroundFilter_, filter_, foregroundFilter_, foregroundFilterCache_
    size_t effectSize = 0;          // effectProperties_
    size_t otherPtrSize = 0;        // sandbox_, decoration_, colorPicker_
    size_t particleSize = 0;        // particleRippleFields_, particleVelocityFields_, particleFields_

    // === Per-member details ===
    struct MemberDetail {
        std::string memberName;
        std::string typeName;
        size_t size = 0;
        uintptr_t address = 0;      // heap address the pointer points to (0 if null)
        bool isShared = false;
    };
    std::vector<MemberDetail> memberDetails;

    size_t GetTotalSize() const { return totalSize; }
};

/**
 * @brief Detailed memory breakdown for drawables (drawableVec_ + renderDrawable_).
 *
 * RSDrawableMemoryInfo is a temporary object created during a dump to hold the
 * per-drawable memory breakdown. It is NOT a member of RSRenderNode and does
 * not increase resident memory.
 */
struct RSDrawableMemoryInfo {
    size_t totalSize = 0;           // sum of all drawable heap memory
    size_t containerOverhead = 0;   // sizeof(RSDrawable::Vec) / sizeof adapter

    // === Per-drawable breakdown ===
    struct DrawableDetail {
        std::string slotName;       // RSDrawableSlot enum name or "RenderDrawableAdapter"
        std::string typeName;       // drawable class name (static type, best-effort)
        std::string holderName;     // owning container: "drawableVec_" or "renderDrawable_"
        size_t structSize = 0;      // concrete drawable size - via GetStructSize()
        size_t pointedSize = 0;     // owned CPU heap (GPU/DMA resources excluded)
        size_t totalSize = 0;       // structSize + pointedSize
        uintptr_t address = 0;      // heap address of the drawable object (0 if null)
    };
    std::vector<DrawableDetail> drawableDetails;

    size_t GetTotalSize() const { return totalSize; }
};

/**
 * @brief Detailed memory breakdown for modifiers (modifiersNG_).
 *
 * RSModifiersMemoryInfo is a temporary object created during a dump to hold the
 * per-modifier memory breakdown. It is NOT a member of RSRenderNode and does
 * not increase resident memory.
 */
struct RSModifiersMemoryInfo {
    size_t totalSize = 0;

    struct ModifierDetail {
        std::string modifierType;   // RSModifierType name (best-effort)
        size_t size = 0;            // GetPropertySize() of the modifier
        uintptr_t address = 0;      // heap address of the modifier object
    };
    std::vector<ModifierDetail> modifierDetails;

    size_t GetTotalSize() const { return totalSize; }
};

/**
 * @brief Per-node memory breakdown snapshot.
 *
 * RSNodeMemoryInfo is a temporary object created on demand by
 * RSNodeMemorySnapshotCollector during a dump. It is NOT a member of
 * RSRenderNode and does not increase the node's resident memory.
 */
struct RSNodeMemoryInfo {
    NodeId nodeId = 0;
    std::string nodeType;
    pid_t pid = 0;
    std::string nodeName;
    uintptr_t nodeAddr = 0;        // address of the RSRenderNode object (this pointer)

    // === Multi-dimensional memory breakdown ===
    size_t structSize = 0;         // sizeof(concrete subclass)
    size_t modifiersSize = 0;      // all modifier properties in modifiersNG_
    size_t propertiesSize = 0;     // all pointer members in renderProperties_
    size_t drawableSize = 0;       // drawableVec_ / renderDrawable_
    size_t animationSize = 0;      // animationManager_
    size_t containerOverhead = 0;  // children_ / properties_ container bookkeeping
    size_t miscPtrSize = 0;        // other unique_ptr / shared_ptr members
    // NOTE: Surface buffer (GPU/DMA-heap pixel memory) is intentionally excluded —
    // it is not CPU heap and does not belong in a node-level CPU memory snapshot.

    // === Addresses of key pointer members ===
    uintptr_t propertiesAddr = 0;   // address of renderProperties_ (it's a value member, so &renderProperties_)
    uintptr_t drawableVecAddr = 0;  // address of drawableVec_ pointed-to object (0 if null)
    uintptr_t renderDrawableAddr = 0; // address of renderDrawable_ pointed-to object (0 if null)
    uintptr_t animationManagerAddr = 0; // address of animationManager_ pointed-to object (0 if null)

    // === Tree status ===
    bool inTree = false;           // true if node has a valid parent (is part of a tree)
    // Node ids kept alive by this node's disappearingChildren_ (leaving-transition
    // nodes). They are no longer in children_, so an all-nodes dump prints them as
    // independent roots; recording the ids preserves the parent-child association.
    std::vector<NodeId> disappearingChildrenIds;

    // === Subtree aggregation ===
    size_t subtreeTotalSize = 0;   // self + all descendants
    uint32_t childCount = 0;
    std::vector<RSNodeMemoryInfo> children;

    // === Detailed sub-structures (WITH_POINTERS dimension) ===
    RSPropertiesMemoryInfo propertiesDetail;
    RSDrawableMemoryInfo drawableDetail;
    RSModifiersMemoryInfo modifiersDetail;

    // === Pointer member details (WITH_POINTERS dimension) ===
    struct PointerMemberDetail {
        std::string memberName;
        std::string typeName;
        size_t size = 0;
        uintptr_t address = 0;      // heap address the pointer points to (0 if null)
        bool isShared = false;
    };
    std::vector<PointerMemberDetail> pointerDetails;

    size_t GetSelfTotal() const
    {
        return structSize + modifiersSize + propertiesSize + drawableSize + animationSize +
               containerOverhead + miscPtrSize;
    }
};

} // namespace Rosen
} // namespace OHOS

#endif // RENDER_SERVICE_BASE_MEMORY_RS_NODE_MEMORY_INFO_H
