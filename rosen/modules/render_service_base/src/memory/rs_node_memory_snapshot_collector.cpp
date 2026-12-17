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
#include "memory/rs_node_memory_snapshot_collector.h"

#include <sstream>

#include "pipeline/rs_render_node.h"

namespace OHOS {
namespace Rosen {
namespace {
// Format a uintptr_t as hex string (e.g. "7f8a2b3c0000"), "0" if zero.
std::string AddrToHex(uintptr_t addr)
{
    if (addr == 0) {
        return "0";
    }
    std::ostringstream oss;
    oss << std::hex << addr;
    return oss.str();
}
} // namespace

RSNodeMemoryInfo RSNodeMemorySnapshotCollector::Collect(
    const std::shared_ptr<RSRenderNode>& root, DumpDimension dimension)
{
    RSNodeMemoryInfo info;
    if (!root) {
        return info;
    }

    if (dimension == DumpDimension::SELF_ONLY) {
        root->CollectMemoryInfo(info);
        info.inTree = root->GetParent().lock() != nullptr;
        info.subtreeTotalSize = info.GetSelfTotal();
    } else {
        CollectRecursive(root, info, 0);
    }
    return info;
}

void RSNodeMemorySnapshotCollector::CollectRecursive(
    const std::shared_ptr<RSRenderNode>& node, RSNodeMemoryInfo& info, int32_t depth)
{
    if (!node || depth >= MAX_DEPTH) {
        return;
    }

    // 1. Collect current node memory
    node->CollectMemoryInfo(info);

    // 1b. Check if this node is in a tree (has a valid parent)
    info.inTree = node->GetParent().lock() != nullptr;

    // 2. Recurse into children (reuse DumpTree's traversal pattern)
    for (const auto& childWeak : node->GetChildrenList()) {
        auto child = childWeak.lock();
        if (!child) {
            continue;
        }
        RSNodeMemoryInfo childInfo;
        CollectRecursive(child, childInfo, depth + 1);
        // depth >= MAX_DEPTH leaves childInfo empty (nodeId == 0); do not
        // attach a placeholder node to the tree.
        if (childInfo.nodeId == 0) {
            continue;
        }
        info.children.push_back(std::move(childInfo));
        info.childCount++;
    }

    // 3. Aggregate subtree total
    info.subtreeTotalSize = info.GetSelfTotal();
    for (const auto& child : info.children) {
        info.subtreeTotalSize += child.subtreeTotalSize;
    }
}

std::string RSNodeMemorySnapshotCollector::FormatAsText(const RSNodeMemoryInfo& info) const
{
    std::string out;
    out += "=== RS Node Memory Snapshot ===\n";
    out += "Target: NodeId=" + std::to_string(info.nodeId) +
           " (" + info.nodeType + ")";
    if (!info.nodeName.empty()) {
        out += " \"" + info.nodeName + "\"";
    }
    out += "\n\n";
    FormatTextRecursive(info, 0, out);
    return out;
}

void RSNodeMemorySnapshotCollector::FormatTextRecursive(
    const RSNodeMemoryInfo& info, int32_t indent, std::string& out) const
{
    auto pad = std::string(static_cast<size_t>(indent) * 2, ' ');
    FormatTextNodeSummary(info, pad, out);
    FormatTextModifiers(info, pad, out);
    FormatTextProperties(info, pad, out);
    FormatTextDrawables(info, pad, out);
    out += pad + "  AnimationSize:      " + std::to_string(info.animationSize) + " bytes";
    if (info.animationManagerAddr) {
        out += "  addr=0x" + AddrToHex(info.animationManagerAddr);
    }
    out += "  <- animationManager_\n";
    out += pad + "  ContainerOverhead:  " + std::to_string(info.containerOverhead) +
           " bytes  <- children_ modifiersNG_ properties_ dirtySlots_ visibleFilterChild_ "
           "visibleEffectChild_ disappearingChildren_ allHwcNodeAndFilterNode_ "
           "subtreeParallelNodes_ uiContextTokenList_ stagingDrawCmdList_ preFirstLevelNodeIdSet_\n";
    out += pad + "  MiscPtrSize:        " + std::to_string(info.miscPtrSize) +
           " bytes  <- sharedTransitionParam_ displaySync_ filterRegionInfo_ opincRootCache_ "
           "layerPartRenderCache_ stagingRenderParams_ nodeName_ rsLayersPerScreen_ "
           "stagingUECChildren_ fullChildrenList_\n";
    FormatTextPointerDetails(info, pad, out);
    out += pad + "  SelfTotal:          " + std::to_string(info.GetSelfTotal()) + " bytes\n";
    if (info.childCount > 0) {
        out += pad + "  ChildCount: " + std::to_string(info.childCount) + "\n";
        for (const auto& child : info.children) {
            out += "\n";
            FormatTextRecursive(child, indent + 1, out);
        }
        out += pad + "  SubtreeTotal: " + std::to_string(info.subtreeTotalSize) + " bytes\n";
    }
}

void RSNodeMemorySnapshotCollector::FormatTextNodeSummary(
    const RSNodeMemoryInfo& info, const std::string& pad, std::string& out) const
{
    out += pad + "[Node] " + info.nodeType +
           "  id=" + std::to_string(info.nodeId) +
           "  pid=" + std::to_string(info.pid) +
           "  addr=0x" + AddrToHex(info.nodeAddr) +
           "  inTree=" + (info.inTree ? "true" : "false");
    if (!info.nodeName.empty()) {
        out += "  name=\"" + info.nodeName + "\"";
    }
    out += "\n";
    if (!info.disappearingChildrenIds.empty()) {
        out += pad + "  DisappearingChildren: count=" +
               std::to_string(info.disappearingChildrenIds.size()) + "  ids=";
        for (size_t i = 0; i < info.disappearingChildrenIds.size(); i++) {
            out += std::to_string(info.disappearingChildrenIds[i]);
            if (i + 1 < info.disappearingChildrenIds.size()) {
                out += ",";
            }
        }
        out += "\n";
    }
    out += pad + "  StructSize:         " + std::to_string(info.structSize) +
           " bytes  <- node object itself\n";
    out += pad + "  ModifiersSize:      " + std::to_string(info.modifiersSize) +
           " bytes  <- modifiersNG_\n";
}

void RSNodeMemorySnapshotCollector::FormatTextModifiers(
    const RSNodeMemoryInfo& info, const std::string& pad, std::string& out) const
{
    if (info.modifiersDetail.totalSize <= 0) {
        return;
    }
    const auto& md = info.modifiersDetail;
    out += pad + "    [ModifiersDetail] count=" + std::to_string(md.modifierDetails.size()) + "\n";
    for (const auto& m : md.modifierDetails) {
        out += pad + "      - type=" + m.modifierType +
               "  size=" + std::to_string(m.size) +
               "  addr=0x" + AddrToHex(m.address) + "\n";
    }
}

void RSNodeMemorySnapshotCollector::FormatTextProperties(
    const RSNodeMemoryInfo& info, const std::string& pad, std::string& out) const
{
    out += pad + "  PropertiesSize:     " + std::to_string(info.propertiesSize) +
           " bytes  addr=0x" + AddrToHex(info.propertiesAddr) + "  <- renderProperties_\n";
    if (info.propertiesDetail.totalSize <= 0) {
        return;
    }
    const auto& pd = info.propertiesDetail;
    out += pad + "    [PropertiesDetail] struct=" + std::to_string(pd.structSize) +
           "  geom=" + std::to_string(pd.geometrySize) +
           "  appear=" + std::to_string(pd.appearanceSize) +
           "  filter=" + std::to_string(pd.filterSize) +
           "  effect=" + std::to_string(pd.effectSize) +
           "  other=" + std::to_string(pd.otherPtrSize) +
           "  particle=" + std::to_string(pd.particleSize) + "\n";
    for (const auto& m : pd.memberDetails) {
        out += pad + "      - " + m.memberName + " (" + (m.isShared ? "shared" : "unique") +
               ") type=" + m.typeName +
               "  size=" + std::to_string(m.size) +
               "  addr=0x" + AddrToHex(m.address) + "\n";
    }
}

void RSNodeMemorySnapshotCollector::FormatTextDrawables(
    const RSNodeMemoryInfo& info, const std::string& pad, std::string& out) const
{
    out += pad + "  DrawableSize:       " + std::to_string(info.drawableSize) + " bytes";
    if (info.drawableVecAddr || info.renderDrawableAddr) {
        out += "  vecAddr=0x" + AddrToHex(info.drawableVecAddr) +
               "  adapterAddr=0x" + AddrToHex(info.renderDrawableAddr);
    }
    out += "  <- drawableVec_ + renderDrawable_\n";
    if (info.drawableDetail.totalSize <= 0) {
        return;
    }
    const auto& dd = info.drawableDetail;
    out += pad + "    [DrawableDetail] containerOverhead=" + std::to_string(dd.containerOverhead) +
           "  drawableCount=" + std::to_string(dd.drawableDetails.size()) + "\n";
    for (const auto& d : dd.drawableDetails) {
        out += pad + "      - " + d.slotName +
               "  type=" + d.typeName +
               "  holder=" + d.holderName +
               "  struct=" + std::to_string(d.structSize) +
               "  pointed=" + std::to_string(d.pointedSize) +
               "  total=" + std::to_string(d.totalSize) +
               "  addr=0x" + AddrToHex(d.address) + "\n";
    }
}

void RSNodeMemorySnapshotCollector::FormatTextPointerDetails(
    const RSNodeMemoryInfo& info, const std::string& pad, std::string& out) const
{
    if (info.pointerDetails.empty()) {
        return;
    }
    out += pad + "    [MiscPtrDetails]\n";
    for (const auto& p : info.pointerDetails) {
        out += pad + "      - " + p.memberName + " (" + (p.isShared ? "shared" : "unique") +
               ") type=" + p.typeName +
               "  size=" + std::to_string(p.size) +
               "  addr=0x" + AddrToHex(p.address) + "\n";
    }
}

std::string RSNodeMemorySnapshotCollector::FormatAsJson(const RSNodeMemoryInfo& info) const
{
    std::string out;
    FormatJsonRecursive(info, 1, out);
    return "{\n  \"node\": " + out + "\n}\n";
}

void RSNodeMemorySnapshotCollector::FormatJsonRecursive(
    const RSNodeMemoryInfo& info, int32_t indent, std::string& out) const
{
    auto pad = std::string(static_cast<size_t>(indent) * 2, ' ');
    auto padClose = std::string(static_cast<size_t>(indent - 1) * 2, ' ');
    out += "{\n";
    out += pad + "\"nodeId\": " + std::to_string(info.nodeId) + ",\n";
    out += pad + "\"nodeType\": \"" + info.nodeType + "\",\n";
    out += pad + "\"pid\": " + std::to_string(info.pid) + ",\n";
    out += pad + "\"nodeAddr\": \"" + AddrToHex(info.nodeAddr) + "\",\n";
    out += pad + "\"inTree\": " + (info.inTree ? "true" : "false") + ",\n";
    if (!info.disappearingChildrenIds.empty()) {
        out += pad + "\"disappearingChildrenIds\": [";
        for (size_t i = 0; i < info.disappearingChildrenIds.size(); i++) {
            out += std::to_string(info.disappearingChildrenIds[i]);
            if (i + 1 < info.disappearingChildrenIds.size()) {
                out += ", ";
            }
        }
        out += "],\n";
    }
    out += pad + "\"structSize\": " + std::to_string(info.structSize) + ",\n";
    out += pad + "\"modifiersSize\": " + std::to_string(info.modifiersSize) + ",\n";
    out += pad + "\"propertiesSize\": " + std::to_string(info.propertiesSize) + ",\n";
    out += pad + "\"propertiesAddr\": \"" + AddrToHex(info.propertiesAddr) + "\",\n";
    out += pad + "\"drawableSize\": " + std::to_string(info.drawableSize) + ",\n";
    out += pad + "\"drawableVecAddr\": \"" + AddrToHex(info.drawableVecAddr) + "\",\n";
    out += pad + "\"renderDrawableAddr\": \"" + AddrToHex(info.renderDrawableAddr) + "\",\n";
    out += pad + "\"animationSize\": " + std::to_string(info.animationSize) + ",\n";
    out += pad + "\"animationManagerAddr\": \"" + AddrToHex(info.animationManagerAddr) + "\",\n";
    out += pad + "\"containerOverhead\": " + std::to_string(info.containerOverhead) + ",\n";
    out += pad + "\"miscPtrSize\": " + std::to_string(info.miscPtrSize) + ",\n";

    FormatJsonDetails(info, pad, out);

    out += pad + "\"selfTotal\": " + std::to_string(info.GetSelfTotal()) + ",\n";
    out += pad + "\"childCount\": " + std::to_string(info.childCount);
    if (!info.children.empty()) {
        out += ",\n" + pad + "\"children\": [\n";
        for (size_t i = 0; i < info.children.size(); i++) {
            FormatJsonRecursive(info.children[i], indent + 1, out);
            if (i + 1 < info.children.size()) {
                out += ",";
            }
            out += "\n";
        }
        out += pad + "]";
    }
    out += ",\n" + pad + "\"subtreeTotal\": " + std::to_string(info.subtreeTotalSize) + "\n";
    out += padClose + "}";
}

void RSNodeMemorySnapshotCollector::FormatJsonDetails(
    const RSNodeMemoryInfo& info, const std::string& pad, std::string& out) const
{
    const auto& pd = info.propertiesDetail;
    out += pad + "\"propertiesDetail\": {\n";
    out += pad + "  \"totalSize\": " + std::to_string(pd.totalSize) + ",\n";
    out += pad + "  \"structSize\": " + std::to_string(pd.structSize) + ",\n";
    out += pad + "  \"structAddr\": \"" + AddrToHex(pd.structAddr) + "\",\n";
    out += pad + "  \"geometrySize\": " + std::to_string(pd.geometrySize) + ",\n";
    out += pad + "  \"appearanceSize\": " + std::to_string(pd.appearanceSize) + ",\n";
    out += pad + "  \"filterSize\": " + std::to_string(pd.filterSize) + ",\n";
    out += pad + "  \"effectSize\": " + std::to_string(pd.effectSize) + ",\n";
    out += pad + "  \"otherPtrSize\": " + std::to_string(pd.otherPtrSize) + ",\n";
    out += pad + "  \"particleSize\": " + std::to_string(pd.particleSize) + "\n";
    out += pad + "},\n";

    const auto& dd = info.drawableDetail;
    out += pad + "\"drawableDetail\": {\n";
    out += pad + "  \"totalSize\": " + std::to_string(dd.totalSize) + ",\n";
    out += pad + "  \"containerOverhead\": " + std::to_string(dd.containerOverhead) + ",\n";
    out += pad + "  \"drawableCount\": " + std::to_string(dd.drawableDetails.size()) + "\n";
    out += pad + "},\n";

    const auto& md = info.modifiersDetail;
    out += pad + "\"modifiersDetail\": {\n";
    out += pad + "  \"totalSize\": " + std::to_string(md.totalSize) + ",\n";
    out += pad + "  \"modifierCount\": " + std::to_string(md.modifierDetails.size()) + "\n";
    out += pad + "},\n";
}

} // namespace Rosen
} // namespace OHOS
