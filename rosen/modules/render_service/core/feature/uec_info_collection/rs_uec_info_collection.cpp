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

#include "rs_uec_info_collection.h"

#include <optional>
#include <utility>
#include <vector>

#include "common/rs_obj_abs_geometry.h"
#include "pipeline/rs_base_render_node.h"
#include "pipeline/rs_surface_render_node.h"
#include "platform/common/rs_log.h"

namespace OHOS {
namespace Rosen {
SecRectInfo RSUecInfoCollection::GenerateSecRectInfoFromNode(const RSRenderNode& node, const RectI& rect)
{
    SecRectInfo uiExtensionRectInfo;
    uiExtensionRectInfo.relativeCoords = rect;
    uiExtensionRectInfo.scale = node.GetRenderProperties().GetScale();
    return uiExtensionRectInfo;
}

SecSurfaceInfo RSUecInfoCollection::GenerateSecSurfaceInfoFromNode(
    NodeId uiExtensionId, NodeId hostId, const SecRectInfo& uiExtensionRectInfo)
{
    SecSurfaceInfo secSurfaceInfo;
    secSurfaceInfo.uiExtensionRectInfo = uiExtensionRectInfo;
    secSurfaceInfo.uiExtensionPid = ExtractPid(uiExtensionId);
    secSurfaceInfo.hostPid = ExtractPid(hostId);
    secSurfaceInfo.uiExtensionNodeId = uiExtensionId;
    secSurfaceInfo.hostNodeId = hostId;
    return secSurfaceInfo;
}

void RSUecInfoCollection::UIExtensionFindAndTraverseAncestor(
    const RSRenderNodeMap& nodeMap, UIExtensionCallbackData& callbackData, bool isUnobscured)
{
    const auto& secUIExtensionNodes = RSSurfaceRenderNode::GetSecUIExtensionNodes();
    for (auto it = secUIExtensionNodes.begin(); it != secUIExtensionNodes.end(); ++it) {
        // only traverse host node one time, even if it has multiple uiextension children.
        if (callbackData.find(it->second) != callbackData.end()) {
            continue;
        }
        auto hostNode = RSBaseRenderNode::ReinterpretCast<RSSurfaceRenderNode>(nodeMap.GetRenderNode(it->second));
        if (!hostNode || !hostNode->GetSortedChildren()) {
            RS_LOGE("RSUecInfoCollection::UIExtensionFindAndTraverseAncestor failed to get host node or its children.");
            return;
        }
        UIExtensionTraverseContext context;
        context.hostId = hostNode->GetId();
        context.isUnobscured = isUnobscured;
        for (const auto& child : *hostNode->GetSortedChildren()) {
            TraverseAndCollectUIExtensionInfo(child, context, callbackData);
        }
    }
}

void RSUecInfoCollection::TraverseAndCollectUIExtensionInfo(const std::shared_ptr<RSRenderNode>& node,
    UIExtensionTraverseContext& context, UIExtensionCallbackData& callbackData)
{
    if (node == nullptr) {
        RS_LOGE("RSUecInfoCollection::TraverseAndCollectUIExtensionInfo node is nullptr, hostId: %{public}" PRIu64,
            context.hostId);
        return;
    }
    if (context.depth > UI_EXTENSION_TRAVERSE_MAX_DEPTH) {
        if (UEC_INFO_COLLECTION_LOG_LIMITED(depthLimit)) {
            UEC_INFO_COLLECTION_LOGE_LIMITED(depthLimit,
                "RSUecInfoCollection::TraverseAndCollectUIExtensionInfo depth %{public}d exceeds limit %{public}d, "
                "nodeId: %{public}" PRIu64, context.depth, UI_EXTENSION_TRAVERSE_MAX_DEPTH, node->GetId());
        }
        return;
    }
    // update position relative to host app window node.
    std::optional<Drawing::Point> offset;
    auto parent = node->GetParent().lock();
    if (parent && !(node->IsInstanceOf<RSSurfaceRenderNode>())) {
        const auto& parentRenderProperties = parent->GetRenderProperties();
        offset = Drawing::Point { parentRenderProperties.GetFrameOffsetX(), parentRenderProperties.GetFrameOffsetY() };
    }
    const auto& nodeRenderProperties = node->GetRenderProperties();
    RSObjAbsGeometry boundsGeo = nodeRenderProperties.GetBoundsGeometry() == nullptr ?
        RSObjAbsGeometry() : *(nodeRenderProperties.GetBoundsGeometry());
    boundsGeo.UpdateMatrix(&context.matrix, offset);
    auto rect = boundsGeo.MapAbsRect(node->GetSelfDrawRect().JoinRect(node->GetChildrenRect().ConvertTo<float>()));
    // if node is UIExtension type, update its own info, and skip its children.
    if (TryCollectUIExtensionNode(node, context, rect, callbackData)) {
        return;
    }
    // if the node is traversed after a UIExtension, collect it and skip its children (except it has UIExtension child.)
    auto iter = callbackData.find(context.hostId);
    if (iter != callbackData.end() && context.currentUIExtensionIndex != -1 &&
        context.currentUIExtensionIndex < static_cast<int>((iter->second).size())) {
        auto& secSurfaceInfo = (iter->second)[context.currentUIExtensionIndex];
        secSurfaceInfo.upperNodes.emplace_back(GenerateSecRectInfoFromNode(*node, rect));
        LogUpperNodeCoverSecUec(context.isUnobscured, secSurfaceInfo.uiExtensionRectInfo.relativeCoords,
            node->GetId(), rect);
        if (!node->ChildrenHasUIExtension()) {
            return;
        }
    }

    // continue to traverse.
    UIExtensionTraverseContext childContext = context;
    childContext.matrix = boundsGeo.GetAbsMatrix();
    childContext.depth = context.depth + 1;
    for (const auto& child : *node->GetSortedChildren()) {
        TraverseAndCollectUIExtensionInfo(child, childContext, callbackData);
    }
    // carry the index back up, so that the nodes after this subtree are attached to the latest UIExtension of it
    context.currentUIExtensionIndex = childContext.currentUIExtensionIndex;
}

bool RSUecInfoCollection::TryCollectUIExtensionNode(const std::shared_ptr<RSRenderNode>& node,
    UIExtensionTraverseContext& context, const RectI& rect, UIExtensionCallbackData& callbackData)
{
    auto surfaceNode = RSBaseRenderNode::ReinterpretCast<RSSurfaceRenderNode>(node);
    if (!surfaceNode) {
        return false;
    }
    bool isSecureMatched = surfaceNode->IsSecureUIExtension() && !context.isUnobscured;
    bool isUnobscuredMatched = surfaceNode->IsUnobscuredUIExtensionNode() && context.isUnobscured;
    if (!isSecureMatched && !isUnobscuredMatched) {
        return false;
    }
    // if host node is not recorded in callbackData, insert it.
    auto iter = callbackData.insert(std::pair(context.hostId, std::vector<SecSurfaceInfo>{})).first;
    if (iter == callbackData.end()) {
        return true;
    }
    // the index points at the UIExtension appended below, so it is increased only once the append succeeded
    context.currentUIExtensionIndex = static_cast<int>((iter->second).size());
    iter->second.push_back(GenerateSecSurfaceInfoFromNode(
        surfaceNode->GetId(), context.hostId, GenerateSecRectInfoFromNode(*surfaceNode, rect)));
    if (surfaceNode->ChildrenHasUIExtension()) {
        RS_LOGW("RSUecInfoCollection::TraverseAndCollectUIExtensionInfo UIExtension node [%{public}" PRIu64 "]"
            " has children UIExtension, not supported!", surfaceNode->GetId());
    }
    return true;
}

void RSUecInfoCollection::LogUpperNodeCoverSecUec(
    bool isUnobscured, const RectI& uecRect, NodeId upperNodeId, const RectI& upperRect)
{
    // only the secure UIExtension covered by an upper node is concerned, so the unobscured traversal is skipped.
    if (isUnobscured || !upperRect.Intersect(uecRect)) {
        return;
    }
    // decide before building the strings, because most calls are suppressed by the rate limit
    if (UEC_INFO_COLLECTION_LOG_LIMITED(coverLog)) {
        UEC_INFO_COLLECTION_LOGI_LIMITED(coverLog,
            "RSUecInfoCollection::LogUpperNodeCoverSecUec upperNode [%{public}" PRIu64 ", rect: %{public}s] "
            "covers secure UIExtension [rect: %{public}s]", upperNodeId, upperRect.ToString().c_str(),
            uecRect.ToString().c_str());
    }
}
} // namespace Rosen
} // namespace OHOS
