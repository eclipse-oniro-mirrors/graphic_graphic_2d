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

#ifndef RENDER_SERVICE_CORE_FEATURE_UEC_INFO_COLLECTION_RS_UEC_INFO_COLLECTION_H
#define RENDER_SERVICE_CORE_FEATURE_UEC_INFO_COLLECTION_RS_UEC_INFO_COLLECTION_H

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>

#include "common/rs_rect.h"
#include "pipeline/rs_render_node.h"
#include "pipeline/rs_render_node_map.h"
#include "platform/common/rs_log.h"
#include "transaction/rs_uiextension_data.h"
#include "utils/matrix.h"

namespace OHOS {
namespace Rosen {
constexpr int UI_EXTENSION_TRAVERSE_MAX_DEPTH = 256;
constexpr uint64_t UEC_INFO_COLLECTION_LOG_INTERVAL_IN_MS = 2000;

template <typename Tag>
class UecInfoCollectionLogLimiter {
public:
    static bool IsAllowed()
    {
        uint64_t now = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
                .count());
        if (!isFirst_ && now - lastPrintTime_ < UEC_INFO_COLLECTION_LOG_INTERVAL_IN_MS) {
            return false;
        }
        lastPrintTime_ = now;
        isFirst_ = false;
        return true;
    }

private:
    static std::atomic<bool> isFirst_;
    static std::atomic<uint64_t> lastPrintTime_;
};
template <typename Tag>
std::atomic<bool> UecInfoCollectionLogLimiter<Tag>::isFirst_ = true;
template <typename Tag>
std::atomic<uint64_t> UecInfoCollectionLogLimiter<Tag>::lastPrintTime_ = static_cast<uint64_t>(
    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
        .count());

// Check first, then print with the same tag, so that log arguments are built only when allowed.
// Each tag must be declared once with UEC_INFO_COLLECTION_DECLARE_LOG_LIMITER.
#define UEC_INFO_COLLECTION_DECLARE_LOG_LIMITER(tag) struct tag##_LogLimiter {}
#define UEC_INFO_COLLECTION_LOG_LIMITED(tag) (UecInfoCollectionLogLimiter<tag##_LogLimiter>::IsAllowed())
#define UEC_INFO_COLLECTION_LOGI_LIMITED(tag, format, ...) RS_LOGI(format, ##__VA_ARGS__)
#define UEC_INFO_COLLECTION_LOGE_LIMITED(tag, format, ...) RS_LOGE(format, ##__VA_ARGS__)

UEC_INFO_COLLECTION_DECLARE_LOG_LIMITER(coverLog);
UEC_INFO_COLLECTION_DECLARE_LOG_LIMITER(depthLimit);

// Collects the layout info of UIExtension (UEC) nodes and the upper nodes covering them.
class RSUecInfoCollection {
public:
    // depth counts levels below the host node; currentUIExtensionIndex points into callbackData[hostId].
    struct UIExtensionTraverseContext {
        Drawing::Matrix matrix;
        NodeId hostId = INVALID_NODEID;
        bool isUnobscured = false;
        int depth = 0;
        int currentUIExtensionIndex = -1;
    };
    static SecRectInfo GenerateSecRectInfoFromNode(const RSRenderNode& node, const RectI& rect);
    static SecSurfaceInfo GenerateSecSurfaceInfoFromNode(
        NodeId uiExtensionId, NodeId hostId, const SecRectInfo& uiExtensionRectInfo);
    static void UIExtensionFindAndTraverseAncestor(
        const RSRenderNodeMap& nodeMap, UIExtensionCallbackData& callbackData, bool isUnobscured = false);
    static void TraverseAndCollectUIExtensionInfo(const std::shared_ptr<RSRenderNode>& node,
        UIExtensionTraverseContext& context, UIExtensionCallbackData& callbackData);
    // Logs an upper node covering a secure UIExtension, rate limited to once every two seconds.
    static void LogUpperNodeCoverSecUec(
        bool isUnobscured, const RectI& uecRect, NodeId upperNodeId, const RectI& upperRect);

private:
    // Returns true when node is a UIExtension and was collected; the caller must then skip its children.
    static bool TryCollectUIExtensionNode(const std::shared_ptr<RSRenderNode>& node,
        UIExtensionTraverseContext& context, const RectI& rect, UIExtensionCallbackData& callbackData);
};
} // namespace Rosen
} // namespace OHOS
#endif // RENDER_SERVICE_CORE_FEATURE_UEC_INFO_COLLECTION_RS_UEC_INFO_COLLECTION_H
