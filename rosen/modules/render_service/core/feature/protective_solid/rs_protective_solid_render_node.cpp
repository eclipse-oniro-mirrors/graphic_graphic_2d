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

#include "rs_protective_solid_render_node.h"
#include "common/rs_singleton.h"
#include "memory/rs_memory_graphic.h"
#include "memory/rs_memory_track.h"
#include "platform/common/rs_log.h"
#include "visitor/rs_node_visitor.h"

namespace OHOS {
namespace Rosen {

RSProtectiveSolidRenderNode::RSProtectiveSolidRenderNode(const RSProtectiveSolidNodeConfig& config,
    const std::weak_ptr<RSContext>& context)
    : RSSurfaceRenderNode(config.id, context)
{
    name_ = config.name;
    RS_LOGD("RSProtectiveSolidRenderNode: Create RSProtectiveSolidRenderNode");
}

RSProtectiveSolidRenderNode::~RSProtectiveSolidRenderNode() {}

void RSProtectiveSolidRenderNode::QuickPrepare(const std::shared_ptr<RSNodeVisitor>& visitor,
    bool isParentPrepareInReverseOrder)
{
    if (!visitor) {
        return;
    }
    visitor->QuickPrepareProtectiveSolidRenderNode(*this, isParentPrepareInReverseOrder);
}
    
void RSProtectiveSolidRenderNode::UpdateProtectiveSolidLayerInfo(GraphicTransformType transform)
{
    const auto& properties = GetRenderProperties();
    auto boundsX = properties.GetBoundsPositionX();
    auto boundsY = properties.GetBoundsPositionY();
    auto boundsWidth = properties.GetBoundsWidth();
    auto boundsHeight = properties.GetBoundsHeight();
    int32_t dstX = static_cast<int32_t>(std::floor(boundsX));
    int32_t dstY = static_cast<int32_t>(std::floor(boundsY));
    int32_t dstW = static_cast<int32_t>(std::ceil(boundsWidth));
    int32_t dstH = static_cast<int32_t>(std::ceil(boundsHeight));
    auto surfaceParams = static_cast<RSSurfaceRenderParams*>(stagingRenderParams_.get());
    if (!surfaceParams) {
        return;
    }
    auto layer = surfaceParams->GetLayerInfo();
    layer.boundRect = {boundsX, boundsY, boundsWidth, boundsHeight};
    auto dstRect = GetDstRect();
    auto srcRect = GetSrcRect();
    layer.dstRect = {dstRect.left_, dstRect.top_, dstRect.width_, dstRect.height_};
    layer.srcRect = {srcRect.left_, srcRect.top_, srcRect.width_, srcRect.height_};
    layer.transformType = transform;
    layer.alpha = GetGlobalAlpha();
    layer.layerType = GraphicLayerType::GRAPHIC_LAYER_TYPE_GRAPHIC;
    surfaceParams->SetLayerInfo(layer);
    RS_TRACE_NAME_FMT("RSProtectiveSolidRenderNode::UpdateProtectiveSolidLayerInfo nodeId[%" PRIu64 "], nodeName[%s],"
        " bounds:[%d,%d,%d,%d], alpha[%.2f]", GetId(), GetName().c_str(), boundsX, boundsY, boundsWidth, boundsHeight,
        layer.alpha);
}
} // namespace Rosen
} // namespace OHOS