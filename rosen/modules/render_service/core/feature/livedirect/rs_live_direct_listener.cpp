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

#include "feature/livedirect/rs_live_direct_listener.h"

#include "drawable/rs_screen_render_node_drawable.h"
#include "feature/livedirect/rs_live_direct_channel.h"
#include "feature/livedirect/rs_live_direct_dfx.h"
#include "params/rs_screen_render_params.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "pipeline/render_thread/rs_uni_render_thread.h"
#include "pipeline/rs_processor_factory.h"
#include "pipeline/rs_screen_render_node.h"
#include "platform/common/rs_log.h"
#include "rs_trace.h"

namespace OHOS {
namespace Rosen {

RSLiveDirectListener::RSLiveDirectListener(std::weak_ptr<RSLiveDirectChannel> channel)
    : channel_(std::move(channel))
{}

// Find screen drawable by screenId from the main thread node map.
static std::shared_ptr<DrawableV2::RSScreenRenderNodeDrawable> FindScreenDrawable(ScreenId screenId)
{
    auto& nodeMap = RSMainThread::Instance()->GetContext().GetNodeMap();
    std::shared_ptr<RSScreenRenderNode> screenNode = nullptr;
    nodeMap.TraverseScreenNodes([screenId, &screenNode](const std::shared_ptr<RSScreenRenderNode>& node) {
        if (node && node->GetScreenId() == screenId) {
            screenNode = node;
        }
    });
    if (screenNode == nullptr) {
        return nullptr;
    }
    auto drawable = screenNode->GetRenderDrawable();
    if (drawable == nullptr) {
        return nullptr;
    }
    return std::static_pointer_cast<DrawableV2::RSScreenRenderNodeDrawable>(drawable);
}

static void UpdateLiveDirectPipelineParam(ScreenId screenId)
{
    auto& thread = RSUniRenderThread::Instance();
    auto mgr = thread.GetComposerClientManager();
    if (!mgr) {
        return;
    }
    PipelineParam param = {
        .frameTimestamp = thread.GetCurrentTimestamp(),
        .actualTimestamp = thread.GetActualTimestamp(),
        .fastComposeTimeStampDiff = thread.GetFastComposeTimeStampDiff(),
        .vsyncId = thread.GetVsyncId(),
        .pendingConstraintRelativeTime = thread.GetPendingConstraintRelativeTime(),
        .pendingScreenRefreshRate = thread.GetPendingScreenRefreshRate(),
        .isForceRefresh = thread.GetForceRefreshFlag(),
        .hasGameScene = thread.GetHasGameScene(),
        .hasLppVideo = thread.GetHasLppVideo(),
        .SurfaceFpsOpNum = thread.GetSurfaceFpsOpNum(),
        .SurfaceFpsOpList = thread.GetSurfaceFpsOpList(),
    };
    mgr->UpdatePipelineParam(screenId, param);
}

static void ProcessLiveDirectOnRenderThread(ScreenId screenId)
{
    RS_TRACE_NAME("RSLiveDirectListener::ProcessOnRenderThread");

    auto screenDrawable = FindScreenDrawable(screenId);
    if (!screenDrawable) {
        RS_LOGE("RSLiveDirectListener::ProcessOnRenderThread drawable is null, screenId:%{public}" PRIu64, screenId);
        return;
    }
    auto& params = screenDrawable->GetRenderParams();
    if (!params) {
        RS_LOGE("RSLiveDirectListener::ProcessOnRenderThread params is null");
        return;
    }
    auto screenParams = static_cast<RSScreenRenderParams*>(params.get());
    if (!screenParams->GetLiveDirectChannel()) {
        RS_LOGE("RSLiveDirectListener::ProcessOnRenderThread channel is null on params");
        return;
    }

    auto processor = RSProcessorFactory::CreateProcessor(screenParams->GetCompositeType(), screenId);
    if (!processor) {
        RS_LOGE("RSLiveDirectListener::ProcessOnRenderThread processor is null");
        return;
    }

    auto renderEngine = RSUniRenderThread::Instance().GetRenderEngine();
    if (!processor->InitForRenderThread(*screenDrawable, renderEngine)) {
        RS_LOGE("RSLiveDirectListener::ProcessOnRenderThread InitForRenderThread failed");
        return;
    }

    if (!screenParams->GetScreenProperty().IsVirtual()) {
        UpdateLiveDirectPipelineParam(screenId);
    }

    processor->ProcessLiveDirectScreen(*screenDrawable);
    processor->PostProcess();
}

void RSLiveDirectListener::OnBufferAvailable()
{
    auto channel = channel_.lock();
    if (channel == nullptr) {
        RS_LOGW("RSLiveDirectListener::OnBufferAvailable channel already destroyed");
        return;
    }
    if (channel->GetState() != RSLiveDirectState::STATE_ACTIVE) {
        return;
    }

    ScreenId screenId = channel->GetScreenId();
    RSLiveDirectDfx::Instance().OnBufferAvailable(screenId);

    RSUniRenderThread::Instance().PostTask([screenId]() { ProcessLiveDirectOnRenderThread(screenId); });
}

} // namespace Rosen
} // namespace OHOS
