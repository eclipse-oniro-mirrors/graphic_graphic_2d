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

#include "feature/livedirect/rs_live_direct_service.h"

#include "feature/livedirect/rs_live_direct_channel.h"
#include "feature/livedirect/rs_live_direct_dfx.h"
#include "params/rs_screen_render_params.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "pipeline/render_thread/rs_uni_render_thread.h"
#include "pipeline/rs_screen_render_node.h"
#include "platform/common/rs_log.h"
#include "rs_trace.h"

namespace OHOS {
namespace Rosen {

RSLiveDirectService& RSLiveDirectService::Instance()
{
    static RSLiveDirectService instance;
    return instance;
}

std::shared_ptr<RSScreenRenderNode> RSLiveDirectService::FindScreenNode(ScreenId screenId) const
{
    auto& nodeMap = RSMainThread::Instance()->GetContext().GetNodeMap();
    std::shared_ptr<RSScreenRenderNode> found = nullptr;
    nodeMap.TraverseScreenNodes([screenId, &found](const std::shared_ptr<RSScreenRenderNode>& screenNode) {
        if (screenNode && screenNode->GetScreenId() == screenId) {
            found = screenNode;
        }
    });
    return found;
}

void RSLiveDirectService::ApplySkipDelay(ScreenId screenId, bool skipDelay)
{
    auto mgr = RSUniRenderThread::Instance().GetComposerClientManager();
    if (mgr == nullptr) {
        RS_LOGW("RSLiveDirectService::ApplySkipDelay composerClientManager is null, screenId:%{public}" PRIu64,
            screenId);
        return;
    }
    RS_TRACE_NAME_FMT("LiveDirect SetSkipDelay screenId: %" PRIu64 ", skipDelay: %d", screenId, skipDelay);
    mgr->SetSkipDelay(screenId, skipDelay);
}

int32_t RSLiveDirectService::Enter(ScreenId screenId, const RSLiveDirectConfig& config, sptr<Surface>& producerSurface)
{
    if (screenId == INVALID_SCREEN_ID) {
        RS_LOGE("RSLiveDirectService::Enter invalid screenId");
        return LIVE_DIRECT_ERR_INVALID_ARG;
    }
    int32_t ret = LIVE_DIRECT_ERR_OK;
    sptr<Surface> surface = nullptr;
    auto task = [this, screenId, &config, &surface, &ret]() {
        ret = EnterOnMainThread(screenId, config, surface);
    };
    // Never fall back to running this inline: EnterOnMainThread touches main-thread-owned
    // state (screen node, staging params, dirty/vsync flags) and must not run on the IPC thread.
    if (!RSMainThread::Instance()->PostSyncTask(task)) {
        RS_LOGE("RSLiveDirectService::Enter main thread unavailable, screenId:%{public}" PRIu64, screenId);
        return LIVE_DIRECT_ERR_SERVICE_UNAVAILABLE;
    }
    producerSurface = surface;
    return ret;
}

int32_t RSLiveDirectService::EnterOnMainThread(
    ScreenId screenId, const RSLiveDirectConfig& config, sptr<Surface>& producerSurface)
{
    auto screenNode = FindScreenNode(screenId);
    if (screenNode == nullptr) {
        RS_LOGE("RSLiveDirectService::Enter screen node not found, screenId:%{public}" PRIu64, screenId);
        return LIVE_DIRECT_ERR_INVALID_ARG;
    }

    if (screenNode->GetLiveDirectChannel() != nullptr) {
        RS_LOGE("RSLiveDirectService::Enter already active, screenId:%{public}" PRIu64, screenId);
        return LIVE_DIRECT_ERR_ALREADY_ACTIVE;
    }

    auto channel = std::make_shared<RSLiveDirectChannel>(screenId, config);
    int32_t ret = channel->Init();
    if (ret != LIVE_DIRECT_ERR_OK) {
        RS_LOGE("RSLiveDirectService::Enter channel init failed, ret:%{public}d, screenId:%{public}" PRIu64,
            ret, screenId);
        return ret;
    }

    screenNode->SetLiveDirectChannel(channel);
    auto params = static_cast<RSScreenRenderParams*>(screenNode->GetStagingRenderParams().get());
    params->SetLiveDirectMode(true);
    params->SetLiveDirectChannel(channel);
    screenNode->AddToPendingSyncList();
    screenNode->SetScreenDirtyFlag(true);
    RSMainThread::Instance()->SetDirtyFlag();
    ApplySkipDelay(screenId, true);
    RSMainThread::Instance()->ForceRefreshForUni();

    producerSurface = channel->GetProducerSurface();

    RSLiveDirectDfx::Instance().OnEnter(screenId);
    RS_LOGI("RSLiveDirectService::Enter success, screenId:%{public}" PRIu64, screenId);
    return LIVE_DIRECT_ERR_OK;
}

int32_t RSLiveDirectService::Exit(ScreenId screenId)
{
    if (screenId == INVALID_SCREEN_ID) {
        RS_LOGE("RSLiveDirectService::Exit invalid screenId");
        return LIVE_DIRECT_ERR_INVALID_ARG;
    }
    int32_t ret = LIVE_DIRECT_ERR_OK;
    auto task = [this, screenId, &ret]() {
        ret = ExitOnMainThread(screenId);
    };
    // See Enter: ExitOnMainThread must run on the main thread only.
    if (!RSMainThread::Instance()->PostSyncTask(task)) {
        RS_LOGE("RSLiveDirectService::Exit main thread unavailable, screenId:%{public}" PRIu64, screenId);
        return LIVE_DIRECT_ERR_SERVICE_UNAVAILABLE;
    }
    return ret;
}

int32_t RSLiveDirectService::ExitOnMainThread(ScreenId screenId)
{
    auto screenNode = FindScreenNode(screenId);
    if (screenNode == nullptr) {
        RS_LOGE("RSLiveDirectService::Exit screen node not found, screenId:%{public}" PRIu64, screenId);
        return LIVE_DIRECT_ERR_INVALID_ARG;
    }

    auto channel = screenNode->GetLiveDirectChannel();
    if (channel == nullptr) {
        RS_LOGW("RSLiveDirectService::Exit not active, screenId:%{public}" PRIu64, screenId);
        return LIVE_DIRECT_ERR_NOT_ACTIVE;
    }

    screenNode->SetLiveDirectChannel(nullptr);
    auto params = static_cast<RSScreenRenderParams*>(screenNode->GetStagingRenderParams().get());
    params->SetLiveDirectMode(false);
    params->SetLiveDirectChannel(nullptr);
    params->SetNeedRotationRestore(true);
    screenNode->AddToPendingSyncList();
    screenNode->SetScreenDirtyFlag(true);
    RSMainThread::Instance()->SetDirtyFlag();
    ApplySkipDelay(screenId, false);
    RSMainThread::Instance()->ForceRefreshForUni();

    // Destroy after unmount; render thread holds its own committed copy via OnSync.
    channel->Destroy();

    RSLiveDirectDfx::Instance().OnExit(screenId);
    RS_LOGI("RSLiveDirectService::Exit success, screenId:%{public}" PRIu64, screenId);
    return LIVE_DIRECT_ERR_OK;
}

int32_t RSLiveDirectService::SetRotation(ScreenId screenId, int32_t rotation)
{
    if (screenId == INVALID_SCREEN_ID) {
        RS_LOGE("RSLiveDirectService::SetRotation invalid screenId");
        return LIVE_DIRECT_ERR_INVALID_ARG;
    }
    if (rotation < 0 || rotation >= static_cast<int32_t>(ScreenRotation::INVALID_SCREEN_ROTATION)) {
        RS_LOGE("RSLiveDirectService::SetRotation invalid rotation:%{public}d, screenId:%{public}" PRIu64,
            rotation, screenId);
        return LIVE_DIRECT_ERR_INVALID_ARG;
    }
    int32_t ret = LIVE_DIRECT_ERR_OK;
    auto task = [this, screenId, rotation, &ret]() {
        ret = SetRotationOnMainThread(screenId, rotation);
    };
    // See Enter: SetRotationOnMainThread reads main-thread-owned screen node/channel state.
    if (!RSMainThread::Instance()->PostSyncTask(task)) {
        RS_LOGE("RSLiveDirectService::SetRotation main thread unavailable, screenId:%{public}" PRIu64, screenId);
        return LIVE_DIRECT_ERR_SERVICE_UNAVAILABLE;
    }
    return ret;
}

int32_t RSLiveDirectService::SetRotationOnMainThread(ScreenId screenId, int32_t rotation)
{
    auto screenNode = FindScreenNode(screenId);
    if (screenNode == nullptr) {
        RS_LOGE("RSLiveDirectService::SetRotation screen node not found, screenId:%{public}" PRIu64, screenId);
        return LIVE_DIRECT_ERR_INVALID_ARG;
    }

    auto channel = screenNode->GetLiveDirectChannel();
    if (channel == nullptr) {
        RS_LOGW("RSLiveDirectService::SetRotation not active, screenId:%{public}" PRIu64, screenId);
        return LIVE_DIRECT_ERR_NOT_ACTIVE;
    }
    channel->SetRotation(rotation);
    RS_LOGI("RSLiveDirectService::SetRotation success, screenId:%{public}" PRIu64 " rotation:%{public}d",
        screenId, rotation);
    return LIVE_DIRECT_ERR_OK;
}

void RSLiveDirectService::OnScreenDestroyed(const std::shared_ptr<RSScreenRenderNode>& screenNode)
{
    if (screenNode == nullptr) {
        RS_LOGE("RSLiveDirectService::OnScreenDestroyed screenNode is nullptr");
        return;
    }
    // Called from RSMainThread::DestroyScreenNode (already on main thread).
    ScreenId screenId = screenNode->GetScreenId();
    auto channel = screenNode->GetLiveDirectChannel();
    if (channel != nullptr) {
        screenNode->SetLiveDirectChannel(nullptr);
        // Mirror Exit: restore the skipDelay enabled by Enter.
        ApplySkipDelay(screenId, false);
        channel->Destroy();
    }

    RSLiveDirectDfx::Instance().EraseStats(screenId);
    RS_LOGI("RSLiveDirectService::OnScreenDestroyed cleaned up, screenId:%{public}" PRIu64, screenId);
}

} // namespace Rosen
} // namespace OHOS
