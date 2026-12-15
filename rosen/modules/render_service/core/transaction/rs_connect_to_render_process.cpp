/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "rs_connect_to_render_process.h"

#include "transaction/rs_client_to_render_connection.h"
#include "rs_profiler.h"

#undef LOG_TAG
#define LOG_TAG "RSConnectToRenderProcess"

namespace OHOS {
namespace Rosen {
bool RSConnectToRenderProcess::ActivateAndPublishConnection(pid_t remotePid,
    const sptr<RSIConnectionToken>& token, const sptr<RSClientToRenderConnection>& connection)
{
    if (connection->Activate() && connection->MarkAsPublished()) {
        return true;
    }
    if (!renderPipelineAgent_->RemoveConnection(remotePid, token)) {
        RS_LOGW("%{public}s: connection for pid %{public}d was already replaced", __func__, remotePid);
    }
    connection->MarkAsDiscarded();
    return false;
}

std::pair<sptr<RSIClientToRenderConnection>, uint64_t> RSConnectToRenderProcess::CreateRenderConnection(
    uint64_t tokenMaskId, const sptr<RSIConnectionToken>& token, bool needRefresh)
{
    if (!token) {
        RS_LOGE("%{public}s: token is nullptr.", __func__);
        return {nullptr, INVALID_TOKEN_MASK_ID};
    }
    auto tokenObj = token->AsObject();
    pid_t remotePid = GetCallingPid();
    RS_PROFILER_ON_CREATE_CONNECTION(remotePid);
    auto newRenderConn =
        sptr<RSClientToRenderConnection>::MakeSptr(remotePid, renderPipelineAgent_, tokenObj, needRefresh);
    newRenderConn->MarkAsUnpublished();
    auto handler = sptr<RSDelayedResourceHandler>::MakeSptr(remotePid);
    newRenderConn->SetDelayedResourceHandler(handler);
    if (!newRenderConn->RegisterConnectionDeathRecipient()) {
        newRenderConn->MarkAsDiscarded();
        return { nullptr, INVALID_TOKEN_MASK_ID };
    }
    auto result = renderPipelineAgent_->AddConnection(remotePid, tokenMaskId, tokenObj, newRenderConn);
    bool isNewConnection = result.first.GetRefPtr() == newRenderConn.GetRefPtr();
    if (result.first == nullptr) {
        newRenderConn->MarkAsDiscarded();
        return { nullptr, INVALID_TOKEN_MASK_ID };
    }
    if (isNewConnection && !ActivateAndPublishConnection(remotePid, token, newRenderConn)) {
        return { nullptr, INVALID_TOKEN_MASK_ID };
    }
    if (!isNewConnection) {
        newRenderConn->MarkAsDiscarded();
        auto reusedConn = static_cast<RSClientToRenderConnection*>(result.first.GetRefPtr());
        if (!reusedConn->IsReusable()) {
            RS_LOGW("%{public}s: connection for pid %{public}d is not reusable", __func__, remotePid);
            return { nullptr, INVALID_TOKEN_MASK_ID };
        }
        if (tokenObj->IsObjectDead()) {
            // A failed rollback for a reused entry means it belongs to another token and must stay.
            if (!renderPipelineAgent_->RemoveConnection(remotePid, token)) {
                RS_LOGW("%{public}s: connection for pid %{public}d was not owned by the dead token",
                    __func__, remotePid);
            }
            return { nullptr, INVALID_TOKEN_MASK_ID };
        }
    }
    if (needRefresh && isNewConnection) {
        newRenderConn->RegisterRemoteRefreshCallback();
    }
    return result;
}

std::pair<sptr<RSIClientToRenderConnection>, uint64_t> RSConnectToRenderProcess::FindClientToRenderConnection()
{
    pid_t remotePid = GetCallingPid();
    auto result = renderPipelineAgent_->FindClientToRenderConnection(remotePid);
    if (result.first == nullptr) {
        return result;
    }
    auto connection = static_cast<RSClientToRenderConnection*>(result.first.GetRefPtr());
    if (!connection->IsReusable()) {
        return { nullptr, INVALID_TOKEN_MASK_ID };
    }
    return result;
}
bool RSConnectToRenderProcess::RemoveConnection(uint64_t tokenMaskId)
{
    return true;
}
} // namespace Rosen
} // namespace OHOS