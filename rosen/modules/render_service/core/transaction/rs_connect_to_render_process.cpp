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
        std::lock_guard<std::mutex> connLock(newRenderConn->mutex_);
        // This object was never published; do not run PID-wide cleanup from its destructor.
        newRenderConn->cleanDone_ = true;
        return { nullptr, INVALID_TOKEN_MASK_ID };
    }
    auto result = renderPipelineAgent_->AddConnection(remotePid, tokenMaskId, tokenObj, newRenderConn);
    bool isNewConnection = result.first.GetRefPtr() == newRenderConn.GetRefPtr();
    if (isNewConnection && !newRenderConn->Activate()) {
        // The connection was discarded by a concurrent cleanup, which leaves the pipeline entry to us: this is the
        // only place that can drop it. A failure means the entry now belongs to another token and must stay.
        if (!renderPipelineAgent_->RemoveConnection(remotePid, token)) {
            RS_LOGW("%{public}s: connection for pid %{public}d was already replaced", __func__, remotePid);
        }
        // Never delivered to the client, so its destructor must not clean up the pid entry either.
        std::lock_guard<std::mutex> connLock(newRenderConn->mutex_);
        newRenderConn->cleanDone_ = true;
        return { nullptr, INVALID_TOKEN_MASK_ID };
    }
    if (!isNewConnection) {
        // AddConnection reused the published connection for this PID; the new object was never published.
        std::lock_guard<std::mutex> connLock(newRenderConn->mutex_);
        newRenderConn->cleanDone_ = true;
    }
    if (tokenObj->IsObjectDead()) {
        // IPC marks the proxy dead before OnRemoteDied; the callback may have missed removal before AddConnection.
        // A failed rollback here only happens for a reused entry that belongs to another token, which must stay.
        if (!renderPipelineAgent_->RemoveConnection(remotePid, token)) {
            RS_LOGW("%{public}s: connection for pid %{public}d was not owned by the dead token", __func__, remotePid);
        }
        if (isNewConnection) {
            // The connection never reached the client; keep its destructor away from PID-wide cleanup.
            std::lock_guard<std::mutex> connLock(newRenderConn->mutex_);
            newRenderConn->cleanDone_ = true;
        }
        return { nullptr, INVALID_TOKEN_MASK_ID };
    }
    if (needRefresh && isNewConnection) {
        newRenderConn->RegisterRemoteRefreshCallback();
    }
    return result;
}

std::pair<sptr<RSIClientToRenderConnection>, uint64_t> RSConnectToRenderProcess::FindClientToRenderConnection()
{
    pid_t remotePid = GetCallingPid();
    return renderPipelineAgent_->FindClientToRenderConnection(remotePid);
}
bool RSConnectToRenderProcess::RemoveConnection(uint64_t tokenMaskId)
{
    return true;
}
} // namespace Rosen
} // namespace OHOS