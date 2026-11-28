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
#include "rsservice2renderconnectionstub_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <message_option.h>
#include <message_parcel.h>

#include "core/rs_render_pipeline_agent.h"
#include "rs_iservice_to_render_connection.h"
#include "rs_service_to_render_connection.h"
#include "rs_ipc_persistence_manager.h"
#include "transfers/rs_on_hwc_event_transfer.h"
#include "transfers/rs_set_behind_window_filter_enabled_transfer.h"
#include "transfers/rs_set_show_refresh_rate_enabled_transfer.h"
#include "transfers/rs_set_watermark_transfer.h"
#include "transfers/rs_self_drawing_node_rect_change_callback_transfer.h"
#include "transfers/rs_show_watermark_transfer.h"

namespace OHOS::Rosen {
namespace {
// ODR-use each transfer's registrar so factories self-register at static init; otherwise the
// stub's CreateTransferByTypeId would find no factory and skip the deserialization attack surface.
void ForceFactoryRegistration()
{
    [[maybe_unused]] auto* r1 = &Detail::TransferRegistrationChecker<SetShowRefreshRateEnabledTransfer>::registrar;
    [[maybe_unused]] auto* r2 = &Detail::TransferRegistrationChecker<SetBehindWindowFilterEnabledTransfer>::registrar;
    [[maybe_unused]] auto* r3 = &Detail::TransferRegistrationChecker<OnHwcEventTransfer>::registrar;
    [[maybe_unused]] auto* r4 = &Detail::TransferRegistrationChecker<SetWatermarkTransfer>::registrar;
    [[maybe_unused]] auto* r5 = &Detail::TransferRegistrationChecker<ShowWatermarkTransfer>::registrar;
    [[maybe_unused]] auto* r6 = &Detail::TransferRegistrationChecker<SelfDrawingNodeRectChangeCallbackTransfer>::registrar;
    [[maybe_unused]] auto* r7 =
        &Detail::TransferRegistrationChecker<UnRegisterSelfDrawingNodeRectChangeCallbackTransfer>::registrar;
}
} // namespace

// F-01: fuzz the stub OnRemoteRequest entry for SEND_TRANSFER.
// Stub is built with a null agent: the untrusted-Parcel deserialization (CreateTransferByTypeId ->
// StubUnmarshalling) is the only attack surface. Apply is intentionally NOT fuzzed here - it
// requires a real/mock RSRenderPipelineAgent and exercises device-dependent rendering logic
// outside the IPC deserialization boundary.
// Fuzzes interface token validation + typeId dispatch + per-transfer payload (incl. token /
// SET_WATERMARK feature-flag pre-filter branches, F-06).
//
// Known coverage gap (deliberately not dispatched): the other ~59 interface codes of
// RSIServiceToRenderConnection are not fuzzed here. Every other stub case dereferences
// renderPipelineAgent_ (or renderProcessAgent_) before or right after parcel parsing, so
// dispatching them with the null-agent stub would crash on the first input - a mock
// RSRenderPipelineAgent would be needed first (it is a concrete class over a full render
// pipeline, not an interface). Track the remaining codes as a follow-up fuzz task once such a
// mock exists; per-transfer deserialization itself stays covered by rsipctransfer_fuzzer.
bool FuzzStubSendRenderProcessData(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0) {
        return false;
    }
    static bool registered = (ForceFactoryRegistration(), true);
    (void)registered;
    // The stub has no per-request session state, so a single instance is reused across inputs
    // instead of paying a binder stub construction per exec.
    static sptr<RSServiceToRenderConnection> stub =
        new RSServiceToRenderConnection(sptr<RSRenderPipelineAgent>(nullptr));
    MessageParcel parcel;
    MessageParcel reply;
    MessageOption option;
    option.SetFlags(MessageOption::TF_SYNC);
    parcel.WriteInterfaceToken(RSIServiceToRenderConnection::GetDescriptor());
    parcel.WriteUnpadBuffer(data, size);
    uint32_t code = static_cast<uint32_t>(RSIServiceToRenderConnectionInterfaceCode::SEND_TRANSFER);
    stub->OnRemoteRequest(code, parcel, reply, option);
    return true;
}

bool FuzzReleaseGpuMemory(const uint8_t* data, size_t size)
{
    if (data == nullptr || size < sizeof(uint64_t) + sizeof(uint8_t)) {
        return false;
    }
    static sptr<RSServiceToRenderConnection> stub =
        new RSServiceToRenderConnection(sptr<RSRenderPipelineAgent>(nullptr));
    MessageParcel parcel;
    MessageParcel reply;
    MessageOption option;
    option.SetFlags(MessageOption::TF_ASYNC);
    parcel.WriteInterfaceToken(RSIServiceToRenderConnection::GetDescriptor());
    uint64_t surfaceNodeId = *reinterpret_cast<const uint64_t*>(data);
    parcel.WriteUint64(surfaceNodeId);
    uint8_t typeVal = data[sizeof(uint64_t)];
    parcel.WriteUint8(typeVal);
    uint32_t code = static_cast<uint32_t>(RSIServiceToRenderConnectionInterfaceCode::RELEASE_GPU_MEMORY);
    stub->OnRemoteRequest(code, parcel, reply, option);
    return true;
}
} // namespace OHOS::Rosen

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    OHOS::Rosen::FuzzStubSendRenderProcessData(data, size);
    if (size >= sizeof(uint64_t) + sizeof(uint8_t)) {
        OHOS::Rosen::FuzzReleaseGpuMemory(data, size);
    }
    return 0;
}
