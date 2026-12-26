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

#include "createDisplayNodestub_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>

#include "memory/rs_memory_snapshot.h"
#include "message_parcel.h"
#include "securec.h"

#include "common/rs_background_thread.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "pipeline/rs_render_node_gc.h"
#include "platform/common/rs_system_properties.h"
#include "platform/ohos/transaction/rs_iclient_to_render_connection_ipc_interface_code.h"
#include "transaction/rs_client_to_render_connection.h"
#include "transaction/zidl/rs_client_to_render_connection_stub.h"
#include "render_server/transaction/rs_client_to_service_connection.h"
#include "platform/ohos/transaction/zidl/rs_irender_service.h"
#include "render_server/transaction/zidl/rs_client_to_service_connection_stub.h"
#include "transaction/rs_transaction_proxy.h"
#include "transaction/rs_render_to_service_connection.h"
#include "feature/hyper_graphic_manager/hgm_render_context.h"

#include <iservice_registry.h>
#include <system_ability_definition.h>

namespace OHOS {
namespace Rosen {

auto g_pid = getpid();
auto screenManagerPtr_ = OHOS::sptr<OHOS::Rosen::RSScreenManager>::MakeSptr();
[[maybe_unused]] auto& memorySnapshot_ = OHOS::Rosen::MemorySnapshot::Instance();
[[maybe_unused]] auto& renderNodeGC_ = OHOS::Rosen::RSRenderNodeGC::Instance();
auto mainThread_ = RSMainThread::Instance();
sptr<RSIConnectionToken> token_ = new IRemoteStub<RSIConnectionToken>();
DVSyncFeatureParam dvsyncParam;
auto generator = CreateVSyncGenerator();
auto appVSyncController = new VSyncController(generator, 0);
sptr<VSyncDistributor> appVSyncDistributor_ = new VSyncDistributor(appVSyncController, "app", dvsyncParam);
sptr<RSClientToServiceConnectionStub> toServiceConnectionStub_ = nullptr;
sptr<RSClientToRenderConnectionStub> toRenderConnectionStub_ = nullptr;
sptr<OHOS::Rosen::RSRenderService> renderService_ = nullptr;
const uint32_t WAIT_TASK_RUN_TIME_NS = 10000;

namespace {

void DoCreateDisplayNode(FuzzedDataProvider& fdp)
{
    uint32_t code = static_cast<uint32_t>(RSIClientToRenderConnectionInterfaceCode::CREATE_DISPLAY_NODE);

    MessageParcel dataP;
    MessageParcel reply;
    MessageOption option;

    NodeId nodeId = fdp.ConsumeIntegral<NodeId>();
    NodeId mirrorNodeId = fdp.ConsumeIntegral<NodeId>();
    ScreenId screenId = fdp.ConsumeIntegral<ScreenId>();
    bool isMirrored = fdp.ConsumeBool();
    uint32_t mirrorSourceRotation = fdp.ConsumeIntegral<uint32_t>();

    if (!dataP.WriteInterfaceToken(RSClientToRenderConnection::GetDescriptor())) {
        return;
    }
    if (!dataP.WriteUint64(nodeId)) {
        return;
    }
    if (!dataP.WriteUint64(mirrorNodeId)) {
        return;
    }
    if (!dataP.WriteUint64(screenId)) {
        return;
    }
    if (!dataP.WriteBool(isMirrored)) {
        return;
    }
    if (!dataP.WriteUint32(mirrorSourceRotation)) {
        return;
    }
    option.SetFlags(MessageOption::TF_SYNC);
    toRenderConnectionStub_->OnRemoteRequest(code, dataP, reply, option);
    auto& nodeMap = mainThread_->GetContext().GetMutableNodeMap();
    nodeMap.FilterNodeByPid(g_pid, true);
    usleep(OHOS::Rosen::WAIT_TASK_RUN_TIME_NS);
    // Destroyed GC-managed nodes are queued in RSRenderNodeGC buckets. Flush them here, otherwise
    // they accumulate across iterations (memory leak) or get deleted on RSBackgroundThread while
    // the next iteration runs, which ASan reports as heap-use-after-free.
    RSRenderNodeGC::Instance().ReleaseNodeMemory(true);
    if (RSSystemProperties::GetBgNodeReleaseEnabled()) {
        RSBackgroundThread::Instance().PostSyncTask([]() {});
    }
}

} // namespace
} // namespace Rosen
} // namespace OHOS

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    OHOS::Rosen::g_pid = getpid();
    OHOS::sptr<OHOS::Rosen::RSIConnectionToken> token_ = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    OHOS::Rosen::DVSyncFeatureParam dvsyncParam;
    auto generator = OHOS::Rosen::CreateVSyncGenerator();
    auto appVSyncController = new OHOS::Rosen::VSyncController(generator, 0);
    OHOS::sptr<OHOS::Rosen::VSyncDistributor> appVSyncDistributor_ =
        new OHOS::Rosen::VSyncDistributor(appVSyncController, "app", dvsyncParam);

    OHOS::Rosen::renderService_ = new OHOS::Rosen::RSRenderService();

    OHOS::Rosen::RSUniRenderThread::Instance().InitGrContext();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(true);
    runner->Run();
    OHOS::Rosen::renderService_->handler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);

    OHOS::Rosen::renderService_->vsyncManager_ = OHOS::sptr<OHOS::Rosen::RSVsyncManager>::MakeSptr();
    OHOS::Rosen::renderService_->screenManager_ = OHOS::sptr<OHOS::Rosen::RSScreenManager>::MakeSptr();
    OHOS::Rosen::renderService_->screenManager_->Init(OHOS::Rosen::renderService_->handler_);
    OHOS::Rosen::renderService_->vsyncManager_->init(OHOS::Rosen::renderService_->screenManager_);

    OHOS::Rosen::renderService_->renderModeConfig_ = OHOS::Rosen::RenderModeConfigBuilder().Build();

    OHOS::Rosen::renderService_->renderProcessManager_ =
        OHOS::Rosen::RSRenderProcessManager::Create(*OHOS::Rosen::renderService_, [](uint64_t timestamp,
            uint64_t vsyncId, const OHOS::sptr<OHOS::Rosen::HgmProcessToServiceInfo>& processToServiceInfo,
            const OHOS::sptr<OHOS::Rosen::HgmServiceToProcessInfo>& serviceToProcessInfo) {});

    auto renderServiceAgent_ = OHOS::sptr<OHOS::Rosen::RSRenderServiceAgent>::MakeSptr(*OHOS::Rosen::renderService_);
    OHOS::sptr<OHOS::Rosen::RSRenderProcessManagerAgent> renderProcessManagerAgent_ =
        OHOS::sptr<OHOS::Rosen::RSRenderProcessManagerAgent>::MakeSptr(
            OHOS::Rosen::renderService_->renderProcessManager_);

    OHOS::sptr<OHOS::Rosen::RSScreenManagerAgent> screenManagerAgent_ =
        new OHOS::Rosen::RSScreenManagerAgent(OHOS::Rosen::screenManagerPtr_);
    OHOS::Rosen::renderService_->rsRenderComposerManager_ = std::make_shared<OHOS::Rosen::RSRenderComposerManager>(
        OHOS::Rosen::renderService_->handler_);
    OHOS::Rosen::toServiceConnectionStub_ = new OHOS::Rosen::RSClientToServiceConnection(
        OHOS::Rosen::g_pid, renderServiceAgent_, renderProcessManagerAgent_,
        screenManagerAgent_, token_->AsObject(), OHOS::Rosen::renderService_->vsyncManager_->GetVsyncManagerAgent());

    OHOS::sptr<OHOS::Rosen::RSRenderPipelineAgent> renderPipelineAgent_ =
        OHOS::sptr<OHOS::Rosen::RSRenderPipelineAgent>::MakeSptr(OHOS::Rosen::renderService_->renderPipeline_);
    OHOS::sptr<OHOS::Rosen::RSClientToRenderConnection> toRenderConnection =
        new OHOS::Rosen::RSClientToRenderConnection(OHOS::Rosen::g_pid, renderPipelineAgent_, token_->AsObject());
    OHOS::Rosen::toRenderConnectionStub_ = toRenderConnection;
    toRenderConnection->cleanDone_ = true;

    OHOS::sptr<OHOS::Rosen::RSRenderToServiceConnection> g_rsConn =
        OHOS::sptr<OHOS::Rosen::RSRenderToServiceConnection>::MakeSptr(
            renderServiceAgent_, renderProcessManagerAgent_, screenManagerAgent_);
    OHOS::Rosen::RSMainThread::Instance()->hgmRenderContext_ =
        std::make_shared<OHOS::Rosen::HgmRenderContext>(g_rsConn);

    OHOS::Rosen::RSMainThread::Instance()->receiver_->connection_ = nullptr;
    OHOS::Rosen::RSMainThread::Instance()->receiver_ = nullptr;
    OHOS::Rosen::RSMainThread::Instance()->mainLoop_ = []() {};
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (OHOS::Rosen::toServiceConnectionStub_ == nullptr || data == nullptr) {
        return -1;
    }
    
    FuzzedDataProvider fdp(data, size);
    OHOS::Rosen::DoCreateDisplayNode(fdp);
    return 0;
}
