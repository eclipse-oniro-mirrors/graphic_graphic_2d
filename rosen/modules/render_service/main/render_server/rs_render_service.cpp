/*
 * Copyright (c) 2021-2025 Huawei Device Co., Ltd.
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

#include "rs_render_service.h"

#include "vsync_manager.h"
#include "multi/multi_vsync_manager.h"

#include <iservice_registry.h>
#include <malloc.h>
#include <memory>
#include <parameters.h>
#include <platform/common/rs_log.h>
#include <string>
#include <system_ability_definition.h>
#include <unistd.h>

#include "common/rs_common_def.h"
#include "common/rs_samgr_retry.h"
#include "dfx/rs_service_dump_manager.h"
#include "engine/rs_base_render_engine.h"
#include "feature/tunnel_layer/rs_tunnel_layer_helper.h"
#ifdef RS_MULTI_DISPLAY_FEATURES
#include "rs_multi_display_feature_param.h"
#endif
#include "gfx/fps_info/rs_surface_fps_manager.h"
#include "hgm_core.h"
#include "parameter.h"
#include "render_process/transaction/rs_service_to_render_connection.h"
#include "rs_profiler.h"

#include "pipeline/main_thread/rs_main_thread.h"
#include "pipeline/render_thread/rs_uni_render_util.h"
#include "transaction/rs_client_to_render_connection.h"
#include "transaction/rs_render_to_service_connection.h"
#include "delayed_resource/rs_delayed_resource_handler.h"

#include "rs_render_to_composer_connection.h"
#include "graphic_feature_param_manager.h"
#include "pipeline/rs_uni_render_judgement.h"
#include "rs_render_composer_manager.h"
#include "rs_render_mode_config_parser.h"
#include "system/rs_system_parameters.h"

#include "rs_render_process_manager_agent.h"
#include "vsync_agent_registry.h"
#include "vsync_manager_agent.h"
#include "transaction/rs_client_to_service_connection.h"
#include "vsync_generator.h"
#include "xcollie/watchdog.h"

#ifdef RS_ENABLE_RDO
#include "feature/rdo/rs_rdo.h"
#endif

#ifdef TP_FEATURE_ENABLE
#include "screen_manager/touch_screen.h"
#endif

#ifdef RES_SCHED_ENABLE
#include "if_system_ability_manager.h"
#include <iservice_registry.h>
#include "res_sched_client.h"
#include "res_type.h"
#include "system_ability_definition.h"
#endif

#undef LOG_TAG
#define LOG_TAG "RSRenderService"

namespace OHOS {
namespace Rosen {
namespace {
const std::string BOOTEVENT_RENDER_SERVICE_READY = "bootevent.renderservice.ready";
constexpr uint32_t WATCHDOG_TIMEVAL = 5000;
}

bool RSRenderService::Init()
{
    const bool multiScreenVsyncEnabled = RSSystemProperties::IsMultiScreenVsyncEnabled();
    VsyncAgentRegistry::GetInstance().SetMultiScreenVsyncEnabled(multiScreenVsyncEnabled);
    RS_LOGI("%{public}s: renderService init, multiScreenVsyncEnabled:%{public}d", __func__, multiScreenVsyncEnabled);
    // Set boot voting to false
    system::SetParameter(BOOTEVENT_RENDER_SERVICE_READY.c_str(), "false");

    // Initialize runner_, handler_, and watchdog
    runner_ = AppExecFwk::EventRunner::Create(false);
    handler_ = std::make_shared<AppExecFwk::EventHandler>(runner_);
    uint32_t timeForWatchDog = RS_PROFILER_GET_PATCHED_WATCHDOG_TIME(WATCHDOG_TIMEVAL);
    int ret = HiviewDFX::Watchdog::GetInstance().AddThread("RenderService", handler_, timeForWatchDog);
    if (ret != 0) {
        RS_LOGW("%{public}s: Add watchdog thread failed", __func__);
    }

    // Enable tcache
    if (RSSystemParameters::GetTcacheEnabled()) {
        mallopt(M_OHOS_CONFIG, M_TCACHE_NORMAL_MODE);
        mallopt(M_OHOS_CONFIG, M_ENABLE_OPT_TCACHE);
        mallopt(M_SET_THREAD_CACHE, M_THREAD_CACHE_ENABLE);
        mallopt(M_DELAYED_FREE, M_DELAYED_FREE_ENABLE);
    }

    // Render server config initialization
    InitRenderServerConfig();

    // CCM config parsing
    InitCCMConfig();

    // Create core components
    if (!CoreComponentsInit()) {
        RS_LOGE("%{public}s: core components init failed", __func__);
        return false;
    }

    // Create multi-process/single-process mode
    // some devices fail the screen pipeline init here (unsupported HDI registrations); exiting fails the boot
    if (!RenderProcessManagerInit()) {
        RS_LOGE("%{public}s: render process manager init failed", __func__);
    }

    // Register with system ability manager
    if (!SAMgrRegister()) {
        RS_LOGE("%{public}s: samgr registration failed", __func__);
        return false;
    }

    // Set boot voting to true
    system::SetParameter(BOOTEVENT_RENDER_SERVICE_READY.c_str(), "true");

    RS_LOGI("%{public}s: render service init successfully", __func__);
    return true;
}

void RSRenderService::InitRenderServerConfig()
{
    RS_LOGI("%{public}s: multiprocess parse start", __func__);
    renderModeConfig_ = RSRenderModeConfigParser().BuildRenderConfig();
    RS_LOGE("%{public}s: renderModeConfig[%{public}d] default_group[%{public}d]", __func__,
        renderModeConfig_->GetIsMultiProcessModeEnabled(), renderModeConfig_->GetDefaultRenderProcess());
}

void RSRenderService::InitCCMConfig()
{
    // feature param parse
    GraphicFeatureParamManager::GetInstance().Init();

#ifdef RS_MULTI_DISPLAY_FEATURES
    RSMultiDisplayFeatureParam::Load();
#endif
}

bool RSRenderService::CoreComponentsInit()
{
    RS_LOGI("%{public}s", __func__);

    // screenManager init
    screenManager_ = sptr<RSScreenManager>::MakeSptr();

    // vsync manager
    vsyncManager_ = CreateVsyncManager();
    if (!vsyncManager_->init(screenManager_, renderModeConfig_->GetIsMultiProcessModeEnabled())) {
        RS_LOGE("%{public}s: vsyncManager init failed", __func__);
        return false;
    }
    VsyncAgentRegistry::GetInstance().SetAgent(vsyncManager_->GetVsyncManagerAgent());

    RSBaseRenderEngine::RegisterUniRenderUtilCallback(RSUniRenderUtil::CreateLayerBufferDrawParam,
        RSUniRenderUtil::DrawRectForDfx);
    // composerManager init
    rsRenderComposerManager_ = std::make_shared<RSRenderComposerManager>(handler_);

    // hgm init
    HgmInit();

    // feature init
    FeatureComponentInit();

    return true;
}

void RSRenderService::HgmInit()
{
    RS_LOGI("%{public}s", __func__);
    HgmCore::Instance().RegisterScreenManagerCallbacks({
        std::bind(&RSScreenManager::GetDefaultScreenId, screenManager_.GetRefPtr()),
        std::bind(&RSScreenManager::GetScreenPowerStatus, screenManager_.GetRefPtr(), std::placeholders::_1),
        std::bind(&RSScreenManager::GetScreenSupportedModes, screenManager_.GetRefPtr(), std::placeholders::_1),
        std::bind(&RSScreenManager::SetScreenConstraint,
            screenManager_.GetRefPtr(), std::placeholders::_1, std::placeholders::_2, std::placeholders::_3),
        std::bind(&RSScreenManager::SetScreenActiveMode,
            screenManager_.GetRefPtr(), std::placeholders::_1, std::placeholders::_2),
        std::bind(&RSScreenManager::GetScreenActiveRefreshRate,
            screenManager_.GetRefPtr(), std::placeholders::_1)
    });
    HgmCore::Instance().SetScreenManager(screenManager_.GetRefPtr());
    if (auto frameRateMgr = HgmCore::Instance().GetFrameRateMgr()) {
        auto callbackFunc = [this](bool forceUpdate, ScreenId activeScreenId) {
            if (renderProcessManager_) {
                if (auto serviceToRenderConn = renderProcessManager_->GetServiceToRenderConn(activeScreenId)) {
                    serviceToRenderConn ->HgmForceUpdateTask(forceUpdate, "ltpoForceUpdate");
                }
            }
        };
        hgmContext_ = std::make_shared<HgmContext>(handler_, frameRateMgr, callbackFunc,
            vsyncManager_->GetVsyncAppDistributor(), vsyncManager_->GetVsyncRSDistributor());
        hgmContext_->InitHgmTaskHandleThread(vsyncManager_->GetVsyncRSController(),
            vsyncManager_->GetVsyncAppController(), vsyncManager_->GetVsyncGenerator());
    }
}

void RSRenderService::FeatureComponentInit()
{
    RS_LOGI("%{public}s", __func__);

#ifdef RES_SCHED_ENABLE
    SubScribeSystemAbility();
#endif

    // touch screen init
#ifdef TP_FEATURE_ENABLE
    TOUCH_SCREEN->InitTouchScreen();
#endif

    // dump init
    rsDumper_ = std::make_shared<RSServiceDumper>(handler_, screenManager_, rsRenderComposerManager_);
    rsDumpManager_ = std::make_shared<RSServiceDumpManager>();
    rsDumper_->RsDumpInit(rsDumpManager_);

    // rdo init
#ifdef RS_ENABLE_RDO
    EnableRSCodeCache();
#endif

    // Game Scene Handler Init
    InitGameFrameHandler();
}

bool RSRenderService::RenderProcessManagerInit()
{
    RS_LOGI("%{public}s:", __func__);
    HgmProcessCallback hgmProcessCallback = nullptr;
    if (hgmContext_) {
        hgmProcessCallback = [hgmContext = hgmContext_](uint64_t timestamp, uint64_t vsyncId,
                                              const sptr<HgmProcessToServiceInfo>& processToServiceInfo,
                                              const sptr<HgmServiceToProcessInfo>& serviceToProcessInfo) {
            hgmContext->ProcessHgmFrameRate(timestamp, vsyncId, processToServiceInfo, serviceToProcessInfo);
        };
    }
    renderProcessManager_ = RSRenderProcessManager::Create(*this, std::move(hgmProcessCallback));
    auto screenManagerListener = sptr<ScreenManagerListener>::MakeSptr(*this);
    screenManager_->RegisterCoreListener(screenManagerListener);
    if (!screenManager_->Init(handler_)) {
        RS_LOGE("%{public}s: ScreenManager init failed", __func__);
        return false;
    }
    RS_LOGI("%{public}s: ScreenManager init Success", __func__);
    return true;
}

bool RSRenderService::SAMgrRegister()
{
    RS_LOGI("%{public}s: samgr registration start", __func__);
    // Wait samgr ready for up to 5 seconds to ensure adding service to samgr
    int status = WaitParameter("bootevent.samgr.ready", "true", 5);
    if (status != 0) {
        RS_LOGE("%{public}s: wait SAMGR error, return value [%{public}d]", __func__, status);
        return false;
    }

    return RetrySamgrCall(__func__, [this](const sptr<ISystemAbilityManager>& samgr) {
        return samgr->AddSystemAbility(RENDER_SERVICE, this);
    });
}

void RSRenderService::Run()
{
    if (runner_) {
        RS_LOGI("%{public}s: MainProcess Run", __func__);
        runner_->Run();
    }
}

sptr<IRemoteObject> RSRenderService::RegisterRenderProcessConnection()
{
    return renderProcessManager_->CreateRenderToServiceConnection(GetCallingPid());
}

std::pair<sptr<RSIClientToServiceConnection>, sptr<RSIClientToRenderConnection>> RSRenderService::GetConnection(
    const sptr<RSIConnectionToken>& token)
{
    if (!token) {
        RS_LOGE("GetConnection failed: token is nullptr");
        return {nullptr, nullptr};
    }
    std::unique_lock<std::mutex> lock(mutex_);
    auto tokenObj = token->AsObject();
    auto iter = connections_.find(tokenObj);
    if (iter == connections_.end()) {
        RS_LOGE("GetConnection: connections_ cannot find token");
        return {nullptr, nullptr};
    }
    return {iter->second.serviceConn, iter->second.renderConn};
}

void RSRenderService::MarkConnectionsDiscarded(
    RSClientToServiceConnection* serviceConn, RSClientToRenderConnection* renderConn)
{
    // The pid state registered by Activate() is intentionally left behind: it is an empty per-pid placeholder that
    // the next cleanup or pid reuse resets, while cleaning here would tear down the state of the live connection
    // that still owns the pid.
    serviceConn->MarkAsDiscarded();
    renderConn->MarkAsDiscarded();
}

bool RSRenderService::PublishConnections(RSClientToServiceConnection* serviceConn,
    RSClientToRenderConnection* renderConn, const sptr<IRemoteObject>& tokenObj)
{
    std::lock_guard<std::mutex> serviceLock(serviceConn->mutex_);
    std::lock_guard<std::mutex> renderLock(renderConn->mutex_);
    if (tokenObj == nullptr || tokenObj->IsObjectDead() || serviceConn->cleanDone_ || renderConn->cleanDone_) {
        return false;
    }
    serviceConn->isPublished_ = true;
    renderConn->isPublished_ = true;
    return true;
}

std::pair<sptr<RSIClientToServiceConnection>, sptr<RSIClientToRenderConnection>> RSRenderService::CreateNewConnection(
    const sptr<IRemoteObject>& tokenObj, pid_t remotePid, bool needRefresh)
{
    sptr<RSScreenManagerAgent> screenManagerAgent = new RSScreenManagerAgent(screenManager_);
    sptr<RSRenderServiceAgent> renderServiceAgent = sptr<RSRenderServiceAgent>::MakeSptr(*this);
    sptr<RSRenderProcessManagerAgent> renderProcessManagerAgent =
        sptr<RSRenderProcessManagerAgent>::MakeSptr(renderProcessManager_);
    sptr<RSIClientToServiceConnection> newConn(new RSClientToServiceConnection(remotePid, renderServiceAgent,
        renderProcessManagerAgent, screenManagerAgent, tokenObj, vsyncManager_->GetVsyncManagerAgent(), needRefresh));
    sptr<RSRenderPipelineAgent> renderPipelineAgent = new RSRenderPipelineAgent(renderPipeline_);
    sptr<RSIClientToRenderConnection> newRenderConn(
        new RSClientToRenderConnection(remotePid, renderPipelineAgent, tokenObj, needRefresh));
    // Tag the construction-time default connection; on multi-display products the stub rejects
    // any request on it (see RSClientToRenderConnectionStub::OnRemoteRequest).
    newRenderConn->MarkAsDefaultConnection();

    auto handler = sptr<RSDelayedResourceHandler>::MakeSptr(remotePid);
    handler->SetActiveConnectionCheckCallback([this](pid_t pid) -> bool {
        std::lock_guard<std::mutex> lock(this->mutex_);
        auto countIter = this->pidConnectionCounts_.find(pid);
        return countIter != this->pidConnectionCounts_.end() && countIter->second > 1;
    });

    auto serviceConn = static_cast<RSClientToServiceConnection*>(newConn.GetRefPtr());
    serviceConn->MarkAsUnpublished();
    serviceConn->SetDelayedResourceHandler(handler);
    auto renderConn = static_cast<RSClientToRenderConnection*>(newRenderConn.GetRefPtr());
    // Keep both connections away from PID-wide cleanup until the pair is inserted and published together.
    renderConn->MarkAsUnpublished();
    renderConn->SetDelayedResourceHandler(handler);

    // Register external callbacks only after sptr ownership and all connection state have been established.
    bool serviceRegistered = serviceConn->RegisterConnectionDeathRecipient();
    bool renderRegistered = renderConn->RegisterConnectionDeathRecipient();
    if (!serviceRegistered || !renderRegistered) {
        MarkConnectionsDiscarded(serviceConn, renderConn);
        return { nullptr, nullptr };
    }
    if (!renderConn->Activate()) {
        // Activate() refuses only after a cleanup already ran for this pid, so neither connection may add more
        // pid state and their destructors must not run PID-wide cleanup either.
        MarkConnectionsDiscarded(serviceConn, renderConn);
        return { nullptr, nullptr };
    }
    return { newConn, newRenderConn };
}

std::pair<sptr<RSIClientToServiceConnection>, sptr<RSIClientToRenderConnection>>
RSRenderService::InsertAndPublishConnection(
    const sptr<IRemoteObject>& tokenObj, const ConnectionEntry& entry, bool needRefresh)
{
    auto serviceConn = static_cast<RSClientToServiceConnection*>(entry.serviceConn.GetRefPtr());
    auto renderConn = static_cast<RSClientToRenderConnection*>(entry.renderConn.GetRefPtr());
    std::unique_lock<std::mutex> lock(mutex_);
    // Only CreateConnection inserts entries while holding connectionCreateMutex_, so emplace must not replace one.
    auto [iter, inserted] = connections_.emplace(tokenObj, entry);
    if (!inserted) {
        RS_LOGE("CreateConnection failed: token was unexpectedly inserted during construction");
        lock.unlock();
        MarkConnectionsDiscarded(serviceConn, renderConn);
        return { nullptr, nullptr };
    }

    // Keep GetConnection from observing the pair before publication. Death callbacks release their connection lock
    // before removing the table entry, so taking both connection locks under mutex_ has no reverse nested lock path.
    if (!PublishConnections(serviceConn, renderConn, tokenObj)) {
        connections_.erase(iter);
        lock.unlock();
        MarkConnectionsDiscarded(serviceConn, renderConn);
        return { nullptr, nullptr };
    }
    pidConnectionCounts_[entry.remotePid]++;
    lock.unlock();
    if (needRefresh && serviceConn->IsReusable() && renderConn->IsReusable()) {
        serviceConn->RegisterRemoteRefreshCallback();
        renderConn->RegisterRemoteRefreshCallback();
    }
    return { entry.serviceConn, entry.renderConn };
}

std::pair<sptr<RSIClientToServiceConnection>, sptr<RSIClientToRenderConnection>> RSRenderService::CreateConnection(
    const sptr<RSIConnectionToken>& token, bool needRefresh)
{
    if (!token) {
        RS_LOGE("CreateConnection failed, mainThread or token is nullptr");
        return std::make_pair(nullptr, nullptr);
    }
    pid_t remotePid = GetCallingPid();
    RS_PROFILER_ON_CREATE_CONNECTION(remotePid);

    auto tokenObj = token->AsObject();
    if (tokenObj == nullptr || tokenObj->IsObjectDead()) {
        RS_LOGE("CreateConnection failed: token object is nullptr or dead");
        return std::make_pair(nullptr, nullptr);
    }
    // Only one creator may construct and insert a connection at a time. This avoids constructing a duplicate
    // whose destructor could clean resources belonging to the already-published connection for the same pid.
    std::lock_guard<std::mutex> createLock(connectionCreateMutex_);
    {
        std::unique_lock<std::mutex> lock(mutex_);
        auto it = connections_.find(tokenObj);
        if (it != connections_.end()) {
            const auto& entry = it->second;
            if (entry.remotePid != remotePid) {
                RS_LOGE("CreateConnection rejected: token belongs to pid[%{public}d], caller pid[%{public}d]",
                    entry.remotePid, remotePid);
                return std::make_pair(nullptr, nullptr);
            }
            auto serviceConn = static_cast<RSClientToServiceConnection*>(entry.serviceConn.GetRefPtr());
            auto renderConn = static_cast<RSClientToRenderConnection*>(entry.renderConn.GetRefPtr());
            if (serviceConn == nullptr || renderConn == nullptr ||
                !serviceConn->IsReusable() || !renderConn->IsReusable()) {
                RS_LOGW("CreateConnection rejected: connection for pid[%{public}d] is not reusable", remotePid);
                return std::make_pair(nullptr, nullptr);
            }
            // Reuse is idempotent: needRefresh is a creation-time option and must not add recipients again.
            return std::make_pair(entry.serviceConn, entry.renderConn);
        }
        auto countIter = pidConnectionCounts_.find(remotePid);
        if (countIter != pidConnectionCounts_.end() && countIter->second >= MAX_CONNECTION_COUNT_PER_PID) {
            RS_LOGE("CreateConnection rejected: connection count for pid[%{public}d] reaches limit %{public}u",
                remotePid, MAX_CONNECTION_COUNT_PER_PID);
            return std::make_pair(nullptr, nullptr);
        }
    }

    auto [newConn, newRenderConn] = CreateNewConnection(tokenObj, remotePid, needRefresh);
    if (newConn == nullptr || newRenderConn == nullptr) {
        return std::make_pair(nullptr, nullptr);
    }

    return InsertAndPublishConnection(tokenObj, { newConn, newRenderConn, remotePid }, needRefresh);
}

bool RSRenderService::RemoveConnection(const sptr<RSIConnectionToken>& token)
{
    if (token == nullptr) {
        RS_LOGE("RemoveConnection: token is nullptr");
        return false;
    }
    // temporarily extending the life cycle
    auto tokenObj = token->AsObject();

    std::unique_lock<std::mutex> lock(mutex_);
    auto iter = connections_.find(tokenObj);
    if (iter == connections_.end()) {
        RS_LOGE("RemoveConnection: connections_ cannot find token");
        return false;
    }

    pid_t remotePid = iter->second.remotePid;
    connections_.erase(iter);
    if (remotePid > 0) {
        auto countIter = pidConnectionCounts_.find(remotePid);
        if (countIter != pidConnectionCounts_.end()) {
            if (countIter->second > 0) {
                countIter->second--;
            }
            if (countIter->second == 0) {
                pidConnectionCounts_.erase(countIter);
            }
        }
    }
    lock.unlock();

    return true;
}

int RSRenderService::Dump(int fd, const std::vector<std::u16string>& args)
{
    std::string dumpString;
    rsDumpManager_->DoDump(args, dumpString, renderProcessManager_);
    if (dumpString.size() == 0) {
        return OHOS::INVALID_OPERATION;
    }
    if (write(fd, dumpString.c_str(), dumpString.size()) < 0) {
        RS_LOGE("DumpNodesNotOnTheTree write failed, string size: %{public}zu", dumpString.size());
        return UNKNOWN_ERROR;
    }
    return OHOS::NO_ERROR;
}

void RSRenderService::GetRefreshInfoToSP(std::string& dumpString, NodeId nodeId)
{
    rsRenderComposerManager_->GetRefreshInfoToSP(dumpString, nodeId);
}

void RSRenderService::FpsDump(std::string& dumpString, const std::string& arg)
{
    rsRenderComposerManager_->FpsDump(dumpString, arg);
}

std::shared_ptr<HgmContext> RSRenderService::GetHgmContext() const
{
    if (!HgmCore::Instance().HgmAbilityEnabled()) {
        return nullptr;
    }
    return hgmContext_;
}

void RSRenderService::HandlePowerStatus(ScreenId screenId, ScreenPowerStatus status)
{
    rsRenderComposerManager_->HandlePowerStatus(screenId, status);
}

void RSRenderService::TriggerImmediateCleanupForPid(pid_t pid)
{
    if (!handler_) {
        RS_LOGE("RSRenderService::TriggerImmediateCleanupForPid handler_ is nullptr");
        return;
    }
    sptr<RSDelayedResourceHandler> targetHandler;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [token, entry] : connections_) {
            auto serviceConn = static_cast<RSClientToServiceConnection*>(entry.serviceConn.GetRefPtr());
            if (serviceConn != nullptr && serviceConn->remotePid_ == pid) {
                targetHandler = serviceConn->delayedResourceHandler_;
                break;
            }
        }
    }
    if (targetHandler) {
        targetHandler->TriggerImmediateCleanup();
    } else {
        RS_LOGI("RSRenderService::TriggerImmediateCleanupForPid no handler found for pid=%{public}d", pid);
    }
}

sptr<IRemoteObject> RSRenderService::ScreenManagerListener::OnScreenConnected(ScreenId screenId,
    const std::shared_ptr<HdiOutput>& output, const sptr<RSScreenProperty>& property)
{
    RS_LOGD("%{public}s: rsScreenProperty.id[%{public}" PRIu64 "] .width[%{public}d] .height[%{public}d]",
        __func__, property->GetScreenId(), property->GetWidth(), property->GetHeight());
    renderService_.rsRenderComposerManager_->OnScreenConnected(output, property);
    auto agent = renderService_.vsyncManager_->GetVsyncManagerAgent();
    renderService_.rsRenderComposerManager_->RegisterVsyncManagerCallbacks(screenId,
        [agent, screenId](uint32_t num) { agent->SetHardwareTaskNum(num, screenId); },
        [agent, screenId](uint64_t time) { agent->SetTaskEndWithTime(time, screenId); },
        [agent, screenId](uint64_t time, int64_t& preTime) {
            return agent->GetRealTimeOffsetOfDvsync(time, preTime, screenId);
        },
        [agent, screenId]() { return agent->GetVSyncOffset(screenId); });
#ifdef RS_MULTI_DISPLAY_FEATURES
    if (RSMultiDisplayFeatureParam::IsCrossDomainFeatureEnable() &&
        RSMultiDisplayFeatureParam::IsScreenInCrossDomain(screenId)) {
        renderService_.rsRenderComposerManager_->SetAFBCEnabled(screenId, false);
        RS_LOGI("%{public}s: ScreenId[%{public}" PRIu64 "] SetAFBCEnabled[false]", __func__, screenId);
    }
#endif
    if (const auto hgmContext = renderService_.GetHgmContext()) {
        hgmContext->AddScreenToHgm(property);
    }
    ScreenId vsyncEnabledScreenId = renderService_.vsyncManager_->OnScreenConnected(screenId, renderService_.handler_);
    renderService_.screenManager_->SetScreenVsyncEnableById(vsyncEnabledScreenId, screenId, false);
    return renderService_.renderProcessManager_->OnScreenConnected(screenId, output, property);
}

void RSRenderService::ScreenManagerListener::OnScreenDisconnected(ScreenId id)
{
    RS_LOGD("%{public}s: ScreenId[%{public}" PRIu64 "]", __func__, id);
    renderService_.rsRenderComposerManager_->OnScreenDisconnected(id);
    if (const auto hgmContext = renderService_.GetHgmContext()) {
        hgmContext->RemoveScreenFromHgm(id);
    }
    renderService_.vsyncManager_->OnScreenDisconnected(id, renderService_.handler_);
    renderService_.renderProcessManager_->OnScreenDisconnected(id);
}

void RSRenderService::ScreenManagerListener::OnScreenPropertyChanged(
    ScreenId id, ScreenPropertyType type, const sptr<ScreenPropertyBase>& property)
{
    RS_LOGD("%{public}s: ScreenId[%{public}" PRIu64 "]", __func__, id);
    renderService_.vsyncManager_->OnScreenPropertyChanged(id, type, property,
        renderService_.handler_, renderService_.screenManager_->GetIsFoldScreenFlag());
    renderService_.renderProcessManager_->OnScreenPropertyChanged(id, type, property);
    if (type == ScreenPropertyType::POWER_STATUS) {
        RSTunnelLayerHelper::NotifyScreenPowerStatusChanged(id, property);
    }

    if (const auto hgmContext = renderService_.GetHgmContext()) {
        hgmContext->OnScreenPropertyChanged(id, type, property);
    }
}

void RSRenderService::ScreenManagerListener::OnScreenRefresh(ScreenId id)
{
    renderService_.renderProcessManager_->OnScreenRefresh(id);
}

void RSRenderService::ScreenManagerListener::OnVBlankIdle(ScreenId id, uint64_t ns)
{
    if (auto composerConn = renderService_.rsRenderComposerManager_->GetRSComposerConnection(id)) {
        composerConn->OnScreenVBlankIdleCallback(id, ns);
    }
}

void RSRenderService::ScreenManagerListener::OnVirtualScreenConnected(ScreenId id, ScreenId associatedScreenId,
    const sptr<RSScreenProperty>& property)
{
    renderService_.renderProcessManager_->OnVirtualScreenConnected(id, associatedScreenId, property);
}

void RSRenderService::ScreenManagerListener::OnVirtualScreenDisconnected(ScreenId id)
{
    renderService_.renderProcessManager_->OnVirtualScreenDisconnected(id);
}

void RSRenderService::ScreenManagerListener::OnHwcEvent(uint32_t deviceId, uint32_t eventId,
    const std::vector<int32_t>& eventData)
{
    renderService_.renderProcessManager_->OnHwcEvent(deviceId, eventId, eventData);
}

void RSRenderService::ScreenManagerListener::OnHwcRestored(ScreenId id, const std::shared_ptr<HdiOutput>& output,
    const sptr<RSScreenProperty>& property)
{
    RS_LOGI("%{public}s: ScreenId[%{public}" PRIu64 "]", __func__, id);
    renderService_.rsRenderComposerManager_->OnHwcRestored(output, property);
}

void RSRenderService::ScreenManagerListener::OnHwcDead(ScreenId id)
{
    RS_LOGI("%{public}s: ScreenId[%{public}" PRIu64 "]", __func__, id);
    renderService_.rsRenderComposerManager_->OnHwcDead(id);
}

void RSRenderService::ScreenManagerListener::OnActiveScreenIdChanged(ScreenId activeScreenId)
{
    HgmCore::Instance().SetActiveScreenId(activeScreenId);
}

void RSRenderService::ScreenManagerListener::OnScreenBacklightChanged(const RsScreenBrightnessData& brightnessData)
{
    renderService_.renderProcessManager_->OnScreenBacklightChanged(brightnessData);
}

void RSRenderService::ScreenManagerListener::OnGlobalBlacklistChanged(const std::unordered_set<NodeId>& globalBlackList)
{
    renderService_.renderProcessManager_->OnGlobalBlacklistChanged(globalBlackList);
}

std::pair<sptr<IRSRenderToComposerConnection>, sptr<VSyncConnection>> RSRenderService::GetProcessInfo(
    ScreenId screenId, sptr<IRemoteObject> vsyncToken)
{
    auto renderToComposerConnection = rsRenderComposerManager_->GetRSComposerConnection(screenId);
    auto vsyncConnection =
        sptr<VSyncConnection>::MakeSptr(vsyncManager_->GetVsyncRSDistributor(), "render_process", vsyncToken);
    vsyncManager_->GetVsyncRSDistributor()->AddConnection(vsyncConnection);
    return { renderToComposerConnection, vsyncConnection };
}

void RSRenderService::InitGameFrameHandler()
{
    rsGameFrameHandler_ = sptr<RsGameFrameHandler>::MakeSptr(
        [vsyncManager = vsyncManager_](int64_t rsOffset, int64_t appOffset) {
            RS_TRACE_NAME_FMT("GameSceneChangeVsyncOffset(" PRId64 "," PRId64 ")", rsOffset, appOffset);
            RS_LOGW("GameSceneChangeVsyncOffset(%{public}" PRId64 ",%{public}" PRId64 ")", rsOffset, appOffset);
            vsyncManager->GetVsyncRSController()->SetPhaseOffset(rsOffset);
            vsyncManager->GetVsyncAppController()->SetPhaseOffset(appOffset);
        },
        [](bool& isLtpoEnabled, bool& isVsyncCustomized, bool& isDelayMode, int64_t& rsOffset, int64_t& appOffset) {
            auto& hgmCore = HgmCore::Instance();
            isLtpoEnabled = hgmCore.GetLtpoEnabled();
            isVsyncCustomized = hgmCore.IsVsyncOffsetCustomized();
            isDelayMode = hgmCore.IsDelayMode();
            rsOffset = hgmCore.GetRsPhaseOffset();
            appOffset = hgmCore.GetAppPhaseOffset();
        });
}

const sptr<RsGameFrameHandler>& RSRenderService::GetGameFrameHandler() const
{
    return rsGameFrameHandler_;
}

void RSRenderService::ScreenManagerListener::OnProcessDisconnected(ScreenId screenId)
{
    RS_LOGI("%{public}s: ScreenId[%{public}" PRIu64 "]", __func__, screenId);
    renderService_.rsRenderComposerManager_->OnScreenDisconnected(screenId);
    if (const auto& hgmContext = renderService_.GetHgmContext()) {
        hgmContext->RemoveScreenFromHgm(screenId);
    }
    renderService_.vsyncManager_->OnScreenDisconnected(screenId, renderService_.handler_);
}

#ifdef RES_SCHED_ENABLE
void RSRenderService::SubScribeSystemAbility()
{
    RS_LOGI("%{public}s", __func__);
    std::string threadName = "RSMainThread";
    std::string strUid = std::to_string(getuid());
    std::string strPid = std::to_string(getpid());
    std::string strTid = std::to_string(gettid());

    saStatusChangeListener_ = new (std::nothrow)VSyncSystemAbilityListener(threadName, strUid, strPid, strTid);
    if (saStatusChangeListener_ == nullptr) {
        RS_LOGE("SubScribeSystemAbility new VSyncSystemAbilityListener failed");
        return;
    }
    if (!RetrySamgrCall(__func__, [listener = saStatusChangeListener_](
        const sptr<ISystemAbilityManager>& samgr) {
        return samgr->SubscribeSystemAbility(RES_SCHED_SYS_ABILITY_ID, listener);
    })) {
        // subscription failure is not fatal; resched qos features stay unavailable for this thread
        saStatusChangeListener_ = nullptr;
    }
}
#endif

sptr<IVSyncManager> RSRenderService::CreateVsyncManager()
{
    if (!VsyncAgentRegistry::GetInstance().IsMultiScreenVsyncEnabled()) {
        return sptr<RSVsyncManager>::MakeSptr();
    }
    return sptr<RSMultiVsyncManager>::MakeSptr();
}

} // namespace Rosen
} // namespace OHOS
